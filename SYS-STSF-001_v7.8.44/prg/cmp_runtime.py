from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Sequence

JOB_ID_RE = re.compile(r"^[0-9a-f]{32,64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ADAPTER_TIMEOUT_SECONDS = 30.0
MAX_RESULT_BYTES = 67_108_864
FIXED_ADAPTER_ENV = {
    "PATH": os.defpath,
    "LANG": "C",
    "LC_ALL": "C",
    "PYTHONDONTWRITEBYTECODE": "1",
}


class CMPError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def validate_job_id(job_id: str) -> str:
    if not JOB_ID_RE.fullmatch(job_id):
        raise CMPError("ERR_CMP_JOB_ID", "job_id must be 32 to 64 lowercase hexadecimal characters")
    return job_id


def validate_sha256(value: str) -> str:
    if not SHA256_RE.fullmatch(value):
        raise CMPError("ERR_CMP_HASH_FORMAT", "sha256 must be 64 lowercase hexadecimal characters")
    return value


def hash_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_payload(path: Path) -> bytes:
    try:
        if not path.is_file():
            raise FileNotFoundError(path)
        return path.read_bytes()
    except OSError as exc:
        raise CMPError("ERR_CMP_PAYLOAD_MISSING", f"cannot read payload: {path}") from exc


def resolve_host_adapter(installation_root: Path) -> Path:
    try:
        root = installation_root.resolve(strict=True)
        cmp_directory = root / "cmp"
        directory_stat = cmp_directory.lstat()
        if stat.S_ISLNK(directory_stat.st_mode) or not stat.S_ISDIR(directory_stat.st_mode):
            raise CMPError("ERR_CMP_ADAPTER_MISSING", f"invalid CMP adapter directory: {cmp_directory}")
        adapter = cmp_directory / "cmp"
        adapter_stat = adapter.lstat()
        if stat.S_ISLNK(adapter_stat.st_mode) or not stat.S_ISREG(adapter_stat.st_mode):
            raise CMPError("ERR_CMP_ADAPTER_MISSING", f"active host adapter is not a regular package-local file: {adapter}")
        resolved = adapter.resolve(strict=True)
        if resolved.parent != cmp_directory.resolve(strict=True) or not os.access(resolved, os.X_OK):
            raise CMPError("ERR_CMP_ADAPTER_MISSING", f"active host adapter is missing or not executable: {adapter}")
        return resolved
    except CMPError:
        raise
    except OSError as exc:
        raise CMPError("ERR_CMP_ADAPTER_MISSING", "active host adapter is missing or invalid") from exc


def invoke_host_adapter(adapter: Path, payload: bytes) -> bytes:
    try:
        with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
            process = subprocess.Popen(
                [str(adapter)],
                stdin=subprocess.PIPE,
                stdout=stdout_file,
                stderr=stderr_file,
                cwd=adapter.parent,
                env=dict(FIXED_ADAPTER_ENV),
            )
            try:
                process.communicate(input=payload, timeout=ADAPTER_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired as exc:
                process.kill()
                process.communicate()
                raise CMPError("ERR_CMP_ADAPTER_TIMEOUT", f"host adapter exceeded {ADAPTER_TIMEOUT_SECONDS:g} seconds") from exc

            stderr_file.seek(0)
            diagnostic = stderr_file.read().decode("utf-8", errors="replace").strip()
            if process.returncode != 0:
                message = f"host adapter exited with status {process.returncode}"
                if diagnostic:
                    message += f": {diagnostic}"
                raise CMPError("ERR_CMP_ADAPTER_FAILED", message)

            stdout_file.seek(0, os.SEEK_END)
            size = stdout_file.tell()
            if size > MAX_RESULT_BYTES:
                raise CMPError("ERR_CMP_OUTPUT_LIMIT", f"host adapter output exceeds {MAX_RESULT_BYTES} bytes")
            stdout_file.seek(0)
            return stdout_file.read()
    except CMPError:
        raise
    except OSError as exc:
        raise CMPError("ERR_CMP_ADAPTER_FAILED", f"cannot execute host adapter: {adapter}") from exc


def _resolved_transport_path(path: Path) -> Path:
    return path.expanduser().resolve(strict=False)


def validate_output_path(output_path: Path, payload_path: Path, installation_root: Path) -> None:
    root = installation_root.resolve(strict=True)
    output = _resolved_transport_path(output_path)
    payload = _resolved_transport_path(payload_path)
    if output == root or root in output.parents:
        raise CMPError("ERR_CMP_OUTPUT_AUTHORITY", "output path resolves inside the CMP installation root")
    if output == payload:
        raise CMPError("ERR_CMP_OUTPUT_CONFLICT", "output path resolves to the input payload")


def atomic_write(path: Path, data: bytes) -> None:
    parent = path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(parent))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, path)
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise
    except OSError as exc:
        raise CMPError("ERR_CMP_OUTPUT_WRITE", f"cannot commit output payload: {path}") from exc


def cmp(job_id: str, payload_path: Path, expected_sha256: str, output_path: Path, installation_root: Path) -> dict[str, str]:
    validate_job_id(job_id)
    validate_sha256(expected_sha256)
    validate_output_path(output_path, payload_path, installation_root)

    payload = read_payload(payload_path)
    actual_sha256 = hash_bytes(payload)
    if actual_sha256 != expected_sha256:
        raise CMPError("ERR_CMP_HASH_MISMATCH", "input payload SHA-256 does not match the supplied digest")

    adapter = resolve_host_adapter(installation_root)
    result = invoke_host_adapter(adapter, payload)
    atomic_write(output_path, result)

    committed = read_payload(output_path)
    output_sha256 = hash_bytes(committed)
    if committed != result:
        raise CMPError("ERR_CMP_OUTPUT_HASH", "committed output bytes differ from adapter result bytes")

    return {"job_id": job_id, "payload": str(output_path), "sha256": output_sha256}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cmp")
    sub = parser.add_subparsers(dest="command", required=True)
    cmp_parser = sub.add_parser("cmp", help="process one opaque payload")
    cmp_parser.add_argument("--job-id", required=True)
    cmp_parser.add_argument("--payload", required=True, type=Path)
    cmp_parser.add_argument("--sha256", required=True)
    cmp_parser.add_argument("--output", required=True, type=Path)
    return parser


def main(argv: Sequence[str] | None = None, installation_root: Path | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = installation_root or Path(__file__).resolve().parents[1]
    try:
        if args.command != "cmp":
            raise CMPError("ERR_CMP_INTERNAL", "unsupported command")
        receipt = cmp(args.job_id, args.payload, args.sha256, args.output, root)
        sys.stdout.write(json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n")
        return 0
    except CMPError as exc:
        sys.stderr.write(f"{exc.code}: {exc.message}\n")
        return 2
    except Exception as exc:
        sys.stderr.write(f"ERR_CMP_INTERNAL: {exc}\n")
        return 3
