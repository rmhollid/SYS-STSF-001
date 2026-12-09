#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys

if not sys.flags.isolated:
    sys.stderr.write("ERR_STSF_PYTHON_ISOLATION: execute this package entrypoint directly; do not invoke it through python3.\n")
    raise SystemExit(78)
sys.dont_write_bytecode = True
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENTRY = ROOT / "cmp.py"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from prg import cmp_runtime


def _adapter_root(base: Path, body: str) -> Path:
    root = base
    (root / "cmp").mkdir(parents=True, exist_ok=True)
    adapter = root / "cmp/cmp"
    adapter.write_text(body, encoding="utf-8")
    adapter.chmod(0o755)
    return root


def _expect_code(code: str, function) -> None:
    try:
        function()
    except cmp_runtime.CMPError as exc:
        assert exc.code == code, (exc.code, code)
    else:
        raise AssertionError(f"expected {code}")


def run() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        payload = tmp_path / "payload.bin"
        output = tmp_path / "result.bin"
        payload.write_bytes(b"\x00opaque-chunk\xff")
        digest = hashlib.sha256(payload.read_bytes()).hexdigest()
        job_id = "0123456789abcdef0123456789abcdef"

        success = subprocess.run(
            [str(ENTRY), "cmp", "--job-id", job_id, "--payload", str(payload), "--sha256", digest, "--output", str(output)],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        assert success.returncode == 0, success.stderr
        receipt = json.loads(success.stdout)
        assert set(receipt) == {"job_id", "payload", "sha256"}
        assert receipt["job_id"] == job_id
        assert receipt["payload"] == str(output)
        assert output.read_bytes() == payload.read_bytes()
        assert receipt["sha256"] == hashlib.sha256(output.read_bytes()).hexdigest()

        mismatch = subprocess.run(
            [str(ENTRY), "cmp", "--job-id", job_id, "--payload", str(payload), "--sha256", "0" * 64, "--output", str(output)],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        assert mismatch.returncode != 0 and "ERR_CMP_HASH_MISMATCH" in mismatch.stderr

        bad_id = subprocess.run(
            [str(ENTRY), "cmp", "--job-id", "program-name-job-1", "--payload", str(payload), "--sha256", digest, "--output", str(output)],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        assert bad_id.returncode != 0 and "ERR_CMP_JOB_ID" in bad_id.stderr

        os.environ["STSF_SECRET_TEST"] = "must-not-leak"
        env_root = _adapter_root(tmp_path / "env-root", '#!/usr/bin/env python3\nimport os,sys\nsys.stdout.buffer.write(os.environ.get("STSF_SECRET_TEST","absent").encode())\n')
        env_output = tmp_path / "env.out"
        cmp_runtime.cmp(job_id, payload, digest, env_output, env_root)
        assert env_output.read_bytes() == b"absent"

        symlink_root = tmp_path / "symlink-root"
        (symlink_root / "cmp").mkdir(parents=True)
        (symlink_root / "cmp/cmp").symlink_to("/bin/cat")
        _expect_code("ERR_CMP_ADAPTER_MISSING", lambda: cmp_runtime.cmp(job_id, payload, digest, tmp_path / "symlink.out", symlink_root))

        forbidden = ROOT / "forbidden-output.bin"
        _expect_code("ERR_CMP_OUTPUT_AUTHORITY", lambda: cmp_runtime.cmp(job_id, payload, digest, forbidden, ROOT))
        assert not forbidden.exists()
        _expect_code("ERR_CMP_OUTPUT_CONFLICT", lambda: cmp_runtime.cmp(job_id, payload, digest, payload, ROOT))

        timeout_root = _adapter_root(tmp_path / "timeout-root", '#!/usr/bin/env python3\nimport time\ntime.sleep(2)\n')
        prior = tmp_path / "prior.out"
        prior.write_bytes(b"prior")
        old_timeout = cmp_runtime.ADAPTER_TIMEOUT_SECONDS
        cmp_runtime.ADAPTER_TIMEOUT_SECONDS = 0.1
        try:
            _expect_code("ERR_CMP_ADAPTER_TIMEOUT", lambda: cmp_runtime.cmp(job_id, payload, digest, prior, timeout_root))
        finally:
            cmp_runtime.ADAPTER_TIMEOUT_SECONDS = old_timeout
        assert prior.read_bytes() == b"prior"

        limit_root = _adapter_root(tmp_path / "limit-root", '#!/usr/bin/env python3\nimport sys\nsys.stdout.buffer.write(b"123456789")\n')
        old_limit = cmp_runtime.MAX_RESULT_BYTES
        cmp_runtime.MAX_RESULT_BYTES = 8
        try:
            _expect_code("ERR_CMP_OUTPUT_LIMIT", lambda: cmp_runtime.cmp(job_id, payload, digest, prior, limit_root))
        finally:
            cmp_runtime.MAX_RESULT_BYTES = old_limit
        assert prior.read_bytes() == b"prior"

        binding_path = ROOT / "prg/PRG-CMP-001_v1.1.1.py"
        spec = importlib.util.spec_from_file_location("prg_cmp_binding", binding_path)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        assert module.__all__ == ["cmp"]

    print("PASS")


if __name__ == "__main__":
    run()
