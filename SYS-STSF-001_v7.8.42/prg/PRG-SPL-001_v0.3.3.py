#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
"""SPL binding authority plus reconstructed compiler/runtime program surface."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

IDENTIFIER = "PRG-SPL-001"
VERSION = "0.3.3"
STATUS = "DRAFT_RECONSTRUCTED"
IMPLEMENTS_STD = "STD-SPL-001_v0.4.2"
USES_SPL = "SPL-SPL-001_v0.3.3"
REQUIRED_OPERATIONS = ("parse_binding", "validate_binding", "resolve_runtime", "resolve_entrypoint", "execute_binding", "normalize_result")
SPL_LANGUAGE_OPERATIONS = ("check_source", "compile_source", "compile_file", "load_ir", "run_source", "run_ir", "language_self_test")
META_RE = re.compile(r'^([A-Z][A-Z0-9_]*):\s*"?([^"\n]+)"?\s*$')
SUBORDINATE_RE = re.compile(r"This binding is subordinate to `([^`]+)` and `([^`]+)`\.")
ENTRYPOINT_RE = re.compile(r"The binding resolves through `([^`]+)`")
ADAPTER_RE = re.compile(r"active host adapter(?: is)? `([^`]+)`")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _verify_manifest(root: Path) -> None:
    path = root / "MANIFEST.sha256"
    if not path.is_file():
        raise RuntimeError("ERR_SPL_MANIFEST")
    seen: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        if "  " not in line:
            raise RuntimeError("ERR_SPL_MANIFEST")
        digest, rel = line.split("  ", 1)
        if rel in seen or not rel or rel.startswith("/") or any(part in ("", ".", "..") for part in rel.split("/")):
            raise RuntimeError("ERR_SPL_MANIFEST")
        seen.add(rel)
        target = root / rel
        if not target.is_file() or _sha256(target) != digest:
            raise RuntimeError("ERR_SPL_MANIFEST")


def _registry(root: Path) -> dict[str, Any]:
    return json.loads((root / "registry/PARENT_STANDARD_REGISTRY.json").read_text(encoding="utf-8"))


def _active_record(root: Path, family: str) -> dict[str, Any]:
    record = _registry(root).get("families", {}).get(family)
    if not record:
        raise RuntimeError("ERR_SPL_UNREGISTERED_FAMILY")
    return record


def _bounded_file(root: Path, relative: str) -> Path:
    root_resolved = root.resolve()
    path = (root / relative).resolve(strict=True)
    if root_resolved != path and root_resolved not in path.parents:
        raise RuntimeError("ERR_SPL_AUTHORITY")
    if not path.is_file() or path.is_symlink():
        raise RuntimeError("ERR_SPL_AUTHORITY")
    return path


def parse_binding(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    data: dict[str, str] = {}
    for line in text.splitlines():
        match = META_RE.match(line.strip())
        if match:
            data[match.group(1).lower()] = match.group(2).strip()
        if line.startswith("# 2."):
            break
    subordinate = SUBORDINATE_RE.search(text)
    if subordinate:
        data["parent_std_path"] = subordinate.group(1)
        data["parent_prg_path"] = subordinate.group(2)
    entrypoint = ENTRYPOINT_RE.search(text)
    if entrypoint:
        data["entrypoint"] = entrypoint.group(1)
    adapter = ADAPTER_RE.search(text)
    if adapter:
        data["adapter"] = adapter.group(1)
    data["document_path"] = str(path)
    return data


def validate_binding(path: Path, root: Path, parent_prg: str, entrypoint: str) -> tuple[bool, list[str]]:
    root = root.resolve()
    record = parse_binding(path)
    errors: list[str] = []
    for key in ("identifier", "version", "compatibility", "parent_std_path", "parent_prg_path", "entrypoint"):
        if not record.get(key):
            errors.append(f"missing binding field: {key}")
    if record.get("compatibility") != "STSF==7.8.31":
        errors.append("compatibility mismatch")
    if record.get("parent_prg_path") != f"prg/{parent_prg}":
        errors.append("parent PRG mismatch")
    if record.get("entrypoint") != entrypoint:
        errors.append("entrypoint mismatch")
    try:
        _bounded_file(root, record["parent_std_path"])
        _bounded_file(root, record["parent_prg_path"])
        _bounded_file(root, entrypoint)
    except Exception as exc:
        errors.append(str(exc))
    return not errors, errors


def resolve_runtime(name: str = "python3") -> str:
    if name not in ("python3", "python"):
        raise RuntimeError("ERR_SPL_RUNTIME_UNAVAILABLE")
    return sys.executable


def resolve_entrypoint(root: Path, family: str) -> Path:
    root = root.resolve()
    _verify_manifest(root)
    record = _active_record(root, family)
    return _bounded_file(root, record["ENTRYPOINT"])


def execute_binding(root: Path, family: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    root = root.resolve()
    _verify_manifest(root)
    record = _active_record(root, family)
    binding = _bounded_file(root, record["SPL"])
    parent_prg = Path(record["PRG"]).name
    ok, errors = validate_binding(binding, root, parent_prg, record["ENTRYPOINT"])
    if not ok:
        raise RuntimeError("ERR_SPL_BINDING: " + "; ".join(errors))
    entrypoint = _bounded_file(root, record["ENTRYPOINT"])
    environment = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
    return subprocess.run(
        [str(entrypoint), *args], cwd=root, env=environment,
        capture_output=True, text=True, timeout=60, check=False,
    )


def normalize_result(result: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    return {"returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr}


def _language_api():
    from prg.spl_core import compiler, runtime
    return compiler, runtime


def check_source(source: str, source_name: str = "<memory>") -> dict[str, Any]:
    compiler, _ = _language_api()
    return compiler.check_source(source, source_name)


def compile_source(source: str, source_name: str = "<memory>") -> dict[str, Any]:
    compiler, _ = _language_api()
    return compiler.compile_source(source, source_name)


def compile_file(source_path: Path, output_path: Path | None = None) -> dict[str, Any]:
    compiler, _ = _language_api()
    return compiler.compile_file(source_path, output_path)


def load_ir(path: Path) -> dict[str, Any]:
    compiler, _ = _language_api()
    return compiler.load_ir(path)


def run_source(source: str, entry: str = "main", arguments: list[Any] | None = None) -> dict[str, Any]:
    _, runtime = _language_api()
    return runtime.run_source(source, entry, arguments)


def run_ir(ir: dict[str, Any], entry: str = "main", arguments: list[Any] | None = None) -> dict[str, Any]:
    _, runtime = _language_api()
    return runtime.run_ir(ir, entry, arguments)


def language_self_test(root: Path | None = None) -> dict[str, Any]:
    root = (root or Path(__file__).resolve().parents[1]).resolve()
    test = root / "spl/tests/run_conformance.py"
    result = subprocess.run(
        [str(test)], cwd=root,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
        capture_output=True, text=True, timeout=120, check=False,
    )
    try:
        payload = json.loads(result.stdout)
    except Exception:
        payload = {"status": "FAIL", "stdout": result.stdout, "stderr": result.stderr}
    payload["returncode"] = result.returncode
    return payload


def describe() -> str:
    return "SPL provides manifest-first registry binding plus a reconstructed deterministic compiler, canonical IR, semantic checker, common-function library, and reference runtime."

SPL_LANGUAGE_PATH = 'spl/SPL-SPL-001_v0.3.3.txt'
