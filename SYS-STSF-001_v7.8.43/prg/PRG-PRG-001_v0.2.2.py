#!/usr/bin/env python3
"""Registry-bound PRG execution and binding validation."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
from typing import Any

IDENTIFIER = "PRG-PRG-001"
VERSION = "0.2.2"
STATUS = "DRAFT"
IMPLEMENTS_STD = "STD-PRG-001_v0.3.2"
USES_SPL = "SPL-PRG-001_v0.2.3"
REQUIRED_OPERATIONS = ("identify", "validate_definition", "validate_binding", "resolve_spl", "execute", "report")


def identify() -> dict[str, str]:
    return {"identifier": IDENTIFIER, "version": VERSION, "implements_std": IMPLEMENTS_STD, "uses_spl": USES_SPL}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _verify_manifest(root: Path) -> None:
    manifest = root / "MANIFEST.sha256"
    if not manifest.is_file():
        raise RuntimeError("ERR_PRG_MANIFEST")
    seen: set[str] = set()
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if "  " not in line:
            raise RuntimeError("ERR_PRG_MANIFEST")
        digest, rel = line.split("  ", 1)
        parts = rel.split("/")
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise RuntimeError("ERR_PRG_MANIFEST")
        if not rel or rel.startswith("/") or any(part in ("", ".", "..") for part in parts) or rel in seen:
            raise RuntimeError("ERR_PRG_MANIFEST")
        seen.add(rel)
        path = root / rel
        if not path.is_file() or _sha256(path) != digest:
            raise RuntimeError("ERR_PRG_MANIFEST")


def _registry(root: Path) -> dict[str, Any]:
    path = root / "registry/PARENT_STANDARD_REGISTRY.json"
    if not path.is_file():
        raise RuntimeError("ERR_PRG_REGISTRY")
    return json.loads(path.read_text(encoding="utf-8"))


def _resolve_family(root: Path, binding: str) -> tuple[str, dict[str, Any]]:
    registry = _registry(root)
    for family, record in registry.get("families", {}).items():
        prg_identifier = Path(record["PRG"]).stem.split("_v", 1)[0]
        if binding in (family, prg_identifier):
            return family, record
    raise RuntimeError("ERR_PRG_UNREGISTERED_BINDING")


def _active_path(root: Path, relative: str) -> Path:
    root_resolved = root.resolve()
    candidate = (root / relative).resolve(strict=True)
    if root_resolved != candidate and root_resolved not in candidate.parents:
        raise RuntimeError("ERR_PRG_PATH_BOUNDARY")
    if not candidate.is_file() or candidate.is_symlink():
        raise RuntimeError("ERR_PRG_PATH_BOUNDARY")
    return candidate


def validate_definition(record: dict[str, Any]) -> tuple[bool, list[str]]:
    required = ("identifier", "version", "implements_std", "uses_spl", "entrypoint")
    errors = [f"missing field: {key}" for key in required if not record.get(key)]
    return not errors, errors


def validate_binding(record: dict[str, Any], root: Path) -> tuple[bool, list[str]]:
    root = root.resolve()
    ok, errors = validate_definition(record)
    try:
        family, active = _resolve_family(root, str(record.get("identifier", "")))
        if record.get("entrypoint") != active["ENTRYPOINT"]:
            errors.append(f"entrypoint is not active for {family}")
        for key, registry_key in (("implements_std_path", "STD"), ("uses_spl_path", "SPL")):
            if record.get(key) and record[key] != active[registry_key]:
                errors.append(f"{key} is not active for {family}")
        for rel in (active["STD"], active["PRG"], active["SPL"], active["ENTRYPOINT"]):
            _active_path(root, rel)
    except Exception as exc:
        errors.append(str(exc))
    return ok and not errors, errors


def resolve_spl(root: Path, binding: str = "PRG") -> Path:
    root = root.resolve()
    _verify_manifest(root)
    _, record = _resolve_family(root, binding)
    return _active_path(root, record["SPL"])


def execute(root: Path, binding: str, operation: str, *args: Any, **kwargs: Any) -> Any:
    root = root.resolve()
    _verify_manifest(root)
    _, record = _resolve_family(root, binding)
    module_path = _active_path(root, record["PRG"])
    spec = importlib.util.spec_from_file_location(module_path.stem, module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("ERR_PRG_LOAD")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    allowed = tuple(getattr(module, "REQUIRED_OPERATIONS", ()))
    if operation not in allowed:
        raise RuntimeError("ERR_PRG_OPERATION_UNREGISTERED")
    function = getattr(module, operation, None)
    if not callable(function):
        raise RuntimeError("ERR_PRG_OPERATION_MISSING")
    return function(*args, **kwargs)


def report() -> dict[str, Any]:
    return {**identify(), "operations": list(REQUIRED_OPERATIONS), "execution_binding": "active-registry-only"}


def describe() -> str:
    return "PRG validates and executes only manifest-verified active registry bindings."

SPL_LANGUAGE_PATH = 'spl/SPL-PRG-001_v0.2.3.txt'
