"""SPL source checking and deterministic canonical IR emission."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .errors import SPLError
from .parser import parse
from .semantic import analyze

COMPILER_ID = "prg-comp-001"
COMPILER_VERSION = "0.1.0-reconstructed"
IR_PROFILE = "PRG-IR-PROFILE-001_v0.1.0-reconstructed"
IR_SCHEMA = "SPL_CANONICAL_IR/v1"


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def compile_source(source: str, source_name: str = "<memory>") -> dict[str, Any]:
    source_bytes = source.encode("utf-8")
    ast = parse(source)
    analysis = analyze(ast)
    ir: dict[str, Any] = {
        "schema": IR_SCHEMA,
        "compiler": {"identifier": COMPILER_ID, "version": COMPILER_VERSION},
        "language": {"identifier": "SPL", "profile": "SPL_CORE_1.0_RECONSTRUCTED"},
        "ir_profile": IR_PROFILE,
        "source": {
            "name": source_name,
            "sha256": hashlib.sha256(source_bytes).hexdigest(),
            "byte_length": len(source_bytes),
        },
        "module": ast["module"],
        "ast": ast,
        "analysis": analysis.to_dict(),
    }
    ir["ir_sha256"] = hashlib.sha256(canonical_json_bytes(ir)).hexdigest()
    return ir


def check_source(source: str, source_name: str = "<memory>") -> dict[str, Any]:
    try:
        ir = compile_source(source, source_name)
        return {
            "status": "PASS",
            "source": source_name,
            "module": ir["module"],
            "source_sha256": ir["source"]["sha256"],
            "ir_sha256": ir["ir_sha256"],
            "errors": [],
        }
    except SPLError as exc:
        return {"status": "FAIL", "source": source_name, "errors": [exc.to_dict()]}
    except UnicodeError as exc:
        return {"status": "FAIL", "source": source_name, "errors": [{"code": "ERR-PRG-SPL-001", "message": str(exc)}]}


def compile_file(source_path: Path, output_path: Path | None = None) -> dict[str, Any]:
    source = source_path.read_text(encoding="utf-8")
    ir = compile_source(source, str(source_path))
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(canonical_json_bytes(ir) + b"\n")
    return ir


def load_ir(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if value.get("schema") != IR_SCHEMA:
        raise ValueError("unsupported SPL IR schema")
    supplied = value.get("ir_sha256")
    body = dict(value)
    body.pop("ir_sha256", None)
    expected = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
    if supplied != expected:
        raise ValueError("SPL IR hash mismatch")
    return value
