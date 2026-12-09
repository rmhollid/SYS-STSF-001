#!/usr/bin/env python3
"""Operational PRG-layer authority and binding validator."""
from __future__ import annotations
import importlib.util
from pathlib import Path
from typing import Any

IDENTIFIER = "PRG-PRG-001"
VERSION = "0.2.0"
STATUS = "DRAFT"
IMPLEMENTS_STD = "STD-PRG-001_v0.3.0"
USES_SPL = "SPL-PRG-001_v0.2.1"
REQUIRED_OPERATIONS = ("identify", "validate_definition", "validate_binding", "resolve_spl", "execute", "report")

def identify() -> dict[str,str]:
    return {"identifier": IDENTIFIER, "version": VERSION, "implements_std": IMPLEMENTS_STD, "uses_spl": USES_SPL}

def validate_definition(record: dict[str, Any]) -> tuple[bool,list[str]]:
    required=("identifier","version","implements_std","uses_spl","entrypoint")
    errors=[f"missing field: {k}" for k in required if not record.get(k)]
    return not errors, errors

def validate_binding(record: dict[str, Any], root: Path) -> tuple[bool,list[str]]:
    ok,errors=validate_definition(record)
    for key in ("implements_std","uses_spl","entrypoint"):
        rel=record.get(key+"_path") if key != "entrypoint" else record.get("entrypoint")
        if rel and not (root/rel).is_file(): errors.append(f"missing binding path: {rel}")
    return not errors, errors

def resolve_spl(root: Path) -> Path:
    matches=list((root/'spl').glob(f'{USES_SPL}.txt'))
    if len(matches)!=1: raise FileNotFoundError(USES_SPL)
    return matches[0]

def execute(module_path: Path, operation: str, *args: Any, **kwargs: Any) -> Any:
    spec=importlib.util.spec_from_file_location(module_path.stem,module_path)
    if spec is None or spec.loader is None: raise RuntimeError(f"cannot load {module_path}")
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    fn=getattr(module,operation,None)
    if not callable(fn): raise AttributeError(operation)
    return fn(*args,**kwargs)

def report() -> dict[str,Any]:
    return {**identify(),"operations":list(REQUIRED_OPERATIONS)}

def describe() -> str:
    return "Operational PRG layer authority: validates definitions, resolves SPL bindings, and executes declared operations."
