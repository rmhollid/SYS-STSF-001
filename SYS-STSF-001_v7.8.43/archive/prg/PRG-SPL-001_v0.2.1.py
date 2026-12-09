#!/usr/bin/env python3
"""Operational SPL binding parser and resolver."""
from __future__ import annotations
import re, subprocess, sys
from pathlib import Path
from typing import Any

IDENTIFIER="PRG-SPL-001"
VERSION="0.2.1"
STATUS="DRAFT"
IMPLEMENTS_STD="STD-SPL-001_v0.3.0"
USES_SPL="SPL-SPL-001_v0.2.1"
REQUIRED_OPERATIONS=("parse_binding","validate_binding","resolve_runtime","resolve_entrypoint","execute_binding","normalize_result")
META_RE=re.compile(r'^([A-Z][A-Z0-9_]*):\s*"?([^"\n]+)"?\s*$')

def parse_binding(path: Path) -> dict[str,str]:
    data={}
    for line in path.read_text(encoding='utf-8').splitlines():
        m=META_RE.match(line.strip())
        if m: data[m.group(1).lower()]=m.group(2).strip()
        if line.startswith('# 2.'): break
    text=path.read_text(encoding='utf-8')
    def capture(label: str):
        m=re.search(rf'`([^`]*{re.escape(label)}[^`]*)`',text)
        return m.group(1) if m else ''
    data['document_path']=str(path)
    return data

def validate_binding(path: Path, root: Path, parent_prg: str, entrypoint: str) -> tuple[bool,list[str]]:
    record=parse_binding(path); errors=[]
    for key in ('identifier','version','compatibility'):
        if not record.get(key): errors.append(f'missing metadata: {key}')
    if record.get('compatibility')!='STSF==7.8.23': errors.append('compatibility mismatch')
    if not (root/'prg'/parent_prg).is_file(): errors.append(f'missing parent PRG: {parent_prg}')
    if not (root/entrypoint).is_file(): errors.append(f'missing entrypoint: {entrypoint}')
    return not errors,errors


def load_parent_registry(root: Path) -> dict[str,Any]:
    import json
    path=root/'registry/PARENT_STANDARD_REGISTRY.json'
    if not path.is_file(): raise FileNotFoundError(path)
    return json.loads(path.read_text(encoding='utf-8'))

def resolve_runtime(name: str='python3') -> str:
    if name not in ('python3','python'): raise RuntimeError('ERR_SPL_RUNTIME_UNAVAILABLE')
    return sys.executable

def resolve_entrypoint(root: Path, rel: str) -> Path:
    p=(root/rel).resolve(); rr=root.resolve()
    if rr not in p.parents and p!=rr: raise RuntimeError('ERR_SPL_AUTHORITY')
    if not p.is_file(): raise FileNotFoundError(rel)
    return p

def execute_binding(root: Path, entrypoint: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    ep=resolve_entrypoint(root,entrypoint)
    return subprocess.run([resolve_runtime(),str(ep),*args],capture_output=True,text=True,timeout=30)

def normalize_result(result: subprocess.CompletedProcess[str]) -> dict[str,Any]:
    return {'returncode':result.returncode,'stdout':result.stdout,'stderr':result.stderr}

def describe() -> str:
    return 'Operational SPL layer: parses, validates, resolves, executes, and normalizes declared local Python bindings.'
