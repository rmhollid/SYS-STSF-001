#!/usr/bin/env python3
"""STSF root authority program for the v0.1.24 four-layer source model."""
from __future__ import annotations
import json
from pathlib import Path

PROGRAM_ID="PRG-STSF-CORE-001"
PROGRAM_VERSION="0.1.15"
IMPLEMENTS_STD="STD-STSF-004_v7.8.23"
USES_SPL="SPL-STSF-CORE-001_v0.2.1"
REQUIRED_DIRECTORIES=("std","prg","spl","cmp","registry","tools","validation","reports","archive")
REQUIRED_ENTRYPOINTS=("stsf.py","std.py","prg.py","spl.py","cmp.py")
REQUIRED_REGISTRIES=("PARENT_STANDARD_REGISTRY.json","TOOLS_REGISTRY.json")

def package_root() -> Path: return Path(__file__).resolve().parents[1]

def identify() -> dict[str,str]:
    return {'identifier':PROGRAM_ID,'version':PROGRAM_VERSION,'implements_std':IMPLEMENTS_STD,'uses_spl':USES_SPL}

def describe() -> str:
    return 'STSF root authority over the operational chain STD -> PRG -> SPL -> CMP.'

def trace() -> dict[str,object]:
    return {'authority':'STD-STSF-004_v7.8.23','layers':['STD','PRG','SPL','CMP'],'entrypoints':list(REQUIRED_ENTRYPOINTS)}

def validate(root: Path|None=None) -> tuple[bool,list[str]]:
    root=root or package_root(); errors=[]
    for d in REQUIRED_DIRECTORIES:
        if not (root/d).is_dir(): errors.append(f'missing directory: {d}')
    for f in REQUIRED_ENTRYPOINTS:
        if not (root/f).is_file(): errors.append(f'missing entrypoint: {f}')
    for f in REQUIRED_REGISTRIES:
        if not (root/'registry'/f).is_file(): errors.append(f'missing registry: {f}')
    reg=root/'registry/PARENT_STANDARD_REGISTRY.json'
    if reg.is_file():
        try:
            data=json.loads(reg.read_text())
            if data.get('layer_order') != ['STD','PRG','SPL','CMP']:
                errors.append('invalid layer order')
            families=data.get('families',{})
            for name in ('STSF','PRG','SPL','CMP'):
                if name not in families: errors.append(f'missing family: {name}')
                elif set(families[name]) != {'STD','PRG','SPL','ENTRYPOINT','ADAPTER'}:
                    errors.append(f'invalid family record: {name}')
        except Exception as e: errors.append(f'invalid parent registry: {e}')
    for forbidden in ('AUTHORITY_REGISTRY.json','LAYER_REGISTRY.json','FAMILY_REGISTRY.json','ACTIVE_ARTIFACTS.json'):
        if (root/'registry'/forbidden).exists(): errors.append(f'forbidden separated registry: {forbidden}')
    return not errors,errors

def report(root: Path|None=None) -> dict[str,object]:
    ok,errors=validate(root); return {**identify(),'status':'PASS' if ok else 'FAIL','errors':errors,'trace':trace()}
