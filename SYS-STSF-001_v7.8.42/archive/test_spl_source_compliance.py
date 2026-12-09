#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations
import base64, hashlib, importlib.util, json, sys
from pathlib import Path
if not sys.flags.isolated:
    raise SystemExit(78)
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
V=ROOT/'tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py'
spec=importlib.util.spec_from_file_location('stsf_validator_spl_compliance',V)
mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
source=mod.build_source_system_input(ROOT)
clean=mod.validate_source_system_input(source)['source_system_result']
assert clean['source_system_validity_classification']=='VALID'
assert clean['source_system_compliance_classification']=='COMPLIANT'
probe=json.loads(json.dumps(source))
raw=base64.b64decode(probe['spl_language_bytes_base64'],validate=True)
legacy=raw.replace(b'COMPATIBILITY: "STSF==7.8.23"',b'COMPATIBILITY: "STSF==7.8.22"',1)
assert legacy!=raw
probe['spl_language_bytes_base64']=base64.b64encode(legacy).decode('ascii')
for entry in probe['file_inventory']:
    if entry.get('path')==probe['spl_language_path'] and entry.get('file_role')=='spl_language':
        entry['hash_value']=hashlib.sha256(legacy).hexdigest()
result=mod.validate_source_system_input(probe)['source_system_result']
assert result['source_system_validity_classification']=='VALID', result
assert result['source_system_compliance_classification']=='NON_COMPLIANT', result
assert result['defects']==[], result
assert result['parent_document_validation_result']['compliance_classification']=='COMPLIANT', result
assert result['spl_document_validation_result']['validity_classification']=='VALID', result
assert result['spl_document_validation_result']['compliance_classification']=='NON_COMPLIANT', result
assert result['spl_document_validation_result']['exact_version_status']=='LEGACY', result
print(json.dumps({'status':'PASS','checks':8,'source_system_result':result},indent=2))
