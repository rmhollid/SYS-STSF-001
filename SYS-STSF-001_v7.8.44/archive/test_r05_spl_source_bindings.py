#!/usr/bin/env python3
"""R05 exact-inventory SPL binding checks; no mutations."""
from __future__ import annotations
import base64
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]  # package root in candidate
PACKAGE_ROOT = Path(os.environ.get('STSF_R05_PACKAGE_ROOT', ROOT))
V = Path(os.environ.get('STSF_R05_VALIDATOR', PACKAGE_ROOT/'tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py'))
spec = importlib.util.spec_from_file_location('stsf_r05_validator', V)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

checks = []
def test(name, condition):
    checks.append((name, bool(condition)))
    if not condition: print('FAIL', name)

def source_entry(payload, rel):
    return next(x for x in payload['file_inventory'] if x.get('path') == rel)

def update(payload, rel, data):
    e=source_entry(payload, rel)
    e['content_bytes_base64']=base64.b64encode(data).decode('ascii')
    e['hash_value']=hashlib.sha256(data).hexdigest()

def defects(payload):
    return mod.validate_source_system_input(payload)['source_system_result']['defects']

def binding_defects(payload):
    return [x for x in defects(payload) if x['rule_id']=='VAL-STSF-026']

root=PACKAGE_ROOT
source=mod.build_source_system_input(root, binding=json.loads((root/'SOURCE_SYSTEM_BINDING.json').read_text()))
primary=source['parent_standard_path']
spl='spl/SPL-STSF-CORE-001_v0.2.14.txt'
raw=base64.b64decode(source_entry(source, spl)['content_bytes_base64'])
refs_std,refs_prg=mod._spl_declared_source_paths(raw)
test('current_STSF_source_declaration_found',bool(refs_std) and bool(refs_prg))
test('current_STSF_references_legacy_parent',refs_std != [primary])
actual=binding_defects(source)
test('current_STSF_mismatch_detected',any(spl in x['location'] for x in actual))
test('rule_major_correct',all(x['severity']=='MAJOR' and x['error_code']=='ERR_STSF_SPL_SOURCE_BINDING' for x in actual))
for other in ['spl/SPL-CMP-001_v1.1.0.txt','spl/SPL-PRG-001_v0.2.2.txt','spl/SPL-SPL-001_v0.3.1.txt']:
    test('valid_inventory_binding_'+other.split('/')[1],not any(other in x['location'] for x in actual))
fixed=copy.deepcopy(source)
update(fixed,spl,raw.replace(refs_std[0].encode(),primary.encode(),1))
test('correct_parent_avoids_STSF_binding_defect',not any(spl in x['location'] for x in binding_defects(fixed)))
missing_std=copy.deepcopy(source)
update(missing_std,spl,raw.replace(refs_std[0].encode(),b'std/STD-NOT-FOUND.txt',1))
test('missing_declared_STD_rejected',any(spl in x['location'] for x in binding_defects(missing_std)))
missing_prg=copy.deepcopy(source)
update(missing_prg,spl,raw.replace(refs_prg[0].encode(),b'prg/PRG-NOT-FOUND.py',1))
test('missing_declared_PRG_rejected',any(spl in x['location'] for x in binding_defects(missing_prg)))
no_parent=copy.deepcopy(source)
update(no_parent,spl,raw.replace(refs_std[0].encode(),b'no_parent',1))
test('no_parent_binding_rejected',any(spl in x['location'] for x in binding_defects(no_parent)))
no_prg=copy.deepcopy(source)
update(no_prg,spl,raw.replace(refs_prg[0].encode(),b'no_prg',1))
test('no_prg_binding_rejected',any(spl in x['location'] for x in binding_defects(no_prg)))
extra=copy.deepcopy(fixed)
extra_prg=b'prg/PRG-PRG-001_v0.2.1.py'
other=raw.replace(refs_std[0].encode(),primary.encode(),1).replace(refs_prg[0].encode(),refs_prg[0].encode()+b' and `'+extra_prg+b'`',1)
update(extra,spl,other)
test('multiple_PRG_associations_supported',not any(spl in x['location'] for x in binding_defects(extra)))
unknown=copy.deepcopy(fixed)
update(unknown,spl,b'no declared relationships\n')
test('unbound_SPl_rejected',any(spl in x['location'] for x in binding_defects(unknown)))
invalid=copy.deepcopy(source)
update(invalid,spl,b'\xff\xfeinvalid SPL\n')
d=defects(invalid)
test('invalid_utf8_reported_as_validation_defect',any(x['rule_id']=='VAL-STSF-025' for x in d))
test('invalid_utf8_not_claimed_bound',not any(x['rule_id']=='VAL-STSF-026' and spl in x['location'] for x in d))
unchanged=copy.deepcopy(source)
source_entry(unchanged,spl)['hash_value']='0'*64
test('tampered_digest_rejected',any('CONTENT_HASH' in x['observed'] for x in defects(unchanged)))
test('input_purity',source==mod.build_source_system_input(root, binding=json.loads((root/'SOURCE_SYSTEM_BINDING.json').read_text())))
print(json.dumps({'passed':sum(x[1] for x in checks),'total':len(checks),'failures':[x[0] for x in checks if not x[1]]}))
raise SystemExit(not all(c[1] for c in checks))
