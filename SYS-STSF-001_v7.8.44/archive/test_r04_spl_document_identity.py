#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
"""Legacy-runtime regression: inventory-bound governing SPL documents.

Tests validation behavior only; no source, version, or schema mutations.
"""
from pathlib import Path
import importlib.util
import base64
import copy
import hashlib
import json

ROOT = Path(__file__).resolve().parents[1]
VPATH = ROOT / 'tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py'
spec = importlib.util.spec_from_file_location('validator_r04', VPATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
binding = json.loads((ROOT / 'SOURCE_SYSTEM_BINDING.json').read_text())
source = mod.build_source_system_input(ROOT, binding)
# Use the runtime's declared version ONLY as a test evaluation context
# so inherited 7.8.23 SPL content is not pre-invalidated by the
# explicit legacy-runtime/system-version mismatch. Package revision is separate.
source['target_stsf_version'] = mod.STSF_VERSION
SPL_PATH = 'spl/SPL-STSF-CORE-001_v0.2.14.txt'
SPL_GUIDE = 'spl/docs/SPL-USER-GUIDE-001_v0.1.0.txt'
checks = {}

def check(name, value):
    checks[name] = bool(value)
    print(f'{name}: {"PASS" if value else "FAIL"}')
    if not value:
        raise AssertionError(name)

def changed(path, raw):
    updated = copy.deepcopy(source)
    item = next(e for e in updated['file_inventory'] if e['path'] == path)
    item['content_bytes_base64'] = base64.b64encode(raw).decode('ascii')
    item['hash_value'] = hashlib.sha256(raw).hexdigest()
    return updated

def validate(item):
    return mod.validate_source_system_input(item)['source_system_result']

def spl_error(res, path):
    return any(d.get('rule_id') == 'VAL-STSF-025'
               and 'ERR_STSF_SPL_LANGUAGE_INVALID' in d.get('observed', '')
               and path in d.get('location', '')
               for d in res['defects'])

check('binding_all_18_fields_preserved', len(binding) == 18)
check('closed_input_no_singular_path_fields', 'spl_language_path' not in source and 'prg_source_path' not in source)
raw = base64.b64decode(next(e for e in source['file_inventory'] if e['path'] == SPL_PATH)['content_bytes_base64'])
base = validate(source)
paths = {e['path'] for e in base['governing_document_validation_results']}
check('governing_spl_selected', SPL_PATH in paths)
check('unrelated_spl_guide_excluded', SPL_GUIDE not in paths)
check('primary_std_selected', source['parent_standard_path'] in paths)
check('untampered_governing_spl_no_new_invalid_defect', not spl_error(base, SPL_PATH))

for label, modified in (
    ('all_nonstandard_bytes', b'not an STSF document\n'),
    ('heading_missing', raw.replace(b'# 1. DOCUMENT_METADATA\n', b'', 1)),
    ('invalid_utf8', b'\xff\n'),
    ('empty_document', b''),
):
    res = validate(changed(SPL_PATH, modified))
    doc = next((x['validation_result'] for x in res['governing_document_validation_results']
                if x['path'] == SPL_PATH), None)
    check(label + '_still_selected', doc is not None)
    check(label + '_critical_spl_defect', spl_error(res, SPL_PATH))
    check(label + '_source_system_invalid', res['source_system_validity_classification'] == 'INVALID')

# Misversioned STSF document stays listed and NON_COMPLIANT, but is not
# falsely called intrinsically invalid just because the version differs.
wrong_version = raw.replace(b'COMPATIBILITY: "STSF==7.8.23"', b'COMPATIBILITY: "STSF==7.8.22"', 1)
res = validate(changed(SPL_PATH, wrong_version))
doc = next((x['validation_result'] for x in res['governing_document_validation_results'] if x['path'] == SPL_PATH), {})
check('wrong_version_document_noncompliant', doc.get('compliance_classification') == 'NON_COMPLIANT')
check('wrong_version_not_intrinsic_invalid', not spl_error(res, SPL_PATH))

# A non-governing SPL guide remains outside canonical-document validation.
res = validate(changed(SPL_GUIDE, b'non-STSF guide text\n'))
check('guide_not_misclassified_as_governing', SPL_GUIDE not in {x['path'] for x in res['governing_document_validation_results']})
check('legacy_runtime_and_candidate_target_explicit', mod.STSF_VERSION == '7.8.23' and binding['target_stsf_version'] == '7.8.31')
print('R04 SPL DOCUMENT IDENTITY:', sum(checks.values()), '/', len(checks))
