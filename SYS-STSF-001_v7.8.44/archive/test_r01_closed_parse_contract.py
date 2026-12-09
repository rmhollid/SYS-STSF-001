#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations
import base64, copy, importlib.util, json, pathlib, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
V=ROOT/'tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py'
spec=importlib.util.spec_from_file_location('r01_validator',V)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
checks={}
def check(k,value):checks[k]=bool(value)
raw=(ROOT/'tools/STD-VALIDATE-001_v0.1.5/fixtures/VALID_STSF_MINIMAL.txt').read_bytes()
p=m.parse_document(base64.b64encode(raw).decode('ascii'))
check('accepted_structural_input',p['structural_acceptance_status']=='STRUCTURALLY_ACCEPTED')
check('source_text_retained',p.get('normalized_document_text')==m.normalize_text(raw.decode('utf-8')))
check('parse_contract_closed',m.parse_document_output_conforms(p))
c=m.canonicalize_document(json.loads(json.dumps(p)))
check('fresh_roundtrip_has_hash',len(c.get('canonical_hash',''))==64)
check('source_text_absent_from_ast','normalized_document_text' not in c.get('canonical_ast_json',{}))
check('no_cache',not hasattr(m,'_PARSED_DOCUMENT_SOURCE_CACHE'))
try:m.canonicalize_document(p,document_text=raw.decode('utf-8'))
except TypeError:check('second_document_source_rejected',True)
else:check('second_document_source_rejected',False)
bad=copy.deepcopy(p);bad.pop('normalized_document_text');check('missing_text_rejected',m.canonicalize_document(bad).get('defects',[{}])[0].get('rule_id')=='VAL-STSF-006')
bad=copy.deepcopy(p);bad['normalized_document_text']+='unindexed text\n';check('inconsistent_text_rejected',m.canonicalize_document(bad).get('defects',[{}])[0].get('rule_id')=='VAL-STSF-006')
bad=copy.deepcopy(p);bad['section_inventory']['top_level_sections'][0]['start_line']=987654
check('inconsistent_inventory_rejected',m.canonicalize_document(bad).get('defects',[{}])[0].get('rule_id')=='VAL-STSF-006')
for name,blob in [('invalid_base64','@@@'),('invalid_utf8',base64.b64encode(b'\xff').decode('ascii'))]:
 rejected=m.parse_document(blob)
 check(name+'_empty_text',rejected.get('normalized_document_text')=='')
 check(name+'_rejected',rejected.get('structural_acceptance_status')=='STRUCTURALLY_REJECTED' and len(rejected['defects'])==1 and rejected['defects'][0]['rule_id']=='VAL-STSF-024')
crlf=raw.replace(b'\n',b'\r\n')
p2=m.parse_document(base64.b64encode(crlf).decode('ascii'))
check('crlf_normalization',p2.get('normalized_document_text')==m.normalize_text(raw.decode('utf-8')))
print(json.dumps({'status':'PASS' if all(checks.values()) else 'FAIL','checks':checks},indent=2))
raise SystemExit(0 if all(checks.values()) else 1)
