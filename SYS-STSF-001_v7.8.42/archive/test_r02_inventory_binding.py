#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from pathlib import Path
import importlib.util,hashlib,json,base64,copy
root=Path(__file__).resolve().parents[1]
path=root/'tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py'
spec=importlib.util.spec_from_file_location('validator_inventory_preview',path)
mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
binding=json.loads((root/'SOURCE_SYSTEM_BINDING.json').read_text())
s=mod.build_source_system_input(root,binding=binding)
inv=s['file_inventory']
checks={}
def check(k,x): checks[k]=bool(x); print(k,'PASS' if x else 'FAIL'); assert x
check('complete_inventory',len(inv)>300)
check('no_duplicate_path',len({e['path'] for e in inv})==len(inv))
check('all_four_roles',all(any(e['file_role']==r for e in inv) for r in ['std_authority','prg_source','spl_language','cmp_component']))
check('root_entry_unique',sum(e['file_role']=='operator_entrypoint' for e in inv)==1)
check('access_unique',sum(e['file_role']=='human_access_document' for e in inv)==1)
check('full_byte_binding',all(base64.b64encode(base64.b64decode(e['content_bytes_base64'])).decode()==e['content_bytes_base64'] and hashlib.sha256(base64.b64decode(e['content_bytes_base64'])).hexdigest()==e['hash_value'] for e in inv if e['file_role'] in ['std_authority','prg_source','spl_language','cmp_component']))
check('descriptor_all_18_fields',len(binding)==18 and 'binding_limit' in binding and 'prg_source_path' in binding)
check('logical_input_cmp',s.get('cmp_container')=='cmp')
r=mod.validate_source_system_input(s)['source_system_result']
check('no_crash_logical_validation',r['source_system_compliance_classification']=='NON_COMPLIANT' and isinstance(r['defects'],list))
mut=copy.deepcopy(s)
x=next(e for e in mut['file_inventory'] if e['file_role']=='cmp_component')
x['hash_value']='0'*64
r=mod.validate_source_system_input(mut)['source_system_result']
check('tampered_cmp_rejected',any('SOURCE_CONTENT_HASH' in d['observed'] for d in r['defects']))
mut=copy.deepcopy(s);mut['file_inventory'].append(copy.deepcopy(mut['file_inventory'][0]))
r=mod.validate_source_system_input(mut)['source_system_result']
check('duplicate_path_rejected',any('INVENTORY_DUPLICATE' in d['observed'] for d in r['defects']))
mut=copy.deepcopy(s);mut['file_inventory']=[e for e in mut['file_inventory'] if e['file_role']!='cmp_component']
r=mod.validate_source_system_input(mut)['source_system_result']
check('missing_cmp_rejected',any('AUTHORITY_CONTAINER_EMPTY' in d['observed'] for d in r['defects']))
print('result',len(checks),'passed')
