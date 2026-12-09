#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from pathlib import Path
import importlib.util,base64,hashlib,json,copy
root=Path(__file__).resolve().parents[1]
p=root/'tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py'
spec=importlib.util.spec_from_file_location('validator_r03_preview',p)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
binding=json.loads((root/'SOURCE_SYSTEM_BINDING.json').read_text())
s=m.build_source_system_input(root,binding)
results={}
def check(name,condition):
 results[name]=bool(condition);print(name,'PASS' if condition else 'FAIL');assert condition,name
check('descriptor_kept_18',len(binding)==18)
check('closed_input_fields',set(s)=={'system_root_name','file_inventory','runnable_entrypoint','human_access_document','std_container','prg_container','spl_container','cmp_container','parent_standard_path','target_stsf_version','archival_mode','materialized_integral_surface_paths'})
check('no_singular_fields',all(k not in s for k in ['prg_source_path','spl_language_path','prg_source_bytes_base64','spl_language_bytes_base64','parent_standard_document_bytes_base64']))
check('multi_prg_spl',sum(x['file_role']=='prg_source' for x in s['file_inventory'])>1 and sum(x['file_role']=='spl_language' for x in s['file_inventory'])>1)
base=m.validate_source_system_input(s)['source_system_result']
check('source_result_keys',set(base)=={'source_system_validity_classification','source_system_compliance_classification','defects','parent_document_validation_result','governing_document_validation_results'})
check('version_mismatch_noncompliant',base['source_system_compliance_classification']=='NON_COMPLIANT')
check('independent_std_results',sum(x['path'].startswith('std/') for x in base['governing_document_validation_results'])==4)
check('one_primary_result',sum(x['path']==s['parent_standard_path'] for x in base['governing_document_validation_results'])==1)
check('no_singular_field_error',not any('SOURCE_INPUT_REQUIRED' in x['observed'] for x in base['defects']))
copy_s=copy.deepcopy(s);copy_s['prg_source_path']=binding['prg_source_path']
res=m.validate_source_system_input(copy_s)['source_system_result']
check('reject_singular_in_logical',any('SOURCE_INPUT_CLOSED' in x['observed'] for x in res['defects']))
copy_s=copy.deepcopy(s);next(x for x in copy_s['file_inventory'] if x['file_role']=='cmp_component')['hash_value']='0'*64
res=m.validate_source_system_input(copy_s)['source_system_result']
check('tampered_cmp_rejected',any('SOURCE_CONTENT_HASH' in x['observed'] for x in res['defects']))
copy_s=copy.deepcopy(s);copy_s['file_inventory'].append(copy.deepcopy(copy_s['file_inventory'][0]))
res=m.validate_source_system_input(copy_s)['source_system_result']
check('duplicate_path_rejected',any('INVENTORY_DUPLICATE' in x['observed'] for x in res['defects']))
copy_s=copy.deepcopy(s);copy_s['file_inventory']=[x for x in copy_s['file_inventory'] if x['path']!=s['parent_standard_path']]
res=m.validate_source_system_input(copy_s)['source_system_result']
check('missing_primary_rejected',res['source_system_compliance_classification']=='NON_COMPLIANT' and any('PRIMARY_STD_CONTENT' in x['observed'] for x in res['defects']))
copy_s=copy.deepcopy(s);copy_s['file_inventory']=[x for x in copy_s['file_inventory'] if x['file_role']!='cmp_component']
res=m.validate_source_system_input(copy_s)['source_system_result']
check('missing_cmp_rejected',any('AUTHORITY_CONTAINER_EMPTY' in x['observed'] for x in res['defects']))
print('FOCUSED CHECKS:',sum(results.values()),'/',len(results))
