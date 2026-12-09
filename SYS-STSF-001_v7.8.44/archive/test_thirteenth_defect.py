#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations
import json, subprocess, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
VALIDATOR=ROOT/'tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py'
STANDARD=ROOT/'std/STD-STSF-004_v7.8.23_reconstructed.txt'
BLOCK="""requirement_record:
  requirement_id: `REQ-STSF-CORE-LAYER-001`
  statement: `A codebase-profile STSF document SHALL preserve the STD, PRG, and SPL core layer model and SHALL classify minimal operator roots, integral surfaces, PRG source bindings, and SPL source bindings according to this specification.`
  priority: `CRITICAL`
  rationale: `The corrected STSF architecture requires STD as the top block-content layer, PRG as the middle programming-function assembly layer, and SPL as the bottom programming-language layer, with independently validated and traceable source bindings while preserving existing STSF surfaces as integral content.`
  testability: `DETERMINISTIC`
  implementation_class: `core_layer_and_source_binding_validation`
  failure_code: `ERR_STSF_LAYER_AUTHORITY`
"""
def run(path:Path):
    cp=subprocess.run([str(VALIDATOR),'validate',str(path)],cwd=ROOT,env={'PATH':'/usr/local/bin:/usr/bin:/bin','LANG':'C','LC_ALL':'C'},capture_output=True,text=True,timeout=90)
    return cp.returncode,json.loads(cp.stdout)
checks=[]
def add(name,ok,detail=None): checks.append({'check':name,'status':'PASS' if ok else 'FAIL','detail':detail})
text=STANDARD.read_text('utf-8')
section_start=text.index('## 7.31 DECLARED_RECORD_INSTANCES')
req_start=text.index('\n### Requirement Records\n',section_start)
iface_start=text.index('\n### Interface Records\n',section_start)
block_start=text.index(BLOCK)
add('record_present_once',text.count(BLOCK)==1,text.count(BLOCK))
add('record_under_requirement_heading',req_start < block_start < iface_start,{'requirement_heading':req_start,'record':block_start,'interface_heading':iface_start})
rc,current=run(STANDARD)
vr=current.get('validation_result',{})
add('current_standard_compliant',rc==0 and vr.get('validity_classification')=='VALID' and vr.get('compliance_classification')=='COMPLIANT' and not vr.get('defects'),vr)
with tempfile.TemporaryDirectory() as td:
    wrong=Path(td)/'misplaced.txt'
    tampered=text.replace(BLOCK+'\n### Interface Records','### Interface Records',1)
    tampered=tampered.replace('### Validation Rule Records\n\n','### Validation Rule Records\n\n'+BLOCK+'\n',1)
    wrong.write_text(tampered,'utf-8')
    rc,bad=run(wrong)
    defects=bad.get('validation_result',{}).get('defects',[])
    placement=[d for d in defects if d.get('rule_id')=='VAL-STSF-010' and d.get('location')=='/record/requirements/REQ-STSF-CORE-LAYER-001/placement']
    add('misplaced_record_rejected',len(placement)==1,{'returncode':rc,'placement_defects':placement})
    add('misplaced_record_noncompliant',bad.get('validation_result',{}).get('compliance_classification')=='NON_COMPLIANT',bad.get('validation_result',{}))
    c=subprocess.run([str(VALIDATOR),'canonical',str(wrong)],cwd=ROOT,env={'PATH':'/usr/local/bin:/usr/bin:/bin','LANG':'C','LC_ALL':'C'},capture_output=True,text=True,timeout=90)
    cdata=json.loads(c.stdout)
    reqs=cdata.get('canonical_ast_json',{}).get('records',{}).get('requirements',[])
    add('misplaced_record_excluded_from_canonical_records',not any(r.get('requirement_id')=='REQ-STSF-CORE-LAYER-001' for r in reqs),reqs)
result={'package':'SYS-STSF-001_v0.1.51','scope':'intrinsic record semantic placement','status':'PASS' if all(c['status']=='PASS' for c in checks) else 'FAIL','checks':checks}
print(json.dumps(result,indent=2))
raise SystemExit(0 if result['status']=='PASS' else 1)
