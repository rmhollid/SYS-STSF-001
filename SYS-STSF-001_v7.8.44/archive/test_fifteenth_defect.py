#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations
import importlib.util, json, subprocess, sys
from pathlib import Path
if not sys.flags.isolated: raise SystemExit(78)
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
V=ROOT/"tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py"
STD=ROOT/"std/STD-STSF-004_v7.8.23_reconstructed.txt"
spec=importlib.util.spec_from_file_location("validator_fifteenth",V); m=importlib.util.module_from_spec(spec); assert spec.loader; spec.loader.exec_module(m)
checks=[]
def add(name,ok,detail=None): checks.append({"check":name,"status":"PASS" if ok else "FAIL","detail":detail})
text=STD.read_text("utf-8")
for phrase in ["same final canonical defect array","exact `location` string","Unicode scalar-value order","SHALL NOT be truncated"]: add("standard_"+phrase.split()[0].lower()+"_"+str(len(checks)),phrase in text)
base={"structural_acceptance_status":"STRUCTURALLY_ACCEPTED","validity_classification":"INVALID","compliance_classification":"NON_COMPLIANT","exact_version_status":"EXACT_VERSION","archival_status":"ACTIVE_EVALUATION","hash_computation_status":"SUCCEEDED","validation_output_mode":"standard","canonical_evidence_mode":"standard","canonical_hash":"0"*64,"canonical_ast_digest":"0"*64}
def d(rule,loc,msg,obs,rem="STRUCTURAL"): return m.build_defect(rule_id=rule,location=loc,message=msg,expected="expected",observed=obs,remediation_class=rem,auto_fix_allowed=False)
a=d("VAL-STSF-001","/metadata/A","critical","a")
b=d("VAL-STSF-010","/metadata/A","major","b","SEMANTIC")
z=d("VAL-STSF-011","/metadata/Z","major-z","z")
summary=m._shape_validation({**base,"defects":[z,b,a,b]},"summary")["validation_summary_result"]
add("exact_grouping",summary["defect_location_evidence"]==[{"location":"/metadata/A","highest_severity":"CRITICAL","count":2},{"location":"/metadata/Z","highest_severity":"MAJOR","count":1}],summary["defect_location_evidence"])
add("severity_counts_distinct",summary["defect_counts_by_severity"]=={"CRITICAL":1,"MAJOR":2,"MINOR":0,"INFORMATIONAL":0},summary["defect_counts_by_severity"])
many=[d("VAL-STSF-010",f"/metadata/K{i:03d}",f"m{i}",f"o{i}","SEMANTIC") for i in range(80)]
many_summary=m._shape_validation({**base,"defects":many},"summary")["validation_summary_result"]
add("no_truncation",len(many_summary["defect_location_evidence"])==80 and many_summary["defect_location_evidence"][0]["location"]=="/metadata/K000" and many_summary["defect_location_evidence"][-1]["location"]=="/metadata/K079",len(many_summary["defect_location_evidence"]))
empty=m._shape_validation({**base,"defects":[]},"summary")["validation_summary_result"]
add("empty_exact",empty["defect_location_evidence"]==[] and empty["defect_counts_by_severity"]=={"CRITICAL":0,"MAJOR":0,"MINOR":0,"INFORMATIONAL":0},empty)
invalid_fixture=ROOT/"tools/STD-VALIDATE-001_v0.1.5/fixtures/INVALID_STSF_MALFORMED.txt"
cli=json.loads(subprocess.run([str(V),"validate",str(invalid_fixture),"--mode","summary"],capture_output=True,text=True,check=False,env={"PATH":"/usr/local/bin:/usr/bin:/bin","LANG":"C","LC_ALL":"C"}).stdout)
cli_summary=cli.get("validation_summary_result",{})
add("cli_summary_closed_shape","defects" not in cli_summary and set(cli)=={"validation_output_mode","validation_summary_result"},cli)
cli_locations=cli_summary.get("defect_location_evidence",[])
add("cli_summary_order_and_counts",[e.get("location") for e in cli_locations]==sorted(e.get("location") for e in cli_locations) and sum(cli_summary.get("defect_counts_by_severity",{}).values())==sum(e.get("count",0) for e in cli_locations),{"locations":cli_locations,"counts":cli_summary.get("defect_counts_by_severity")})
result={"package":"SYS-STSF-001_v0.1.51","scope":"summary defect-location grouping ordering deduplication and truncation","status":"PASS" if all(c["status"]=="PASS" for c in checks) else "FAIL","check_count":len(checks),"checks":checks}
print(json.dumps(result,indent=2)); raise SystemExit(0 if result["status"]=="PASS" else 1)
