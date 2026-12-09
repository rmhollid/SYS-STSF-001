#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations
import importlib.util, json, sys
from pathlib import Path
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
V=ROOT/"tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py"
spec=importlib.util.spec_from_file_location("stsf_validator_relative_path",V); m=importlib.util.module_from_spec(spec); assert spec and spec.loader; spec.loader.exec_module(m)
checks=[]
def add(name,ok,detail=None): checks.append({"check":name,"status":"PASS" if ok else "FAIL","detail":detail})
old='pattern: `^(?!/)(?!\\./)(?!.*(?:^|/)\\.{1,2}(?:/|$))[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+$`'
new='pattern: `^(?!/)(?!\\./)(?!.*(?:^|/)\\.{1,2}(?:/|$))[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$`'
for label,path in [("root",ROOT/"std/STD-STSF-004_v7.8.23_reconstructed.txt"),("tool",ROOT/"tools/STD-VALIDATE-001_v0.1.5/std/STD-STSF-004_v7.8.23_reconstructed.txt")]:
 t=path.read_text(encoding="utf-8")
 add(label+"_new_pattern_count",t.count(new)==6,t.count(new))
 add(label+"_old_pattern_absent",old not in t)
 add(label+"_single_component_prose","a forward slash is a separator and is not required for a single-component relative path" in t)
for value,expected in [("canonical.json",True),("artifacts/canonical.json",True),("/canonical.json",False),("./canonical.json",False),("artifacts/../canonical.json",False),("artifacts/./canonical.json",False),("artifacts//canonical.json",False),("artifacts/",False),("artifacts\\canonical.json",False),("",False)]:
 add("path_"+value.replace("/","_").replace("\\","_") if value else "path_empty",m._relative_artifact_path_conforms(value)==expected,{"value":value,"expected":expected})
record={"artifact_id":"ART-STSF-SINGLE","artifact_type":"report","required":True,"path_pattern":"report.json","generation_source":"artifact_records"}
add("single_component_artifact_record_accept",m.validate_record_fields("artifacts",record))
record["path_pattern"]="../report.json"
add("traversal_artifact_record_reject",not m.validate_record_fields("artifacts",record))
result={"package":"SYS-STSF-001_v0.1.51","scope":"relative path single-component schema repair","status":"PASS" if all(c["status"]=="PASS" for c in checks) else "FAIL","check_count":len(checks),"checks":checks}
print(json.dumps(result,indent=2)); raise SystemExit(0 if result["status"]=="PASS" else 1)
