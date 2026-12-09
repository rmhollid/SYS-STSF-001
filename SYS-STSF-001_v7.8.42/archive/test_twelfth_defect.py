#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
import sys

if not sys.flags.isolated:
    sys.stderr.write("ERR_STSF_PYTHON_ISOLATION: execute this package entrypoint directly; do not invoke it through python3.\n")
    raise SystemExit(78)
import base64, importlib.util, json, pathlib, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
V=ROOT/"tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py"
spec=importlib.util.spec_from_file_location("stsf_validate_012",V); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
raw=(ROOT/"std/STD-STSF-004_v7.8.23_reconstructed.txt").read_bytes(); b64=m._encode_document_bytes_base64(raw); parsed=m.parse_document(b64); canon=m.canonicalize_document(parsed); ast=canon["canonical_ast_json"]; h=canon["canonical_hash"]
checks=[]
def add(name,ok,detail=None): checks.append({"check":name,"ok":bool(ok),"detail":detail})
expected=sorted(m.CANONICAL_VALIDATION_RULE_SPECS); records=ast["records"]["validation_rules"]; observed=sorted(r["rule_id"] for r in records)
add("record_count_26",len(records)==26,len(records)); add("record_ids_exact",observed==expected,{"expected":expected,"observed":observed}); add("record_ids_unique",len(set(observed))==26,observed)
add("record_fields_match",all((r["severity"],r["error_code"])==m.CANONICAL_VALIDATION_RULE_SPECS[r["rule_id"]] for r in records),records)
g=m.generate_current_state_artifacts(ast,["ART-STSF-CURRENT-STATE-005"],h); payload=g["generated_artifacts"][0]; obj=json.loads(base64.b64decode(payload["content_base64"],validate=True).decode("utf-8")); generated=obj["validation_rules"]
add("generated_index_count_26",len(generated)==26,len(generated)); add("generated_index_exact_ids",sorted(r["rule_id"] for r in generated)==expected,generated); add("generated_index_integrity",payload["byte_length"]==len(base64.b64decode(payload["content_base64"],validate=True)),payload)
for mode in ("missing","extra","mismatch"):
    x=json.loads(json.dumps(ast)); rr=x["records"]["validation_rules"]
    if mode=="missing": rr.pop(0)
    elif mode=="extra": rr.append({"rule_id":"VAL-STSF-999","severity":"MAJOR","assertion":"x","failure_condition":"x","error_code":"ERR_STSF_EXTRA_RULE"})
    else: rr[0]["severity"]="MAJOR"
    ctx=m.ValidationContext(); m.validate_codebase_profile(x["metadata"],x["records"],ctx)
    add(mode+"_projection_rejected",any(d.get("rule_id")=="VAL-STSF-010" and d.get("location")=="/record/validation_rules" for d in ctx.defects),ctx.defects)
text=raw.decode("utf-8")
for rid in [f"VAL-STSF-{i:03d}" for i in list(range(1,10))+list(range(13,16))]: add("standard_record_"+rid,text.count(f"rule_id: `{rid}`")==1,text.count(f"rule_id: `{rid}`"))
res={"status":"PASS" if all(c["ok"] for c in checks) else "FAIL","check_count":len(checks),"checks":checks}
print(json.dumps(res,indent=2)); sys.exit(0 if res["status"]=="PASS" else 1)
