#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations
import sys

if not sys.flags.isolated:
    sys.stderr.write("ERR_STSF_PYTHON_ISOLATION: execute this package entrypoint directly; do not invoke it through python3.\n")
    raise SystemExit(78)
import base64, importlib.util, json, pathlib, subprocess, sys, tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
V=ROOT/"tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py"
spec=importlib.util.spec_from_file_location("stsf_validate_contract",V); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
valid=ROOT/"tools/STD-VALIDATE-001_v0.1.5/fixtures/VALID_STSF_MINIMAL.txt"
checks=[]
def add(name,ok,detail=None): checks.append({"check":name,"ok":bool(ok),"detail":detail})
for mode in ("summary","standard","audit"):
    out=m.run_validate(str(valid),mode=mode)
    add("validate_outer_"+mode,set(out)=={"validation_output_mode", "validation_summary_result" if mode=="summary" else "validation_result"},sorted(out))
    inner=out.get("validation_summary_result") or out.get("validation_result") or {}
    add("validate_inner_mode_"+mode,inner.get("validation_output_mode")==mode and inner.get("canonical_evidence_mode")==mode,inner)
    add("validate_no_transport_"+mode,not ({"ok","action","status","failures"}&set(out)),sorted(out))
canon=m.run_canonical(str(valid),canonical_evidence_mode="standard"); add("canonical_exact_keys",set(canon)=={"canonical_ast_json","canonical_ast_digest","canonical_hash"},sorted(canon)); add("canonical_no_unrequested_hex","canonical_byte_sequence_hex" not in canon,canon)
audit=m.run_canonical(str(valid),canonical_evidence_mode="audit"); add("canonical_audit_exact_keys",set(audit)=={"canonical_ast_json","canonical_ast_digest","canonical_hash","canonical_byte_sequence_hex"},sorted(audit)); add("canonical_audit_hex_exact",audit.get("canonical_byte_sequence_hex")==m.canonical_json(audit["canonical_ast_json"]).encode("utf-8").hex(),audit.get("canonical_byte_sequence_hex"))
parsed=m.parse_document(m._encode_document_bytes_base64(valid.read_bytes())); ast=m.canonicalize_document(parsed); h=ast["canonical_hash"]
g=m.generate_current_state_artifacts(ast["canonical_ast_json"],[],h); add("artifact_exact_keys",set(g)=={"request_results","generated_artifacts","defects"},sorted(g))
source=m.run_validate_source_system(str(ROOT/"tools/STD-VALIDATE-001_v0.1.5")); add("source_outer_exact",set(source)=={"source_system_result"},sorted(source)); sr=source.get("source_system_result",{}); add("source_inner_closed",set(sr)<={"source_system_validity_classification","source_system_compliance_classification","defects","parent_document_validation_result","spl_document_validation_result"},sorted(sr))
required={"defect_id","rule_id","severity","location","message","expected","observed","error_code","remediation_class","auto_fix_allowed"}; add("source_defect_schema",all(set(d)==required for d in sr.get("defects",[])),sr.get("defects"))
cmd=[str(V),"validate",str(valid)]; cli=json.loads(subprocess.run(cmd,capture_output=True,text=True,check=True,env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}).stdout); add("cli_validate_exact",set(cli)=={"validation_output_mode","validation_result"},sorted(cli))
cmd=[str(V),"validate-source-system",str(ROOT/"tools/STD-VALIDATE-001_v0.1.5")]; cli2=json.loads(subprocess.run(cmd,capture_output=True,text=True,check=True,env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}).stdout); add("cli_source_exact",set(cli2)=={"source_system_result"},sorted(cli2))
res={"status":"PASS" if all(c["ok"] for c in checks) else "FAIL","check_count":len(checks),"checks":checks}; print(json.dumps(res,indent=2)); sys.exit(0 if res["status"]=="PASS" else 1)
