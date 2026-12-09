#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
import sys

if not sys.flags.isolated:
    sys.stderr.write("ERR_STSF_PYTHON_ISOLATION: execute this package entrypoint directly; do not invoke it through python3.\n")
    raise SystemExit(78)
import base64, hashlib, importlib.util, json, pathlib, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
VALIDATOR_ROOT=ROOT/"tools/STD-VALIDATE-001_v0.1.5"
V=VALIDATOR_ROOT/"prg/PRG-VALIDATE-001_v0.1.26.py"
spec=importlib.util.spec_from_file_location("stsf_validate_011",V); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
source=m.build_source_system_input(VALIDATOR_ROOT)
checks=[]
def add(name,ok,detail=None): checks.append({"check":name,"ok":bool(ok),"detail":detail})
r=m.validate_source_system_input(source)
add("valid_spl_document_result_emitted",r.get("source_system_result",{}).get("spl_document_validation_result",{}).get("validity_classification")=="VALID",r.get("spl_document_validation_result"))
add("valid_source_system_has_no_source_defects",r.get("source_system_result",{}).get("source_system_validity_classification")=="VALID" and not r.get("source_system_result",{}).get("defects"),r)
mal=json.loads(json.dumps(source)); b=b"not an STSF document\n"; mal["spl_language_bytes_base64"]=m._encode_document_bytes_base64(b)
for e in mal["file_inventory"]:
    if e.get("path")==mal["spl_language_path"] and e.get("file_role")=="spl_language": e["hash_value"]=hashlib.sha256(b).hexdigest()
mr=m.validate_source_system_input(mal)
add("invalid_spl_is_critical",mr.get("source_system_result",{}).get("source_system_validity_classification")=="INVALID" and any(f.get("error_code")=="ERR_STSF_SPL_LANGUAGE_INVALID" and f.get("severity")=="CRITICAL" for f in mr.get("source_system_result",{}).get("defects",[])),mr.get("source_system_result",{}).get("defects"))
for field,name in (("parent_standard_path","missing_spl_parent_binding_major"),("prg_source_path","missing_spl_prg_binding_major")):
    x=json.loads(json.dumps(source)); raw=base64.b64decode(x["spl_language_bytes_base64"],validate=True); tok=x[field].encode(); alt=raw.replace(tok,b"x"*len(tok)); x["spl_language_bytes_base64"]=m._encode_document_bytes_base64(alt)
    for e in x["file_inventory"]:
        if e.get("path")==x["spl_language_path"] and e.get("file_role")=="spl_language": e["hash_value"]=hashlib.sha256(alt).hexdigest()
    xr=m.validate_source_system_input(x); add(name,xr.get("source_system_result",{}).get("source_system_compliance_classification")=="NON_COMPLIANT" and any(f.get("error_code")=="ERR_STSF_SPL_SOURCE_BINDING" and f.get("severity")=="MAJOR" for f in xr.get("source_system_result",{}).get("defects",[])),xr.get("source_system_result",{}).get("defects"))
std=(ROOT/"std/STD-STSF-004_v7.8.23_reconstructed.txt").read_text()
for token in ["VAL-STSF-025","VAL-STSF-026","spl_document_validation_result","validate `spl_language_bytes_base64` independently","SPL source binding validation SHALL validate"]: add("standard_contains_"+token[:24].replace(" ","_"),token in std)
res={"status":"PASS" if all(c["ok"] for c in checks) else "FAIL","check_count":len(checks),"checks":checks}
print(json.dumps(res,indent=2)); sys.exit(0 if res["status"]=="PASS" else 1)
