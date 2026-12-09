#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations
import importlib.util, json, subprocess, sys
from pathlib import Path
if not sys.flags.isolated: raise SystemExit(78)
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
V=ROOT/"tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py"
STD=ROOT/"std/STD-STSF-004_v7.8.23_reconstructed.txt"
FIX=ROOT/"tools/STD-VALIDATE-001_v0.1.5/fixtures/VALID_STSF_MINIMAL.txt"
spec=importlib.util.spec_from_file_location("validator_fourteenth",V); m=importlib.util.module_from_spec(spec); assert spec.loader; spec.loader.exec_module(m)
checks=[]
def add(name,ok,detail=None): checks.append({"check":name,"status":"PASS" if ok else "FAIL","detail":detail})
text=STD.read_text("utf-8")
add("input_schema_declares_mode","- canonical_evidence_mode" in text and "enum: [`standard`, `audit`]" in text)
standard=m.run_canonical(str(FIX),canonical_evidence_mode="standard")
audit=m.run_canonical(str(FIX),canonical_evidence_mode="audit")
add("standard_omits_hex","canonical_byte_sequence_hex" not in standard,sorted(standard))
add("audit_includes_hex","canonical_byte_sequence_hex" in audit,sorted(audit))
add("audit_hex_exact",audit.get("canonical_byte_sequence_hex")==m.canonical_json(audit["canonical_ast_json"]).encode("utf-8").hex(),audit.get("canonical_byte_sequence_hex"))
invalid=False
try: m.run_canonical(str(FIX),canonical_evidence_mode="bad")
except ValueError: invalid=True
add("invalid_mode_rejected",invalid)
cli_std=json.loads(subprocess.run([str(V),"canonical",str(FIX),"--mode","standard"],capture_output=True,text=True,check=True,env={"PATH":"/usr/local/bin:/usr/bin:/bin","LANG":"C","LC_ALL":"C"}).stdout)
cli_audit=json.loads(subprocess.run([str(V),"canonical",str(FIX),"--mode","audit"],capture_output=True,text=True,check=True,env={"PATH":"/usr/local/bin:/usr/bin:/bin","LANG":"C","LC_ALL":"C"}).stdout)
add("cli_standard_omits_hex","canonical_byte_sequence_hex" not in cli_std,sorted(cli_std))
add("cli_audit_includes_hex","canonical_byte_sequence_hex" in cli_audit,sorted(cli_audit))
parsed=m.parse_document(m._encode_document_bytes_base64(FIX.read_bytes()))
logical=m.canonicalize_document(parsed,canonical_evidence_mode="audit")
add("logical_interface_honors_request","canonical_byte_sequence_hex" in logical,sorted(logical))
result={"package":"SYS-STSF-001_v0.1.51","scope":"canonicalization audit request contract","status":"PASS" if all(c["status"]=="PASS" for c in checks) else "FAIL","check_count":len(checks),"checks":checks}
print(json.dumps(result,indent=2)); raise SystemExit(0 if result["status"]=="PASS" else 1)
