#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations
import importlib.util, json, sys
from pathlib import Path
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
V=ROOT/"tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py"
spec=importlib.util.spec_from_file_location("stsf_validator_hexbytes",V); m=importlib.util.module_from_spec(spec); assert spec and spec.loader; spec.loader.exec_module(m)
checks=[]
def add(name,ok,detail=None): checks.append({"check":name,"status":"PASS" if ok else "FAIL","detail":detail})
pattern='pattern: `^(?:[a-f0-9]{2})+$`'
for name,path in [("root",ROOT/"std/STD-STSF-004_v7.8.23_reconstructed.txt"),("tool",ROOT/"tools/STD-VALIDATE-001_v0.1.5/std/STD-STSF-004_v7.8.23_reconstructed.txt")]:
    text=path.read_text(encoding="utf-8")
    add(f"{name}_schema_pair_pattern_count",text.count(pattern)==2,text.count(pattern))
    add(f"{name}_old_pattern_absent",'pattern: `^[a-f0-9]+$`' not in text)
    add(f"{name}_complete_byte_prose",text.count('each adjacent pair SHALL encode exactly one byte')==2,text.count('each adjacent pair SHALL encode exactly one byte'))
add("helper_even_accept",m._canonical_byte_sequence_hex_conforms("00ff"))
add("helper_odd_reject",not m._canonical_byte_sequence_hex_conforms("0"))
add("helper_empty_reject",not m._canonical_byte_sequence_hex_conforms(""))
add("helper_uppercase_reject",not m._canonical_byte_sequence_hex_conforms("0A"))
add("helper_nonhex_reject",not m._canonical_byte_sequence_hex_conforms("0g"))
out=m.run_canonical(str(ROOT/"tools/STD-VALIDATE-001_v0.1.5/fixtures/VALID_STSF_MINIMAL.txt"),canonical_evidence_mode="audit")
h=out.get("canonical_byte_sequence_hex")
expected=m.canonical_json(out.get("canonical_ast_json")).encode("utf-8")
add("generated_hex_complete_bytes",m._canonical_byte_sequence_hex_conforms(h),h)
add("generated_hex_roundtrip",bytes.fromhex(h)==expected if isinstance(h,str) else False,len(h) if isinstance(h,str) else None)
result={"package":"SYS-STSF-001_v0.1.51","scope":"canonical byte-sequence hexadecimal complete-byte encoding","status":"PASS" if all(c["status"]=="PASS" for c in checks) else "FAIL","check_count":len(checks),"checks":checks}
print(json.dumps(result,indent=2)); raise SystemExit(0 if result["status"]=="PASS" else 1)
