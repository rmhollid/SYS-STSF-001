#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations
import importlib.util, json, shutil, tempfile, sys
if not sys.flags.isolated:
    sys.stderr.write("ERR_STSF_PYTHON_ISOLATION: execute this package entrypoint directly; do not invoke it through python3.\n")
    raise SystemExit(78)
from pathlib import Path
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
VPATH = ROOT / "tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py"
spec = importlib.util.spec_from_file_location("generic_validator_test", VPATH)
mod = importlib.util.module_from_spec(spec); assert spec.loader; spec.loader.exec_module(mod)
checks=[]
def check(name, condition, detail=None):
    checks.append({"name":name,"ok":bool(condition),"detail":detail}); assert condition, (name,detail)
core=mod.run_validate_source_system(str(ROOT))["source_system_result"]
check("core_valid", core["source_system_validity_classification"]=="VALID", core["defects"])
check("core_compliant", core["source_system_compliance_classification"]=="COMPLIANT", core["defects"])
own=mod.run_validate_source_system(str(ROOT/"tools/STD-VALIDATE-001_v0.1.5"))["source_system_result"]
check("validator_package_valid", own["source_system_validity_classification"]=="VALID", own["defects"])
check("generic_no_identity_constants", "STD-VALIDATE-001_v" not in mod.build_source_system_input.__code__.co_consts, repr(mod.build_source_system_input.__code__.co_consts))
with tempfile.TemporaryDirectory() as td:
    cp=Path(td)/"SYS-STSF-001_v0.1.51"; shutil.copytree(ROOT,cp)
    (cp/"rogue").mkdir()
    out=mod.run_validate_source_system(str(cp))["source_system_result"]
    check("unknown_top_level_rejected", out["source_system_compliance_classification"]=="NON_COMPLIANT" and any("UNKNOWN_ENTRY" in d["observed"] for d in out["defects"]), out["defects"])
with tempfile.TemporaryDirectory() as td:
    cp=Path(td)/"SYS-STSF-001_v0.1.51"; shutil.copytree(ROOT,cp)
    (cp/"SOURCE_SYSTEM_BINDING.json").unlink()
    out=mod.run_validate_source_system(str(cp))["source_system_result"]
    check("missing_descriptor_rejected", out["source_system_compliance_classification"]=="NON_COMPLIANT" and out["defects"], out["defects"])
print(json.dumps({"status":"PASS","checks":checks},indent=2))
