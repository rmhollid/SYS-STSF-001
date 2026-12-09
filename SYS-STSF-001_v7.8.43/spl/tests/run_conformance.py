#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
"""Native SPL language/compiler/runtime conformance runner."""
from __future__ import annotations

import hashlib
import json
import os
import sys

if not sys.flags.isolated:
    sys.stderr.write("ERR_STSF_PYTHON_ISOLATION: execute this package entrypoint directly; do not invoke it through python3.\n")
    raise SystemExit(78)
import tempfile
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
PRG = ROOT / "prg"
if str(PRG) not in sys.path:
    sys.path.insert(0, str(PRG))

from spl_core.compiler import canonical_json_bytes, check_source, compile_source, load_ir
from spl_core.errors import SPLError
from spl_core.runtime import HostRegistry, run_ir
from spl_core.stdlib import catalog_json

REQUIRED_REFERENCE = (
    "spl/reference/SPL-LANGUAGE-REFERENCE-001_v0.1.1_reconstructed.txt",
    "spl/reference/SPL-LEXICAL-REFERENCE-001_v0.1.1.txt",
    "spl/reference/SPL-GRAMMAR-REFERENCE-001_v0.1.1.txt",
    "spl/reference/SPL-TYPE-SEMANTICS-REFERENCE-001_v0.1.1.txt",
    "spl/reference/SPL-ERROR-REFERENCE-001_v0.1.1.txt",
    "spl/docs/SPL-USER-GUIDE-001_v0.1.1.txt",
    "spl/docs/SPL-COMPILER-RUNTIME-GUIDE-001_v0.1.1.txt",
    "spl/docs/SPL-TROUBLESHOOTING-001_v0.1.0.txt",
    "spl/stdlib/SPL-COMMON-FUNCTIONS-001_v0.1.1.txt",
    "spl/stdlib/SPL-COMMON-FUNCTIONS-001_v0.1.0.json",
    "spl/profiles/PRG-IR-PROFILE-001_v0.1.0_reconstructed.txt",
    "spl/profiles/PRG-RUNTIME-BINDING-001_v0.1.0_reconstructed.txt",
    "spl/profiles/SPL-IR-SCHEMA-001_v0.1.0.json",
    "spl/system/PRG-SPL-SYS-001_v1.0.1_reconstructed.txt",
    "spl/bootstrap/SPL-SELF-HOSTING-PLAN-001_v0.1.0.txt",
    "spl/reconstruction/SPL-RECONSTRUCTION-PROVENANCE-001_v0.1.0.txt",
    "spl/reconstruction/SPL-RECONSTRUCTION-LIMITS-001_v0.1.0.txt",
)


def _case(name: str, passed: bool, details: Any = None) -> dict[str, Any]:
    return {"case": name, "status": "PASS" if passed else "FAIL", "details": details}


def _error_code(exc: BaseException) -> str | None:
    return getattr(exc, "code", None)


def run() -> tuple[int, dict[str, Any]]:
    before = sorted(str(p.relative_to(ROOT)) for p in ROOT.rglob("*") if p.is_file())
    cases = json.loads((ROOT / "spl/fixtures/CONFORMANCE_CASES_v0.1.0.json").read_text(encoding="utf-8"))
    results: list[dict[str, Any]] = []

    missing = [rel for rel in REQUIRED_REFERENCE if not (ROOT / rel).is_file()]
    results.append(_case("reference_inventory", not missing, {"missing": missing, "required_count": len(REQUIRED_REFERENCE)}))

    stored_catalog = json.loads((ROOT / "spl/stdlib/SPL-COMMON-FUNCTIONS-001_v0.1.0.json").read_text(encoding="utf-8"))
    results.append(_case("common_function_catalog", stored_catalog == catalog_json(), {"module_count": len(stored_catalog.get("modules", []))}))

    accepted_pass = 0
    for item in cases["accepted"]:
        path = ROOT / item["path"]
        source = path.read_text(encoding="utf-8")
        checked = check_source(source, item["path"])
        passed = checked.get("status") == "PASS"
        runtime: dict[str, Any] | None = None
        if passed:
            try:
                ir_a = compile_source(source, item["path"])
                ir_b = compile_source(source, item["path"])
                passed = canonical_json_bytes(ir_a) == canonical_json_bytes(ir_b)
                golden = ROOT / "spl/fixtures/golden" / (path.stem + ".ir.json")
                passed = passed and golden.is_file() and golden.read_bytes() == canonical_json_bytes(ir_a) + b"\n"
                runtime = run_ir(ir_a, item["entry"], item["args"])
                for key in ("result", "state", "output"):
                    passed = passed and runtime.get(key) == item[key]
            except BaseException as exc:
                passed = False
                runtime = {"exception": type(exc).__name__, "code": _error_code(exc), "message": str(exc)}
        accepted_pass += int(passed)
        results.append(_case(f"accepted:{item['path']}", passed, {"check": checked, "runtime": runtime}))

    rejected_pass = 0
    for item in cases["rejected"]:
        path = ROOT / item["path"]
        checked = check_source(path.read_text(encoding="utf-8"), item["path"])
        code = ((checked.get("errors") or [{}])[0]).get("code")
        passed = checked.get("status") == "FAIL" and code == item["code"]
        rejected_pass += int(passed)
        results.append(_case(f"rejected:{item['path']}", passed, {"expected": item["code"], "actual": code}))

    runtime_pass = 0
    for item in cases["runtime_errors"]:
        path = ROOT / item["path"]
        source = path.read_text(encoding="utf-8")
        checked = check_source(source, item["path"])
        actual = None
        passed = checked.get("status") == "PASS"
        if passed:
            try:
                run_ir(compile_source(source, item["path"]), item["entry"], item["args"])
                passed = False
            except BaseException as exc:
                actual = _error_code(exc)
                passed = actual == item["code"]
        runtime_pass += int(passed)
        results.append(_case(f"runtime:{item['path']}", passed, {"expected": item["code"], "actual": actual}))

    external_source = """module conformance.host_boundary;\nexport { main };\neffect fn host_add(a: Int, b: Int) -> Int external verified\neffect fn main() -> Int { return host_add(2, 3); }\n"""
    external_ir = compile_source(external_source, "conformance/external.spl")
    registry = HostRegistry()
    registry.register("host_add", lambda a, b: a + b)
    external_ok = run_ir(external_ir, "main", [], registry).get("result") == 5
    missing_code = None
    try:
        run_ir(external_ir, "main", [], HostRegistry())
    except BaseException as exc:
        missing_code = _error_code(exc)
    external_ok = external_ok and missing_code == "ERR-PRG-SPL-012-003"
    results.append(_case("external_verified_boundary", external_ok, {"missing_binding_code": missing_code}))

    first = cases["accepted"][0]
    first_source = (ROOT / first["path"]).read_text(encoding="utf-8")
    first_ir = compile_source(first_source, first["path"])
    with tempfile.TemporaryDirectory(prefix="spl-conformance-") as tmp:
        path = Path(tmp) / "module.ir.json"
        path.write_bytes(canonical_json_bytes(first_ir) + b"\n")
        loaded_ok = load_ir(path) == first_ir
        tampered = dict(first_ir)
        tampered["module"] = "tampered.module"
        path.write_bytes(canonical_json_bytes(tampered) + b"\n")
        tamper_rejected = False
        try:
            load_ir(path)
        except ValueError:
            tamper_rejected = True
    results.append(_case("ir_integrity", loaded_ok and tamper_rejected, {"load": loaded_ok, "tamper_rejected": tamper_rejected}))

    after = sorted(str(p.relative_to(ROOT)) for p in ROOT.rglob("*") if p.is_file())
    residue = [rel for rel in after if "__pycache__" in rel or rel.endswith(".pyc")]
    results.append(_case("no_package_mutation", before == after and not residue, {"residue": residue}))

    passed_count = sum(item["status"] == "PASS" for item in results)
    payload = {
        "schema": "SPL_CONFORMANCE_RESULT/v1",
        "status": "PASS" if passed_count == len(results) else "FAIL",
        "language_profile": "SPL_CORE_1.0_RECONSTRUCTED",
        "compiler": "prg-comp-001_v0.1.0-reconstructed",
        "accepted": {"passed": accepted_pass, "total": len(cases["accepted"])},
        "rejected": {"passed": rejected_pass, "total": len(cases["rejected"])},
        "runtime_errors": {"passed": runtime_pass, "total": len(cases["runtime_errors"])},
        "checks": {"passed": passed_count, "total": len(results)},
        "results": results,
    }
    return (0 if payload["status"] == "PASS" else 1), payload


if __name__ == "__main__":
    code, payload = run()
    print(json.dumps(payload, indent=2, sort_keys=True))
    raise SystemExit(code)
