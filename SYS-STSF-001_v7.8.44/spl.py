#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
"""Manifest-first SPL language, compiler, reference-runtime, and binding CLI."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys

if not sys.flags.isolated:
    sys.stderr.write("ERR_STSF_PYTHON_ISOLATION: execute this package entrypoint directly; do not invoke it through python3.\n")
    raise SystemExit(78)
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
PACKAGE = "SYS-STSF-001_v7.8.44"
VERSION = "7.8.44"
KERNEL = ROOT / "stsf.py"
DOCUMENT_TARGET_VERSION = "7.8.31"
META_RE = re.compile(r'^([A-Z][A-Z0-9_]*):\s*"?([^"\n]+)"?\s*$')
SUBORDINATE_RE = re.compile(r"This binding is subordinate to `([^`]+)` and `([^`]+)`\.")
ENTRYPOINT_RE = re.compile(r"The binding resolves through `([^`]+)`")
ADAPTER_RE = re.compile(r"active host adapter(?: is)? `([^`]+)`")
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


def _verify_manifest(root: Path) -> list[str]:
    """Pin the local kernel bytes, then use its single admission implementation."""
    kernel = ROOT / "stsf.py"
    checksum = ROOT / "MANIFEST.sha256"
    if kernel.is_symlink() or not kernel.is_file() or checksum.is_symlink() or not checksum.is_file():
        return ["MANIFEST_KERNEL_UNSAFE"]
    try:
        rows = checksum.read_text(encoding="utf-8").splitlines()
        matches = [line.split("  ", 1)[0] for line in rows
                   if "  " in line and line.split("  ", 1)[1] == "stsf.py"]
        source = kernel.read_bytes()
        if len(matches) != 1 or len(matches[0]) != 64 or any(c not in "0123456789abcdef" for c in matches[0]) or hashlib.sha256(source).hexdigest() != matches[0]:
            return ["MANIFEST_HASH_FAILURE:stsf.py"]
        namespace = {"__name__": "stsf_admission", "__file__": str(kernel)}
        exec(compile(source, str(kernel), "exec"), namespace)
        return namespace["_verify_manifest"](root)
    except (OSError, UnicodeError, ValueError, SyntaxError, KeyError) as error:
        return ["MANIFEST_KERNEL_LOAD_FAILURE:" + type(error).__name__]



def _manifest_gate() -> bool:
    errors = _verify_manifest(ROOT)
    if errors:
        print(json.dumps({"layer": "SPL", "status": "FAIL", "gate": "MANIFEST_FIRST", "errors": errors}, indent=2))
        return False
    return True


def _binding_record(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    record: dict[str, str] = {}
    for line in text.splitlines():
        match = META_RE.match(line.strip())
        if match:
            record[match.group(1)] = match.group(2).strip()
        if line.startswith("# 2."):
            break
    subordinate = SUBORDINATE_RE.search(text)
    if subordinate:
        record["PARENT_STD_PATH"] = subordinate.group(1)
        record["PARENT_PRG_PATH"] = subordinate.group(2)
    entrypoint = ENTRYPOINT_RE.search(text)
    if entrypoint:
        record["ENTRYPOINT"] = entrypoint.group(1)
    adapter = ADAPTER_RE.search(text)
    if adapter:
        record["ADAPTER"] = adapter.group(1)
    return record


def _load_language_modules():
    prg_dir = str(ROOT / "prg")
    if prg_dir not in sys.path:
        sys.path.insert(0, prg_dir)
    from spl_core import compiler, runtime, stdlib
    return compiler, runtime, stdlib


def _read_args(value: str) -> list[Any]:
    parsed = json.loads(value)
    if not isinstance(parsed, list):
        raise ValueError("--args must be a JSON array")
    return parsed


def _document_result_passed(result: subprocess.CompletedProcess[str]) -> bool:
    if result.returncode != 0:
        return False
    try:
        envelope = json.loads(result.stdout)
        value = envelope.get("validation_summary_result")
        return isinstance(value, dict) and all(value.get(key) == expected for key, expected in {
            "structural_acceptance_status": "STRUCTURALLY_ACCEPTED",
            "validity_classification": "VALID",
            "compliance_classification": "COMPLIANT",
            "exact_version_status": "EXACT_VERSION",
            "archival_status": "ACTIVE_EVALUATION",
            "hash_computation_status": "SUCCEEDED",
        }.items())
    except (ValueError, AttributeError):
        return False


def validate() -> int:
    if not _manifest_gate():
        return 1
    registry = json.loads((ROOT / "registry/PARENT_STANDARD_REGISTRY.json").read_text(encoding="utf-8"))
    results: list[dict[str, object]] = []
    ok = True
    active_paths = {str(path.relative_to(ROOT)) for path in (ROOT / "spl").glob("SPL-*.txt")}
    registered_paths = {record["SPL"] for record in registry["families"].values()}
    if active_paths != registered_paths:
        results.append({"family": "ACTIVE_SET", "status": "FAIL", "errors": ["registered SPL set mismatch"]})
        ok = False
    for family, record in registry["families"].items():
        path = ROOT / record["SPL"]
        errors: list[str] = []
        try:
            result = subprocess.run(
                [str(KERNEL), "validate-document", str(path), "--mode", "summary", "--target-stsf-version", DOCUMENT_TARGET_VERSION],
                cwd=ROOT,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            if not _document_result_passed(result):
                errors.append("strict document validation failed")
        except subprocess.TimeoutExpired:
            errors.append("strict document validation timeout")
        binding = _binding_record(path)
        if binding.get("IDENTIFIER") != path.stem.split("_v", 1)[0]:
            errors.append("identifier mismatch")
        if binding.get("PARENT_STD_PATH") != record["STD"]:
            errors.append("parent STD path mismatch")
        if binding.get("PARENT_PRG_PATH") != record["PRG"]:
            errors.append("parent PRG path mismatch")
        if binding.get("ENTRYPOINT") != record["ENTRYPOINT"]:
            errors.append("entrypoint path mismatch")
        if record["ADAPTER"] is not None and binding.get("ADAPTER") != record["ADAPTER"]:
            errors.append("adapter path mismatch")
        passed = not errors
        ok = ok and passed
        results.append({"family": family, "status": "PASS" if passed else "FAIL", "errors": errors})

    missing = [rel for rel in REQUIRED_REFERENCE if not (ROOT / rel).is_file()]
    reference_ok = not missing
    ok = ok and reference_ok
    results.append({"family": "SPL_REFERENCE", "status": "PASS" if reference_ok else "FAIL", "errors": [f"missing:{x}" for x in missing]})

    conformance = subprocess.run(
        [str(ROOT / "spl/tests/run_conformance.py")],
        cwd=ROOT,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    try:
        conformance_payload = json.loads(conformance.stdout)
    except Exception:
        conformance_payload = {"status": "FAIL", "stdout": conformance.stdout, "stderr": conformance.stderr}
    conformance_ok = conformance.returncode == 0 and conformance_payload.get("status") == "PASS"
    ok = ok and conformance_ok
    results.append({"family": "SPL_LANGUAGE", "status": "PASS" if conformance_ok else "FAIL", "errors": [] if conformance_ok else [conformance_payload]})

    print(json.dumps({"layer": "SPL", "status": "PASS" if ok else "FAIL", "results": results}, indent=2, sort_keys=True))
    return 0 if ok else 1


def command_check(path: Path) -> int:
    if not _manifest_gate():
        return 1
    compiler, _, _ = _load_language_modules()
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        result = {
            "status": "FAIL",
            "source": str(path),
            "errors": [{"code": "ERR_SPL_CHECK", "message": str(exc)}],
        }
    else:
        result = compiler.check_source(source, str(path))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("status") == "PASS" else 1


def command_compile(path: Path, output: Path | None) -> int:
    if not _manifest_gate():
        return 1
    compiler, _, _ = _load_language_modules()
    try:
        ir = compiler.compile_file(path, output)
    except Exception as exc:
        payload = exc.to_dict() if hasattr(exc, "to_dict") else {"code": "ERR_SPL_COMPILE", "message": str(exc)}
        print(json.dumps({"status": "FAIL", "error": payload}, indent=2, sort_keys=True))
        return 1
    if output is None:
        sys.stdout.buffer.write(compiler.canonical_json_bytes(ir) + b"\n")
    else:
        print(json.dumps({"status": "PASS", "source": str(path), "output": str(output), "ir_sha256": ir["ir_sha256"]}, indent=2, sort_keys=True))
    return 0


def command_run(path: Path, entry: str, args: list[Any], is_ir: bool) -> int:
    if not _manifest_gate():
        return 1
    compiler, runtime, _ = _load_language_modules()
    try:
        ir = compiler.load_ir(path) if is_ir else compiler.compile_source(path.read_text(encoding="utf-8"), str(path))
        result = runtime.run_ir(ir, entry, args)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except Exception as exc:
        payload = exc.to_dict() if hasattr(exc, "to_dict") else {"code": "ERR_SPL_RUNTIME", "message": str(exc)}
        print(json.dumps({"status": "FAIL", "error": payload}, indent=2, sort_keys=True))
        return 1


def command_self_test() -> int:
    if not _manifest_gate():
        return 1
    result = subprocess.run(
        [str(ROOT / "spl/tests/run_conformance.py")],
        cwd=ROOT,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
        check=False,
    )
    return result.returncode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="spl.py", description="SPL language reference, compiler, conformance checker, and deterministic reference runtime.")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("describe")
    sub.add_parser("list")
    sub.add_parser("validate")
    sub.add_parser("reference")
    sub.add_parser("common-functions")
    sub.add_parser("self-test")
    p = sub.add_parser("check"); p.add_argument("source", type=Path)
    p = sub.add_parser("compile"); p.add_argument("source", type=Path); p.add_argument("--output", type=Path)
    for name in ("run", "run-ir"):
        p = sub.add_parser(name); p.add_argument("source", type=Path); p.add_argument("--entry", default="main"); p.add_argument("--args", default="[]")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    command = args.command or "describe"
    if command == "describe":
        print("SPL is the STSF in-house deterministic programming language. This package includes its reconstructed core language reference, compiler, semantic checker, canonical IR, common-function library, reference runtime, examples, and conformance suite.")
        return 0
    if command == "list":
        if not _manifest_gate(): return 1
        registry = json.loads((ROOT / "registry/PARENT_STANDARD_REGISTRY.json").read_text(encoding="utf-8"))
        print(json.dumps({"active_bindings": [record["SPL"] for record in registry["families"].values()], "reference_inventory": list(REQUIRED_REFERENCE)}, indent=2))
        return 0
    if command == "validate": return validate()
    if command == "reference":
        if not _manifest_gate(): return 1
        print((ROOT / REQUIRED_REFERENCE[0]).read_text(encoding="utf-8"), end="")
        return 0
    if command == "common-functions":
        if not _manifest_gate(): return 1
        print((ROOT / "spl/stdlib/SPL-COMMON-FUNCTIONS-001_v0.1.0.json").read_text(encoding="utf-8"), end="")
        return 0
    if command == "self-test": return command_self_test()
    if command == "check": return command_check(args.source)
    if command == "compile": return command_compile(args.source, args.output)
    if command in ("run", "run-ir"):
        try: values = _read_args(args.args)
        except Exception as exc:
            print(json.dumps({"status": "FAIL", "error": {"code": "ERR_SPL_ARGUMENTS", "message": str(exc)}}, indent=2)); return 2
        return command_run(args.source, args.entry, values, command == "run-ir")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
