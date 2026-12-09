#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations

import hashlib
import json
import subprocess
import sys

if not sys.flags.isolated:
    sys.stderr.write("ERR_STSF_PYTHON_ISOLATION: execute this package entrypoint directly; do not invoke it through python3.\n")
    raise SystemExit(78)
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
KERNEL = ROOT / "stsf.py"
DOCUMENT_TARGET_VERSION = "7.8.31"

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
    manifest_errors = _verify_manifest(ROOT)
    if manifest_errors:
        print(json.dumps({"layer": "STD", "status": "FAIL", "gate": "MANIFEST_FIRST", "errors": manifest_errors}, indent=2))
        return 1
    results: list[dict[str, object]] = []
    ok = True
    for path in sorted((ROOT / "std").glob("STD-*.txt")):
        try:
            result = subprocess.run(
                [str(KERNEL), "validate-document", str(path), "--mode", "summary", "--target-stsf-version", DOCUMENT_TARGET_VERSION],
                cwd=ROOT,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except subprocess.TimeoutExpired:
            result = None
        passed = result is not None and _document_result_passed(result)
        ok = ok and passed
        results.append({
            "artifact": str(path.relative_to(ROOT)),
            "status": "PASS" if passed else "FAIL",
            "stdout": result.stdout if result else "",
            "stderr": result.stderr if result else "TIMEOUT",
        })
    print(json.dumps({"layer": "STD", "status": "PASS" if ok else "FAIL", "results": results}, indent=2))
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    argv = argv or sys.argv[1:]
    command = argv[0] if argv else "describe"
    if command == "validate":
        return validate()
    if command in ("describe", "list"):
        if command == "describe":
            print("STD normative authority layer.")
        for path in sorted((ROOT / "std").glob("STD-*.txt")):
            print(path.relative_to(ROOT))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
