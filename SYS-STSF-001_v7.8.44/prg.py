#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations

import ast
import hashlib
import json
import sys

if not sys.flags.isolated:
    sys.stderr.write("ERR_STSF_PYTHON_ISOLATION: execute this package entrypoint directly; do not invoke it through python3.\n")
    raise SystemExit(78)
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent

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



def _constants_and_functions(path: Path) -> tuple[dict[str, object], set[str], list[str]]:
    errors: list[str] = []
    try:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        compile(tree, str(path), "exec")
    except Exception as exc:
        return {}, set(), [f"syntax: {exc}"]
    constants: dict[str, object] = {}
    functions: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.add(node.name)
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            try:
                value = ast.literal_eval(node.value)
            except Exception:
                continue
            for target in targets:
                if isinstance(target, ast.Name):
                    constants[target.id] = value
    return constants, functions, errors


def validate() -> int:
    manifest_errors = _verify_manifest(ROOT)
    if manifest_errors:
        print(json.dumps({"layer": "PRG", "status": "FAIL", "gate": "MANIFEST_FIRST", "errors": manifest_errors}, indent=2))
        return 1
    registry = json.loads((ROOT / "registry/PARENT_STANDARD_REGISTRY.json").read_text(encoding="utf-8"))
    results: list[dict[str, object]] = []
    ok = True
    registered_paths = {record["PRG"] for record in registry["families"].values()}
    active_paths = {str(path.relative_to(ROOT)) for path in (ROOT / "prg").glob("PRG-*.py")}
    if active_paths != registered_paths:
        results.append({"identifier": "ACTIVE_SET", "status": "FAIL", "errors": ["registered PRG set mismatch"]})
        ok = False
    required_by_family = {
        "STSF": ("identify", "describe", "trace", "validate", "report"),
        "PRG": ("identify", "validate_definition", "validate_binding", "resolve_spl", "execute", "report"),
        "SPL": ("parse_binding", "validate_binding", "resolve_runtime", "resolve_entrypoint", "execute_binding", "normalize_result"),
        "CMP": ("cmp",),
    }
    for family, record in registry["families"].items():
        path = ROOT / record["PRG"]
        constants, functions, errors = _constants_and_functions(path)
        expected_identifier = path.stem.split("_v", 1)[0]
        expected_version = path.stem.split("_v", 1)[1]
        if constants.get("IDENTIFIER", constants.get("PROGRAM_ID")) != expected_identifier:
            errors.append("identifier mismatch")
        if constants.get("VERSION", constants.get("PROGRAM_VERSION")) != expected_version:
            errors.append("version mismatch")
        expected_std = Path(record["STD"]).stem.split("_reconstructed",1)[0]
        if constants.get("IMPLEMENTS_STD") != expected_std:
            errors.append("parent standard mismatch")
        if constants.get("USES_SPL") != Path(record["SPL"]).stem:
            errors.append("SPL binding mismatch")
        declared = tuple(constants.get("REQUIRED_OPERATIONS", ()))
        if declared != required_by_family[family]:
            errors.append("operation contract mismatch")
        for operation in required_by_family[family]:
            if operation not in functions and not (family == "CMP" and operation == "cmp"):
                errors.append(f"missing operation: {operation}")
        if family == "CMP" and constants.get("__all__") != ["cmp"]:
            errors.append("CMP public export set must equal ['cmp']")
        passed = not errors
        ok = ok and passed
        results.append({"identifier": expected_identifier, "status": "PASS" if passed else "FAIL", "errors": errors})
    print(json.dumps({"layer": "PRG", "status": "PASS" if ok else "FAIL", "execution_mode": "non-executing-AST-validation", "results": results}, indent=2))
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    argv = argv or sys.argv[1:]
    command = argv[0] if argv else "describe"
    if command == "validate":
        return validate()
    if command in ("describe", "list"):
        if command == "describe":
            print("PRG authority-mapping layer with registry-bound execution.")
        registry = json.loads((ROOT / "registry/PARENT_STANDARD_REGISTRY.json").read_text(encoding="utf-8"))
        for record in registry["families"].values():
            print(record["PRG"])
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
