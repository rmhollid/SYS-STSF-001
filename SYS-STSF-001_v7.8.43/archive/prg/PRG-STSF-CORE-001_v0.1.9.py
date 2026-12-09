#!/usr/bin/env python3
"""
PRG-STSF-CORE-001_v0.1.9

PRG is the middle layer of the STSF triad.
PRG describes block content in programming functions and how those functions assemble into a runnable program.

This source file contains approved programming functions for the STSF source package.
Each function traces to STD-STSF-004_v7.8.17_reconstructed.txt validation or description surfaces.
This source package validates the corrected self-hosting root model with std.py, prg.py, spl.py, cmp.py, std/prg/spl layer families, and the parent-standard registry.
"""
from pathlib import Path
import sys

PROGRAM_ID = "PRG-STSF-CORE-001"
PROGRAM_VERSION = "0.1.9"
IMPLEMENTS_STD = "STD-STSF-004_v7.8.17"
USES_SPL = "SPL-STSF-CORE-001_v0.1.6"

REQUIRED_SHAPE = {
    "entrypoint": "stsf.py",
    "readme": "read me.txt",
    "std_dir": "std",
    "prg_dir": "prg",
    "spl_dir": "spl",
    "validation_dir": "validation",
    "reports_dir": "reports",
    "std_entrypoint": "std.py",
    "prg_entrypoint": "prg.py",
    "spl_entrypoint": "spl.py",
    "cmp_entrypoint": "cmp.py",
    "manifest_json": "MANIFEST.json",
    "manifest_sha256": "MANIFEST.sha256",
    "parent_registry": "std/PARENT_STANDARD_REGISTRY.json",
}

FUNCTION_TRACE = {
    "describe": {
        "std_origin": "STD-STSF-004 Section 5.6 CORE_LAYER_MODEL",
        "purpose": "Describe STSF expansion, triad, and file roles.",
    },
    "validate": {
        "std_origin": "source-package shape checks via package-local validate command",
        "purpose": "Validate the minimal source package shape and authority bindings.",
    },
    "trace": {
        "std_origin": "STD-STSF-004 Section 5.9 PRG_SOURCE_AUTHORITY_MODEL",
        "purpose": "Emit the authority chain for the runnable entrypoint.",
    },
}


def package_root() -> Path:
    return Path(__file__).resolve().parents[1]


def describe() -> str:
    return "\n".join([
        "STSF = Simplified Technical Standard Formatting",
        "STD = parent standards and governing definitions.",
        "PRG = approved programming/function mappings derived from STD authority.",
        "SPL = execution language/runtime binding for approved PRG surfaces.",
        "CMP = callable component surface below STD, PRG, and SPL authority.",
        "Root entrypoints: stsf.py, std.py, prg.py, spl.py, cmp.py.",
    ])


def validate(root: Path | None = None) -> tuple[bool, list[str]]:
    root = root or package_root()
    failures: list[str] = []
    checks = [
        (root / REQUIRED_SHAPE["entrypoint"], "missing runnable entrypoint: stsf.py"),
        (root / REQUIRED_SHAPE["std_entrypoint"], "missing STD root entrypoint: std.py"),
        (root / REQUIRED_SHAPE["prg_entrypoint"], "missing PRG root entrypoint: prg.py"),
        (root / REQUIRED_SHAPE["spl_entrypoint"], "missing SPL root entrypoint: spl.py"),
        (root / REQUIRED_SHAPE["cmp_entrypoint"], "missing CMP root entrypoint: cmp.py"),
        (root / REQUIRED_SHAPE["readme"], "missing human access document: read me.txt"),
        (root / REQUIRED_SHAPE["manifest_json"], "missing MANIFEST.json"),
        (root / REQUIRED_SHAPE["manifest_sha256"], "missing MANIFEST.sha256"),
        (root / REQUIRED_SHAPE["parent_registry"], "missing parent-standard registry: std/PARENT_STANDARD_REGISTRY.json"),
        (root / REQUIRED_SHAPE["std_dir"], "missing STD container: std/"),
        (root / REQUIRED_SHAPE["prg_dir"], "missing PRG container: prg/"),
        (root / REQUIRED_SHAPE["spl_dir"], "missing SPL container: spl/"),
        (root / REQUIRED_SHAPE["validation_dir"], "missing validation container: validation/"),
        (root / REQUIRED_SHAPE["reports_dir"], "missing reports container: reports/"),
    ]
    for path, message in checks:
        if not path.exists():
            failures.append(message)
    if not list((root / "std").glob("STD-*.txt")):
        failures.append("missing parent standard file in std/")
    if not list((root / "prg").glob("PRG-*.py")):
        failures.append("missing PRG source file in prg/")
    if not list((root / "spl").glob("SPL-*.txt")):
        failures.append("missing SPL language file in spl/")

    required_families = ("STSF", "PRG", "SPL", "CMP")
    for family in required_families:
        if not list((root / "std").glob(f"STD-{family}-*.txt")):
            failures.append(f"missing STD family binding: STD-{family}-*.txt")
        if not list((root / "prg").glob(f"PRG-{family}-*.py")):
            failures.append(f"missing PRG family binding: PRG-{family}-*.py")
        if not list((root / "spl").glob(f"SPL-{family}-*.txt")):
            failures.append(f"missing SPL family binding: SPL-{family}-*.txt")

    failures.extend(validate_parent_registry(root))

    return (len(failures) == 0, failures)


def validate_parent_registry(root: Path) -> list[str]:
    import json
    failures: list[str] = []
    registry_path = root / "std" / "PARENT_STANDARD_REGISTRY.json"
    if not registry_path.exists():
        return ["missing parent-standard registry: std/PARENT_STANDARD_REGISTRY.json"]
    try:
        registry = json.loads(registry_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"parent-standard registry is not valid JSON: {exc}"]
    families = registry.get("families", {})
    for family in ("STSF", "PRG", "SPL", "CMP"):
        item = families.get(family)
        if not isinstance(item, dict):
            failures.append(f"parent-standard registry missing family: {family}")
            continue
        for key in ("parent_standard", "program_binding", "language_binding", "entrypoint"):
            rel = item.get(key)
            if not isinstance(rel, str) or not rel:
                failures.append(f"parent-standard registry {family} missing {key}")
                continue
            path = (root / rel).resolve()
            try:
                path.relative_to(root.resolve())
            except ValueError:
                failures.append(f"parent-standard registry {family} {key} escapes package root: {rel}")
                continue
            if not path.exists():
                failures.append(f"parent-standard registry {family} {key} not found: {rel}")
    return failures


def trace() -> str:
    lines = [
        "Authority trace:",
        "stsf.py -> prg/PRG-STSF-CORE-001_v0.1.9.py -> std/STD-STSF-004_v7.8.17_reconstructed.txt",
        "Language material:",
        "prg/PRG-STSF-CORE-001_v0.1.9.py -> spl/SPL-STSF-CORE-001_v0.1.6.txt",
        "Function trace:",
    ]
    for name, info in FUNCTION_TRACE.items():
        lines.append(f"- {name}: {info['std_origin']} :: {info['purpose']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    command = argv[0] if argv else "describe"
    if command == "describe":
        print(describe())
        return 0
    if command == "trace":
        print(trace())
        return 0
    if command == "validate":
        ok, failures = validate()
        if ok:
            print("PASS: STSF source package shape is valid.")
            return 0
        print("FAIL: STSF source package shape is invalid.")
        for failure in failures:
            print(f"- {failure}")
        return 1
    print("Usage: python stsf.py [describe|validate|trace]")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
