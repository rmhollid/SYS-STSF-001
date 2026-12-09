#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
"""STSF root authority program for STSF_SOURCE_v0.1.50."""
from __future__ import annotations

import json
from pathlib import Path

PROGRAM_ID = "PRG-STSF-CORE-001"
PROGRAM_VERSION = "0.1.28"
STATUS = "DRAFT"
IMPLEMENTS_STD = "STD-STSF-004_v7.8.23"
USES_SPL = "SPL-STSF-CORE-001_v0.2.14"
REQUIRED_OPERATIONS = ("identify", "describe", "trace", "validate", "report")
REQUIRED_DIRECTORIES = ("std", "prg", "spl", "cmp", "registry", "tools", "validation", "reports", "archive")
REQUIRED_ENTRYPOINTS = ("stsf.py", "std.py", "prg.py", "spl.py", "cmp.py")
REQUIRED_REGISTRIES = ("PARENT_STANDARD_REGISTRY.json", "TOOLS_REGISTRY.json")
PARENT_STANDARD_PATH = "std/STD-STSF-004_v7.8.23_reconstructed.txt"
RUNNABLE_ENTRYPOINT = "stsf.py"
SPL_LANGUAGE_PATH = "spl/SPL-STSF-CORE-001_v0.2.14.txt"


# FUNCTION REGISTRY
# This list describes the functions in this file.
# People can read it. A validator can read it without running the code.
# Every function below has one record in the list.
# authority_ref tells which STD rule gives the function its purpose.
# validation_ref tells which STD check is responsible for its link.
PRG_FUNCTION_RECORDS = [
    {
        # What is this function for?
        "function_id": "package_root",
        # Which PRG file and STD rule does it belong to?
        "prg_binding_ref": "PRG-STSF-CORE-001_v0.1.28",
        "authority_ref": "STD-STSF-001_v7.8.30#5.7",
        "purpose": "Find the main folder containing this system.",
        # What goes in, and what comes out?
        "input_description": "Nothing.",
        "output_description": "The package folder path.",
        # Does it change anything? Is its answer repeatable?
        "side_effect_class": "No files are changed.",
        "deterministic_state": "Same answer if its location is unchanged.",
        "failure_states": ["The program file has no usable location."],
        "validation_ref": "VAL-STSF-022",
    },
    {
        # What is this function for?
        "function_id": "identify",
        # Which PRG file and STD rule does it belong to?
        "prg_binding_ref": "PRG-STSF-CORE-001_v0.1.28",
        "authority_ref": "STD-STSF-001_v7.8.30#6.7",
        "purpose": "Give this PRG name, version, and stated authority.",
        # What goes in, and what comes out?
        "input_description": "Nothing.",
        "output_description": "A small set of identity values.",
        # Does it change anything? Is its answer repeatable?
        "side_effect_class": "No files are changed.",
        "deterministic_state": "The same values for the same source.",
        "failure_states": ["No expected failure for valid program data."],
        "validation_ref": "VAL-STSF-022",
    },
    {
        # What is this function for?
        "function_id": "describe",
        # Which PRG file and STD rule does it belong to?
        "prg_binding_ref": "PRG-STSF-CORE-001_v0.1.28",
        "authority_ref": "STD-STSF-001_v7.8.30#5.6",
        "purpose": "Explain how STD, PRG, SPL and CMP work together.",
        # What goes in, and what comes out?
        "input_description": "Nothing.",
        "output_description": "A short description in plain text.",
        # Does it change anything? Is its answer repeatable?
        "side_effect_class": "No files are changed.",
        "deterministic_state": "The same text for the same source.",
        "failure_states": ["No expected failure for valid program data."],
        "validation_ref": "VAL-STSF-022",
    },
    {
        # What is this function for?
        "function_id": "trace",
        # Which PRG file and STD rule does it belong to?
        "prg_binding_ref": "PRG-STSF-CORE-001_v0.1.28",
        "authority_ref": "STD-STSF-001_v7.8.30#5.6",
        "purpose": "List the authority layers and program entrypoints.",
        # What goes in, and what comes out?
        "input_description": "Nothing.",
        "output_description": "A list of layers and entrypoint names.",
        # Does it change anything? Is its answer repeatable?
        "side_effect_class": "No files are changed.",
        "deterministic_state": "The same list for the same source.",
        "failure_states": ["No expected failure for valid program data."],
        "validation_ref": "VAL-STSF-022",
    },
    {
        # What is this function for?
        "function_id": "validate",
        # Which PRG file and STD rule does it belong to?
        "prg_binding_ref": "PRG-STSF-CORE-001_v0.1.28",
        "authority_ref": "STD-STSF-001_v7.8.30#13.2B:VAL-STSF-018",
        "purpose": "Check the package folders, files, and registries.",
        # What goes in, and what comes out?
        "input_description": "Optional package root path.",
        "output_description": "Pass or fail, with a list of problems.",
        # Does it change anything? Is its answer repeatable?
        "side_effect_class": "Reads files but does not change them.",
        "deterministic_state": "Same result for the same package.",
        "failure_states": ["Missing file, permissions, or bad registry."],
        "validation_ref": "VAL-STSF-022",
    },
    {
        # What is this function for?
        "function_id": "report",
        # Which PRG file and STD rule does it belong to?
        "prg_binding_ref": "PRG-STSF-CORE-001_v0.1.28",
        "authority_ref": "STD-STSF-001_v7.8.30#13.2B:VAL-STSF-018",
        "purpose": "Collect the basic package check into one report.",
        # What goes in, and what comes out?
        "input_description": "Optional package root path.",
        "output_description": "Identity, status, and any problems.",
        # Does it change anything? Is its answer repeatable?
        "side_effect_class": "Reads files but does not change them.",
        "deterministic_state": "Same report for the same package.",
        "failure_states": ["A problem while checking the package."],
        "validation_ref": "VAL-STSF-022",
    },
]

def package_root() -> Path:
    return Path(__file__).resolve().parents[1]


def identify() -> dict[str, str]:
    return {
        "identifier": PROGRAM_ID,
        "version": PROGRAM_VERSION,
        "implements_std": IMPLEMENTS_STD,
        "uses_spl": USES_SPL,
    }


def describe() -> str:
    return "STSF authority layers STD -> PRG -> SPL with a reconstructed SPL language/compiler/runtime subsystem and governed CMP execution beneath them."


def trace() -> dict[str, object]:
    return {
        "authority": "STD-STSF-004_v7.8.23",
        "authority_layers": ["STD", "PRG", "SPL"],
        "execution_surface_order": ["STD", "PRG", "SPL", "CMP"],
        "entrypoints": list(REQUIRED_ENTRYPOINTS),
    }


def validate(root: Path | None = None) -> tuple[bool, list[str]]:
    root = (root or package_root()).resolve()
    errors: list[str] = []
    for directory in REQUIRED_DIRECTORIES:
        if not (root / directory).is_dir():
            errors.append(f"missing directory: {directory}")
    for entrypoint in REQUIRED_ENTRYPOINTS:
        path = root / entrypoint
        if not path.is_file():
            errors.append(f"missing entrypoint: {entrypoint}")
        elif not path.stat().st_mode & 0o111:
            errors.append(f"entrypoint not executable: {entrypoint}")
        elif path.read_text(encoding="utf-8").splitlines()[0] != '#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8':
            errors.append(f"entrypoint not isolated: {entrypoint}")
    for registry in REQUIRED_REGISTRIES:
        if not (root / "registry" / registry).is_file():
            errors.append(f"missing registry: {registry}")

    registry_path = root / "registry/PARENT_STANDARD_REGISTRY.json"
    if registry_path.is_file():
        try:
            data = json.loads(registry_path.read_text(encoding="utf-8"))
            if data.get("authority_layer_order") != ["STD", "PRG", "SPL"]:
                errors.append("invalid authority layer order")
            if data.get("execution_surface_order") != ["STD", "PRG", "SPL", "CMP"]:
                errors.append("invalid execution surface order")
            families = data.get("families", {})
            if list(families) != ["STSF", "PRG", "SPL", "CMP"]:
                errors.append("invalid family order")
            for name in ("STSF", "PRG", "SPL", "CMP"):
                if name not in families:
                    errors.append(f"missing family: {name}")
                elif set(families[name]) != {"STD", "PRG", "SPL", "ENTRYPOINT", "ADAPTER"}:
                    errors.append(f"invalid family record: {name}")
        except Exception as exc:
            errors.append(f"invalid parent registry: {exc}")

    tools_registry = root / "registry/TOOLS_REGISTRY.json"
    if tools_registry.is_file():
        try:
            tools = json.loads(tools_registry.read_text(encoding="utf-8")).get("tools", {})
            for tool_id, record in tools.items():
                manifest = root / record["manifest"]
                if not manifest.is_file() or manifest.is_symlink():
                    errors.append(f"missing registered tool manifest: {tool_id}")
        except Exception as exc:
            errors.append(f"invalid tools registry: {exc}")

    for forbidden in ("AUTHORITY_REGISTRY.json", "LAYER_REGISTRY.json", "FAMILY_REGISTRY.json", "ACTIVE_ARTIFACTS.json"):
        if (root / "registry" / forbidden).exists():
            errors.append(f"forbidden separated registry: {forbidden}")
    return not errors, errors


def report(root: Path | None = None) -> dict[str, object]:
    ok, errors = validate(root)
    return {**identify(), "status": "PASS" if ok else "FAIL", "errors": errors, "trace": trace()}
