#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations

import ast
import os
import shutil
import tempfile
import hashlib
import json
import subprocess
import sys

if not sys.flags.isolated:
    sys.stderr.write("ERR_STSF_PYTHON_ISOLATION: execute this package entrypoint directly; do not invoke it through python3.\n")
    raise SystemExit(78)
import time
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
PACKAGE = "SYS-STSF-001_v7.8.44"
PACKAGE_VERSION = "7.8.44"
STSF_TARGET_VERSION = "7.8.31"
PRIMARY_STANDARD_REL = "std/STD-STSF-001_v7.8.31_reconstructed_REVIEW.txt"
PROFILE_VERSION = "0.3.14"
PROFILE_REL = "validation/profiles/STSF_SOURCE_ROOT_PROFILE_v0.3.14.json"
PROFILE = ROOT / PROFILE_REL

# Native document processing implements the governing STSF version below.
# Earlier port baselines are preserved as historical source and evidence.
DOCUMENT_ENGINE_PROVENANCE = "STSF 7.8.31 native document/source-system reconstruction"
import argparse
import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

TOOL_VERSION = "7.8.31-stsf-native-0.1.0"
STSF_VERSION = "7.8.31"
TARGET_COMPATIBILITY = f"STSF=={STSF_VERSION}"
__version__ = TOOL_VERSION

CANONICAL_TOP_LEVEL_HEADINGS: List[Tuple[int, str, str]] = [
    (1, "DOCUMENT_METADATA", "# 1. DOCUMENT_METADATA"),
    (2, "PURPOSE_SCOPE", "# 2. PURPOSE_SCOPE"),
    (3, "DEFINITIONS", "# 3. DEFINITIONS"),
    (4, "SYSTEM_OVERVIEW", "# 4. SYSTEM_OVERVIEW"),
    (5, "ARCHITECTURE", "# 5. ARCHITECTURE"),
    (6, "INTERFACE_DEFINITIONS", "# 6. INTERFACE_DEFINITIONS"),
    (7, "DATA_MODELS", "# 7. DATA_MODELS"),
    (8, "ALGORITHMIC_FORMALISM", "# 8. ALGORITHMIC_FORMALISM"),
    (9, "DEPENDENCIES", "# 9. DEPENDENCIES"),
    (10, "CONSTRAINTS", "# 10. CONSTRAINTS"),
    (11, "FAILURE_MODES", "# 11. FAILURE_MODES"),
    (12, "SECURITY_CONSIDERATIONS", "# 12. SECURITY_CONSIDERATIONS"),
    (13, "VALIDATION_CRITERIA", "# 13. VALIDATION_CRITERIA"),
    (14, "IMPLEMENTATION_GUIDELINES", "# 14. IMPLEMENTATION_GUIDELINES"),
    (15, "VERSIONING_POLICY", "# 15. VERSIONING_POLICY"),
]
HEADING_LITERAL_TO_INFO = {literal: (ordinal, name) for ordinal, name, literal in CANONICAL_TOP_LEVEL_HEADINGS}
CANONICAL_HEADING_LITERALS = set(HEADING_LITERAL_TO_INFO)
CANONICAL_SECTION_NAMES = [name for _, name, _ in CANONICAL_TOP_LEVEL_HEADINGS]

REQUIRED_METADATA_KEYS = [
    "NAME",
    "CATEGORY",
    "IDENTIFIER",
    "VERSION",
    "STATUS",
    "AUTHOR",
    "AUTHORITATIVE_BODY",
    "LAST_UPDATED",
    "COMPATIBILITY",
]
OPTIONAL_METADATA_KEYS = [
    "PROFILE_CLAIMS",
    "CANONICAL_SOURCE_SYSTEM_ROOT_MODEL",
    "CANONICAL_AUTHORITY_CONTAINERS",
    "CANONICAL_OPERATOR_ENTRYPOINT_PATTERN",
    "CANONICAL_HUMAN_ACCESS_DOCUMENT",
    "CANONICAL_MATERIALIZED_SURFACE_PATHS",
]
ALL_METADATA_KEYS = set(REQUIRED_METADATA_KEYS + OPTIONAL_METADATA_KEYS)

METADATA_PATTERNS = {
    "NAME": re.compile(r"^[A-Z0-9_]+$"),
    "CATEGORY": re.compile(r"^[A-Z0-9_]+$"),
    "IDENTIFIER": re.compile(r"^[A-Z0-9-]+$"),
    "VERSION": re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$"),
    "LAST_UPDATED": re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"),
    "COMPATIBILITY": re.compile(r"^STSF==[0-9]+\.[0-9]+\.[0-9]+$"),
}
STATUS_ENUM = {"DRAFT", "REVIEW", "PRODUCTION_READY", "SUPERSEDED", "REVOKED"}
PROFILE_ENUM = {"STSF_BASE_PROFILE", "STSF_CODEBASE_PROFILE"}

RECORD_WRAPPERS: Dict[str, str] = {
    "requirement_record:": "requirements",
    "interface_record:": "interfaces",
    "artifact_record:": "artifacts",
    "traceability_record:": "traceability",
    "validation_rule_record:": "validation_rules",
}

SEMANTIC_RECORD_HEADINGS = {
    "requirements": "Requirement Records",
    "interfaces": "Interface Records",
    "artifacts": "Artifact Records",
    "traceability": "Traceability Records",
    "validation_rules": "Validation Rule Records",
}
_RECORD_INTERNAL_FIELDS = {"semantic_heading", "placement_conformant"}
RECORD_FAMILY_ORDER = ["requirements", "interfaces", "artifacts", "traceability", "validation_rules"]
LEXICOGRAPHIC_RECORD_ORDER = sorted(RECORD_FAMILY_ORDER)

SEVERITY_WEIGHT = {"CRITICAL": 0, "MAJOR": 1, "MINOR": 2, "INFORMATIONAL": 3}

RELATIVE_ARTIFACT_PATH_PATTERN = re.compile(r"^(?!/)(?!\./)(?!.*(?:^|/)\.{1,2}(?:/|$))[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")

def _relative_artifact_path_conforms(value: Any) -> bool:
    return isinstance(value, str) and RELATIVE_ARTIFACT_PATH_PATTERN.fullmatch(value) is not None

def _relative_path_schema_standard_conforms(document_text: str) -> bool:
    required = "pattern: `^(?!/)(?!\\./)(?!.*(?:^|/)\\.{1,2}(?:/|$))[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$`"
    forbidden = "pattern: `^(?!/)(?!\\./)(?!.*(?:^|/)\\.{1,2}(?:/|$))[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+$`"
    return document_text.count(required) == 6 and document_text.count(required.replace("A-Za-z0-9._-", "A-Za-z0-9._ -")) == 1 and forbidden not in document_text


def _integer_at_least(value: Any, minimum: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def _defect_severity_counts_conform(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and set(value) == {"CRITICAL", "MAJOR", "MINOR", "INFORMATIONAL"}
        and all(_integer_at_least(value.get(key), 0) for key in ("CRITICAL", "MAJOR", "MINOR", "INFORMATIONAL"))
    )


def _defect_location_summary_entry_conforms(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and set(value) == {"location", "highest_severity", "count"}
        and isinstance(value.get("location"), str)
        and value.get("highest_severity") in SEVERITY_WEIGHT
        and _integer_at_least(value.get("count"), 1)
    )


def _canonical_stream_descriptor_numeric_domain_conforms(value: Any) -> bool:
    return isinstance(value, dict) and ("byte_length" not in value or _integer_at_least(value.get("byte_length"), 0))


def _generated_artifact_numeric_domain_conforms(value: Any) -> bool:
    return isinstance(value, dict) and _integer_at_least(value.get("byte_length"), 0)

RULE_SPECS = {
    "VAL-STSF-001": ("CRITICAL", "ERR_STSF_SECTION_SET"),
    "VAL-STSF-002": ("CRITICAL", "ERR_STSF_SECTION_EMISSION"),
    "VAL-STSF-003": ("CRITICAL", "ERR_STSF_METADATA_REQUIRED"),
    "VAL-STSF-004": ("CRITICAL", "ERR_STSF_EXACT_VERSION_COMPATIBILITY"),
    "VAL-STSF-005": ("CRITICAL", "ERR_STSF_VERSION_CLAIM"),
    "VAL-STSF-006": ("CRITICAL", "ERR_STSF_CANONICALIZATION"),
    "VAL-STSF-007": ("CRITICAL", "ERR_STSF_HASHING"),
    "VAL-STSF-008": ("CRITICAL", "ERR_STSF_DEFECT_LOCATION"),
    "VAL-STSF-009": ("CRITICAL", "ERR_STSF_SELF_HOSTING"),
    "VAL-STSF-010": ("MAJOR", "ERR_STSF_RECORD_SET"),
    "VAL-STSF-011": ("MAJOR", "ERR_STSF_ARTIFACT_MANIFEST"),
    "VAL-STSF-012": ("MAJOR", "ERR_STSF_TRACEABILITY"),
    "VAL-STSF-013": ("MAJOR", "ERR_STSF_ARCHIVAL_LABEL"),
    "VAL-STSF-014": ("CRITICAL", "ERR_STSF_IDENTITY_VERSION"),
    "VAL-STSF-015": ("CRITICAL", "ERR_STSF_CONTEXT_RECOGNITION"),
    "VAL-STSF-016": ("MAJOR", "ERR_STSF_ARTIFACT_REQUEST_UNDECLARED"),
    "VAL-STSF-017": ("MAJOR", "ERR_STSF_ARTIFACT_REQUEST_INELIGIBLE"),
    "VAL-STSF-023": ("CRITICAL", "ERR_STSF_CANONICAL_SOURCE_VERIFICATION"),
    "VAL-STSF-024": ("CRITICAL", "ERR_STSF_DOCUMENT_BYTE_DECODING"),
}

CANONICAL_VALIDATION_RULE_SPECS = {
    **RULE_SPECS,
    "VAL-STSF-018": ("MAJOR", "ERR_STSF_OPERATOR_ROOT"),
    "VAL-STSF-019": ("MAJOR", "ERR_STSF_INTEGRAL_SURFACE_AUTHORITY"),
    "VAL-STSF-020": ("CRITICAL", "ERR_STSF_LAYER_AUTHORITY"),
    "VAL-STSF-021": ("MAJOR", "ERR_STSF_PRG_SOURCE_BINDING"),
    "VAL-STSF-022": ("MAJOR", "ERR_STSF_PRG_BLOCK_BINDING"),
    "VAL-STSF-025": ("CRITICAL", "ERR_STSF_SPL_LANGUAGE_INVALID"),
    "VAL-STSF-026": ("MAJOR", "ERR_STSF_SPL_SOURCE_BINDING"),
}

VERSION_CLAIM_PATTERNS = [
    re.compile(r"(?i)\bbackward compatible with\b"),
    re.compile(r"(?i)\bgrandfathered(?:\s+(?:as|into))?\s+(?:compliant|conformant|valid)\b"),
    re.compile(r"(?i)\btreated as\s+(?:compliant|conformant|valid)\s+through\b"),
    re.compile(r"(?i)\bcurrent-version\s+(?:conformance|compliance|validity)\s+through\b"),
    re.compile(r"(?i)\binherited\s+(?:validity|compliance|conformance)(?:\s+claim)?\b"),
    re.compile(r"(?i)\b(?:compliant|conformant|valid)\s+via\s+prior-version acceptance\b"),
    re.compile(r"(?i)\bprior-version acceptance\s+(?:confers|grants|yields|implies)\s+(?:compliance|conformance|validity)\b"),
    re.compile(r"(?i)\b(?:compliant|conformant|valid)\s+(?:through|by)\s+(?:partial migration|aliasing|relabeling)\b"),
]
NEGATIVE_VERSION_CLAIM_PATTERNS = [
    re.compile(r"(?i)\bforbid(?:s|den)?\b"),
    re.compile(r"(?i)\bdoes not imply\b"),
    re.compile(r"(?i)\bshall not\b"),
    re.compile(r"(?i)\bmust not\b"),
    re.compile(r"(?i)\bno current-version conformance claim\b"),
]
ADVERSATIVE_CLAIM_BREAK_PATTERN = re.compile(r"(?i)\b(?:but|however|yet|nevertheless|nonetheless|still|though)\b")
VERSION_CLAIM_LINE_EXEMPT_PREFIXES = ("Assertion:", "Failure condition:")
GENERIC_NEGATIVE_CLAIM_PATTERNS = [
    re.compile(r"(?i)\bno\b"),
    re.compile(r"(?i)\bmay not\b"),
    re.compile(r"(?i)\bforbidden\b"),
    re.compile(r"(?i)\bprohibited\b"),
    re.compile(r"(?i)\bdisallowed\b"),
    re.compile(r"(?i)\bnot permitted\b"),
]


class ValidationContext:
    def __init__(self) -> None:
        self.defects: List[Dict[str, Any]] = []

    def add_defect(
        self,
        *,
        rule_id: str,
        location: str,
        message: str,
        expected: str,
        observed: str,
        remediation_class: str,
        auto_fix_allowed: bool,
    ) -> None:
        severity, error_code = RULE_SPECS[rule_id]
        defect = {
            "rule_id": rule_id,
            "severity": severity,
            "location": location,
            "message": message,
            "expected": expected,
            "observed": observed,
            "error_code": error_code,
            "remediation_class": remediation_class,
            "auto_fix_allowed": auto_fix_allowed,
        }
        defect["defect_id"] = derive_defect_id(defect)
        self.defects.append(defect)

    def extend(self, defects: Iterable[Dict[str, Any]]) -> None:
        self.defects.extend(defects)


_CANONICAL_AST_TOP_LEVEL_KEYS = ("metadata", "sections", "records")
_DEFECT_IDENTITY_KEYS = (
    "location",
    "severity",
    "rule_id",
    "error_code",
    "expected",
    "observed",
    "message",
    "remediation_class",
    "auto_fix_allowed",
)


def _canonical_string(value: str) -> str:
    pieces = ['"']
    short_escapes = {
        0x08: "\\b",
        0x09: "\\t",
        0x0A: "\\n",
        0x0C: "\\f",
        0x0D: "\\r",
    }
    for ch in value:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise ValueError("isolated UTF-16 surrogate is not a Unicode scalar value")
        if ch == '"':
            pieces.append('\\"')
        elif ch == "\\":
            pieces.append("\\\\")
        elif cp in short_escapes:
            pieces.append(short_escapes[cp])
        elif cp <= 0x1F:
            pieces.append(f"\\u{cp:04x}")
        else:
            pieces.append(ch)
    pieces.append('"')
    return "".join(pieces)


def _canonical_object_keys(value: Dict[str, Any], *, root: bool) -> List[str]:
    keys = list(value.keys())
    if not all(isinstance(key, str) for key in keys):
        raise TypeError("canonical JSON object keys must be strings")
    for key in keys:
        _canonical_string(key)
    key_set = set(keys)
    if root and key_set == set(_CANONICAL_AST_TOP_LEVEL_KEYS) and len(keys) == 3:
        return list(_CANONICAL_AST_TOP_LEVEL_KEYS)
    if key_set == set(_DEFECT_IDENTITY_KEYS) and len(keys) == len(_DEFECT_IDENTITY_KEYS):
        return list(_DEFECT_IDENTITY_KEYS)
    return sorted(keys)


def _canonical_json_emit(value: Any, *, root: bool = False) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise TypeError("floating-point values are not permitted in canonical JSON")
    if isinstance(value, str):
        return _canonical_string(value)
    if isinstance(value, list):
        return "[" + ",".join(_canonical_json_emit(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = _canonical_object_keys(value, root=root)
        return "{" + ",".join(
            _canonical_string(key) + ":" + _canonical_json_emit(value[key])
            for key in keys
        ) + "}"
    raise TypeError(f"unsupported canonical JSON value type: {type(value).__name__}")


def canonical_json(data: Any) -> str:
    return _canonical_json_emit(data, root=True)


def _canonical_byte_sequence_hex_conforms(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) > 0
        and len(value) % 2 == 0
        and all(ch in "0123456789abcdef" for ch in value)
    )


def derive_defect_id(defect: Dict[str, Any]) -> str:
    payload = {
        "location": defect["location"],
        "severity": defect["severity"],
        "rule_id": defect["rule_id"],
        "error_code": defect["error_code"],
        "expected": defect["expected"],
        "observed": defect["observed"],
        "message": defect["message"],
        "remediation_class": defect["remediation_class"],
        "auto_fix_allowed": defect["auto_fix_allowed"],
    }
    digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest().upper()[:24]
    return f"DEFECT-{digest}"


def build_defect(
    *,
    rule_id: str,
    location: str,
    message: str,
    expected: str,
    observed: str,
    remediation_class: str,
    auto_fix_allowed: bool,
) -> Dict[str, Any]:
    severity, error_code = CANONICAL_VALIDATION_RULE_SPECS[rule_id]
    defect = {
        "rule_id": rule_id,
        "severity": severity,
        "location": location,
        "message": message,
        "expected": expected,
        "observed": observed,
        "error_code": error_code,
        "remediation_class": remediation_class,
        "auto_fix_allowed": auto_fix_allowed,
    }
    defect["defect_id"] = derive_defect_id(defect)
    return defect


def _type_name(value: Any) -> str:
    return type(value).__name__


def _require_document_text(document_text: Any, *, parameter_name: str = "document_text") -> str:
    if not isinstance(document_text, str):
        raise TypeError(f"{parameter_name} must be str, got {_type_name(document_text)}")
    return document_text


def _encode_document_bytes_base64(document_bytes: bytes) -> str:
    if not isinstance(document_bytes, bytes):
        raise TypeError(f"document_bytes must be bytes, got {_type_name(document_bytes)}")
    return base64.b64encode(document_bytes).decode("ascii")


def _decode_document_bytes_base64(document_bytes_base64: Any) -> Tuple[Optional[bytes], Optional[str], Optional[Dict[str, Any]]]:
    observed: str
    if not isinstance(document_bytes_base64, str):
        observed = f"type={_type_name(document_bytes_base64)}"
    else:
        try:
            raw = base64.b64decode(document_bytes_base64, validate=True)
            if not raw:
                observed = "decoded_byte_length=0"
            elif _encode_document_bytes_base64(raw) != document_bytes_base64:
                observed = "base64_encoding_is_not_canonical"
            else:
                try:
                    return raw, raw.decode("utf-8", errors="strict"), None
                except UnicodeDecodeError as exc:
                    observed = f"invalid_utf8_start_byte={exc.start}; reason={exc.reason}"
        except Exception as exc:
            observed = f"invalid_base64={type(exc).__name__}"
    defect = build_defect(
        rule_id="VAL-STSF-024",
        location="/document",
        message="Document byte input cannot be decoded through the governed Base64 and strict UTF-8 boundary.",
        expected="Canonical RFC 4648 Base64 of one non-empty byte sequence that decodes under strict UTF-8.",
        observed=observed,
        remediation_class="STRUCTURAL",
        auto_fix_allowed=False,
    )
    return None, None, defect


def _decode_failure_parse_output(defect: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "metadata": {},
        "normalized_document_text": "",
        "section_inventory": {"top_level_sections": [], "subsection_headers": []},
        "extracted_records": {family: [] for family in RECORD_FAMILY_ORDER},
        "structural_acceptance_status": "STRUCTURALLY_REJECTED",
        "defects": [defect],
    }


def _require_mapping(value: Any, *, parameter_name: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise TypeError(f"{parameter_name} must be dict, got {_type_name(value)}")
    return value


def _require_version_string(value: Any, *, parameter_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{parameter_name} must be str, got {_type_name(value)}")
    return value


def _require_bool(value: Any, *, parameter_name: str) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"{parameter_name} must be bool, got {_type_name(value)}")
    return value


def _require_lower_sha256(value: Any, *, parameter_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{parameter_name} must be str, got {_type_name(value)}")
    if re.fullmatch(r"[a-f0-9]{64}", value) is None:
        raise ValueError(f"{parameter_name} must be a lowercase 64-character SHA-256 digest")
    return value


def _require_requested_artifact_ids(value: Any) -> List[str]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise TypeError(f"requested_artifact_ids must be a sequence of artifact-id strings, got {_type_name(value)}")
    out: List[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise TypeError(f"requested_artifact_ids[{index}] must be str, got {_type_name(item)}")
        out.append(item)
    return out


def normalize_text(text: str) -> str:
    text = _require_document_text(text, parameter_name="text")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if not text.endswith("\n"):
        text += "\n"
    return text


def trimmed_join(lines: Sequence[str]) -> str:
    return "\n".join(line.rstrip(" \t") for line in lines)


def _parse_double_quoted_string(token: str) -> str:
    if len(token) < 2 or token[0] != '"' or token[-1] != '"':
        raise ValueError("not a complete double-quoted string")
    inner = token[1:-1]
    for ch in inner:
        cp = ord(ch)
        if ch == '"' or cp <= 0x1F or 0xD800 <= cp <= 0xDFFF:
            raise ValueError("double-quoted string contains a forbidden character")
    return inner


def _split_delimited_string_items(inner: str, *, permit_backtick: bool) -> List[str]:
    if inner == "":
        return []
    items: List[str] = []
    start = 0
    mode: Optional[str] = None
    for i, ch in enumerate(inner):
        if mode == "quoted":
            if ch == '"':
                mode = None
        elif mode == "backtick":
            if ch == "`":
                mode = None
        else:
            if ch in " \t\r\n":
                raise ValueError("whitespace outside array strings is forbidden")
            if ch == '"':
                if i != start:
                    raise ValueError("quoted array item must begin at item boundary")
                mode = "quoted"
            elif ch == "`" and permit_backtick:
                if i != start:
                    raise ValueError("backtick array item must begin at item boundary")
                mode = "backtick"
            elif ch == ",":
                if i == start:
                    raise ValueError("empty array item")
                items.append(inner[start:i])
                start = i + 1
            else:
                raise ValueError("array items must be delimited strings")
    if mode is not None:
        raise ValueError("unterminated array string")
    if start == len(inner):
        raise ValueError("trailing comma in array")
    items.append(inner[start:])
    return items


def _parse_compact_double_quoted_string_array(token: str) -> List[str]:
    if not token.startswith("[") or not token.endswith("]"):
        raise ValueError("not an array")
    return [_parse_double_quoted_string(item) for item in _split_delimited_string_items(token[1:-1], permit_backtick=False)]


def parse_metadata_literal(value: str) -> Any:
    if value == "" or value != value.strip(" \t"):
        raise ValueError("metadata value is empty or has leading/trailing horizontal whitespace")
    if value.startswith('"'):
        return _parse_double_quoted_string(value)
    if value.startswith("["):
        return _parse_compact_double_quoted_string_array(value)
    if any(ord(ch) <= 0x1F or 0xD800 <= ord(ch) <= 0xDFFF for ch in value):
        raise ValueError("bare metadata string contains a forbidden character")
    return value


def _parse_backtick_string(token: str) -> str:
    if len(token) < 3 or token[0] != "`" or token[-1] != "`":
        raise ValueError("not a complete non-empty backtick string")
    inner = token[1:-1]
    if "`" in inner or any(ord(ch) <= 0x1F or 0xD800 <= ord(ch) <= 0xDFFF for ch in inner):
        raise ValueError("backtick string contains a forbidden character")
    return inner


def _split_record_array_items(inner: str) -> List[str]:
    return _split_delimited_string_items(inner, permit_backtick=True)


def parse_record_literal(value: str) -> Any:
    if value == "" or value != value.strip(" \t"):
        raise ValueError("record value is empty or has leading/trailing horizontal whitespace")
    if value.startswith("`"):
        return _parse_backtick_string(value)
    if value.startswith('"'):
        return _parse_double_quoted_string(value)
    if value.startswith("["):
        if not value.endswith("]"):
            raise ValueError("unterminated record array")
        out: List[str] = []
        for item in _split_record_array_items(value[1:-1]):
            out.append(_parse_backtick_string(item) if item.startswith("`") else _parse_double_quoted_string(item))
        return out
    if value == "true":
        return True
    if value == "false":
        return False
    if re.fullmatch(r"[A-Za-z0-9_./:=+\-]+", value) is None:
        raise ValueError("invalid bare record string")
    return value

def is_non_body_context(line: str, in_fence: bool) -> bool:
    if in_fence:
        return True
    if line.startswith("> "):
        return True
    stripped = line.strip()
    if stripped.startswith("`") and stripped.endswith("`") and len(stripped) >= 2:
        return True
    if line.startswith("    ") or line.startswith("\t"):
        return True
    return False


def scan_contexts(lines: Sequence[str]) -> Tuple[List[bool], List[Tuple[int, int]], bool]:
    body_context: List[bool] = []
    in_fence = False
    active_fence_literal: Optional[str] = None
    fence_spans: List[Tuple[int, int]] = []
    fence_start: Optional[int] = None
    for idx, line in enumerate(lines, start=1):
        stripped_left = line.lstrip()
        is_fence_marker = stripped_left.startswith("```")
        current_non_body = is_non_body_context(line, in_fence)
        body_context.append(not current_non_body)
        if is_fence_marker and not in_fence:
            in_fence = True
            active_fence_literal = stripped_left
            fence_start = idx
        elif is_fence_marker and in_fence:
            closing_marker = stripped_left.strip()
            standard_plain_close = closing_marker == "```"
            legacy_exact_close = stripped_left == active_fence_literal
            if standard_plain_close or legacy_exact_close:
                fence_spans.append((fence_start or idx, idx))
                in_fence = False
                active_fence_literal = None
                fence_start = None
    if in_fence:
        fence_spans.append((fence_start or len(lines), len(lines)))
    return body_context, fence_spans, in_fence


def extract_top_level_sections(lines: Sequence[str], body_context: Sequence[bool]) -> Tuple[List[Dict[str, Any]], Dict[str, List[int]], Dict[str, List[int]], List[Dict[str, Any]]]:
    entries: List[Dict[str, Any]] = []
    recognized_positions: Dict[str, List[int]] = {name: [] for name in CANONICAL_SECTION_NAMES}
    literal_positions_outside_body: Dict[str, List[int]] = {literal: [] for literal in CANONICAL_HEADING_LITERALS}
    unknown_top_level_headings: List[Dict[str, Any]] = []

    for idx, line in enumerate(lines, start=1):
        literal = line.rstrip("\n")
        if literal in CANONICAL_HEADING_LITERALS:
            if body_context[idx - 1]:
                ordinal, section_name = HEADING_LITERAL_TO_INFO[literal]
                entries.append(
                    {
                        "emitted_heading_literal": literal,
                        "recognized_section_name": section_name,
                        "section_ordinal": ordinal,
                        "start_line": idx,
                        "end_line": idx,
                        "in_document_body_context": True,
                        "canonical_heading_match": True,
                    }
                )
                recognized_positions[section_name].append(idx)
            else:
                literal_positions_outside_body[literal].append(idx)
        elif body_context[idx - 1] and literal.startswith("# "):
            unknown_top_level_headings.append({"line": idx, "emitted_heading_literal": literal})

    for i, entry in enumerate(entries):
        end_line = (entries[i + 1]["start_line"] - 1) if i + 1 < len(entries) else len(lines)
        entry["end_line"] = end_line

    return entries, recognized_positions, literal_positions_outside_body, unknown_top_level_headings


def extract_subsections(lines: Sequence[str], top_sections: Sequence[Dict[str, Any]], body_context: Sequence[bool]) -> List[Dict[str, Any]]:
    section_by_line: Dict[int, Dict[str, Any]] = {}
    for section in top_sections:
        for line_no in range(section["start_line"], section["end_line"] + 1):
            section_by_line[line_no] = section

    out: List[Dict[str, Any]] = []
    pattern = re.compile(r"^## ([0-9]+(?:\.[0-9]+)*(?:[A-Z])?) ([A-Z][A-Z0-9_-]*(?: [A-Z][A-Z0-9_-]*)*)$")
    for idx, line in enumerate(lines, start=1):
        if not body_context[idx - 1] or not line.startswith("##") or line.startswith("###"):
            continue
        parent = section_by_line.get(idx)
        m = pattern.fullmatch(line)
        entry: Dict[str, Any] = {
            "emitted_header_literal": line,
            "start_line": idx,
            "belongs_to_recognized_section": bool(parent),
            "grammar_conformant": bool(m),
        }
        if parent and m:
            entry.update({
                "parent_section_name": parent["recognized_section_name"],
                "subsection_label": m.group(1),
                "subsection_title": m.group(2),
            })
        out.append(entry)
    return out


def parse_metadata_block(lines: Sequence[str], top_sections: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    metadata_section = next((s for s in top_sections if s.get("recognized_section_name") == "DOCUMENT_METADATA"), None)
    parsed_fields: Dict[str, Any] = {}
    duplicates: List[str] = []
    malformed: List[str] = []
    raw_lines: List[str] = []

    if metadata_section is None:
        return {"parsed_fields": parsed_fields, "duplicate_keys": duplicates, "malformed_keys": malformed, "raw_lines": raw_lines}

    start = metadata_section["start_line"]
    end = metadata_section["end_line"]
    for idx in range(start, end):
        line = lines[idx]
        if idx + 1 > end or line == "":
            break
        raw_lines.append(line)
        m = re.fullmatch(r"([A-Z0-9_]+): (.+)", line)
        if not m:
            malformed.append(line)
            continue
        key, raw_value = m.group(1), m.group(2)
        try:
            value = parse_metadata_literal(raw_value)
        except (ValueError, json.JSONDecodeError):
            malformed.append(line)
            continue
        if key in parsed_fields:
            duplicates.append(key)
        else:
            parsed_fields[key] = value

    return {"parsed_fields": parsed_fields, "duplicate_keys": duplicates, "malformed_keys": malformed, "raw_lines": raw_lines}


def validate_metadata(parsed_metadata: Dict[str, Any], ctx: ValidationContext) -> Dict[str, Any]:
    fields = dict(parsed_metadata.get("parsed_fields", {}))
    duplicates = parsed_metadata.get("duplicate_keys", [])
    malformed = parsed_metadata.get("malformed_keys", [])

    for dup in duplicates:
        ctx.add_defect(
            rule_id="VAL-STSF-003",
            location=f"/metadata/{dup}",
            message=f"Metadata key {dup} appears more than once.",
            expected=f"Metadata key {dup} appears exactly once.",
            observed=f"Duplicate key {dup} found.",
            remediation_class="STRUCTURAL",
            auto_fix_allowed=False,
        )

    for malformed_line in malformed:
        ctx.add_defect(
            rule_id="VAL-STSF-003",
            location="/metadata",
            message="Malformed metadata syntax detected.",
            expected="Metadata lines use KEY: VALUE with uppercase KEY tokens.",
            observed=malformed_line,
            remediation_class="FORMAT_ONLY",
            auto_fix_allowed=False,
        )

    for key in REQUIRED_METADATA_KEYS:
        if key not in fields:
            ctx.add_defect(
                rule_id="VAL-STSF-003",
                location=f"/metadata/{key}",
                message=f"Required metadata key {key} is missing.",
                expected=f"Metadata includes {key} exactly once.",
                observed="<missing>",
                remediation_class="STRUCTURAL",
                auto_fix_allowed=False,
            )

    validated: Dict[str, Any] = {}
    for key, value in fields.items():
        if key not in ALL_METADATA_KEYS:
            ctx.add_defect(
                rule_id="VAL-STSF-003",
                location=f"/metadata/{key}",
                message="Undeclared metadata field is not permitted.",
                expected="Metadata conforms to the closed SCHEMA_METADATA_RECORD field set.",
                observed=key,
                remediation_class="STRUCTURAL",
                auto_fix_allowed=False,
            )
            continue

        validated[key] = value
        if key in {"PROFILE_CLAIMS", "CANONICAL_REPOSITORY_LAYOUT", "CANONICAL_CURRENT_STATE_ARTIFACTS", "CANONICAL_AUTHORITY_CONTAINERS", "CANONICAL_MATERIALIZED_SURFACE_PATHS"}:
            if not isinstance(value, list):
                ctx.add_defect(
                    rule_id="VAL-STSF-003",
                    location=f"/metadata/{key}",
                    message=f"Metadata key {key} must be a single-line array.",
                    expected=f"{key} is an array value.",
                    observed=repr(value),
                    remediation_class="FORMAT_ONLY",
                    auto_fix_allowed=False,
                )
            continue

        if not isinstance(value, str):
            ctx.add_defect(
                rule_id="VAL-STSF-003",
                location=f"/metadata/{key}",
                message=f"Metadata key {key} must be a string.",
                expected=f"{key} is a string value.",
                observed=repr(value),
                remediation_class="FORMAT_ONLY",
                auto_fix_allowed=False,
            )
            continue

        if key == "STATUS" and value not in STATUS_ENUM:
            ctx.add_defect(
                rule_id="VAL-STSF-003",
                location=f"/metadata/{key}",
                message="Metadata STATUS is outside the allowed enum.",
                expected="STATUS in {DRAFT, REVIEW, PRODUCTION_READY, SUPERSEDED, REVOKED}.",
                observed=value,
                remediation_class="SEMANTIC",
                auto_fix_allowed=False,
            )
        elif key in METADATA_PATTERNS and not METADATA_PATTERNS[key].match(value):
            ctx.add_defect(
                rule_id="VAL-STSF-003",
                location=f"/metadata/{key}",
                message=f"Metadata key {key} is syntactically invalid.",
                expected=f"{key} satisfies its schema pattern.",
                observed=value,
                remediation_class="FORMAT_ONLY",
                auto_fix_allowed=False,
            )
        elif key in {"AUTHOR", "AUTHORITATIVE_BODY"} and value == "":
            ctx.add_defect(
                rule_id="VAL-STSF-003",
                location=f"/metadata/{key}",
                message=f"Metadata key {key} must not be empty.",
                expected=f"{key} has min_length >= 1.",
                observed="",
                remediation_class="FORMAT_ONLY",
                auto_fix_allowed=False,
            )

    profile_claims = fields.get("PROFILE_CLAIMS")
    if profile_claims is None:
        validated["PROFILE_CLAIMS"] = ["STSF_BASE_PROFILE"]
    elif not isinstance(profile_claims, list) or not all(isinstance(x, str) for x in profile_claims):
        pass
    else:
        bad = [x for x in profile_claims if x not in PROFILE_ENUM]
        if bad:
            ctx.add_defect(
                rule_id="VAL-STSF-003",
                location="/metadata/PROFILE_CLAIMS",
                message="PROFILE_CLAIMS contains an unsupported profile.",
                expected="PROFILE_CLAIMS items are STSF_BASE_PROFILE and/or STSF_CODEBASE_PROFILE.",
                observed=repr(profile_claims),
                remediation_class="SEMANTIC",
                auto_fix_allowed=False,
            )
        if len(set(profile_claims)) != len(profile_claims):
            ctx.add_defect(
                rule_id="VAL-STSF-003",
                location="/metadata/PROFILE_CLAIMS",
                message="PROFILE_CLAIMS contains duplicates.",
                expected="PROFILE_CLAIMS items are unique.",
                observed=repr(profile_claims),
                remediation_class="FORMAT_ONLY",
                auto_fix_allowed=False,
            )
        if "STSF_CODEBASE_PROFILE" in profile_claims and "STSF_BASE_PROFILE" not in profile_claims:
            ctx.add_defect(
                rule_id="VAL-STSF-003",
                location="/metadata/PROFILE_CLAIMS",
                message="STSF_CODEBASE_PROFILE requires STSF_BASE_PROFILE.",
                expected="PROFILE_CLAIMS includes STSF_BASE_PROFILE when STSF_CODEBASE_PROFILE is declared.",
                observed=repr(profile_claims),
                remediation_class="SEMANTIC",
                auto_fix_allowed=False,
            )

    if isinstance(fields.get("STATUS"), str) and fields["STATUS"] == "LEGACY":
        ctx.add_defect(
            rule_id="VAL-STSF-003",
            location="/metadata/STATUS",
            message="STATUS SHALL NOT equal LEGACY.",
            expected="STATUS is one of the allowed lifecycle states and not LEGACY.",
            observed="LEGACY",
            remediation_class="SEMANTIC",
            auto_fix_allowed=False,
        )

    for array_key in ["CANONICAL_REPOSITORY_LAYOUT", "CANONICAL_CURRENT_STATE_ARTIFACTS", "CANONICAL_AUTHORITY_CONTAINERS", "CANONICAL_MATERIALIZED_SURFACE_PATHS"]:
        arr = fields.get(array_key)
        if arr is None:
            continue
        if isinstance(arr, list):
            if len({json.dumps(x, sort_keys=True) for x in arr}) != len(arr):
                ctx.add_defect(
                    rule_id="VAL-STSF-003",
                    location=f"/metadata/{array_key}",
                    message=f"{array_key} contains duplicate entries.",
                    expected=f"{array_key} entries are unique.",
                    observed=repr(arr),
                    remediation_class="FORMAT_ONLY",
                    auto_fix_allowed=False,
                )

    for key in ("CANONICAL_AUTHORITY_CONTAINERS", "CANONICAL_MATERIALIZED_SURFACE_PATHS"):
        value = fields.get(key)
        if value is not None and (not isinstance(value, list) or not all(isinstance(x, str) and x for x in value) or len(set(value)) != len(value)):
            ctx.add_defect(rule_id="VAL-STSF-003", location="/metadata/"+key, message="Invalid typed metadata array", expected="Unique nonempty string array", observed=repr(value), remediation_class="STRUCTURAL", auto_fix_allowed=False)
        if key == "CANONICAL_AUTHORITY_CONTAINERS" and isinstance(value,list) and any(x not in ("std","prg","spl","cmp") for x in value):
            ctx.add_defect(rule_id="VAL-STSF-003", location="/metadata/"+key, message="Unknown authority container", expected="std/prg/spl/cmp", observed=repr(value), remediation_class="STRUCTURAL", auto_fix_allowed=False)
    for key, expected in (("CANONICAL_SOURCE_SYSTEM_ROOT_MODEL","MINIMAL_OPERATOR_ROOT"),("CANONICAL_HUMAN_ACCESS_DOCUMENT","read me.txt")):
        if key in fields and fields[key] != expected:
            ctx.add_defect(rule_id="VAL-STSF-003", location="/metadata/"+key, message="Invalid metadata literal", expected=expected, observed=repr(fields[key]), remediation_class="STRUCTURAL", auto_fix_allowed=False)
    if "CANONICAL_OPERATOR_ENTRYPOINT_PATTERN" in fields and (not isinstance(fields["CANONICAL_OPERATOR_ENTRYPOINT_PATTERN"],str) or not fields["CANONICAL_OPERATOR_ENTRYPOINT_PATTERN"]):
        ctx.add_defect(rule_id="VAL-STSF-003", location="/metadata/CANONICAL_OPERATOR_ENTRYPOINT_PATTERN", message="Invalid operator pattern", expected="Nonempty string", observed=repr(fields["CANONICAL_OPERATOR_ENTRYPOINT_PATTERN"]), remediation_class="STRUCTURAL", auto_fix_allowed=False)
    return validated


RECORD_SCHEMAS: Dict[str, Dict[str, Any]] = {
    "requirements": {
        "id_field": "requirement_id",
        "required": ["requirement_id", "statement", "priority", "testability"],
        "validators": {
            "requirement_id": re.compile(r"^REQ-[A-Z0-9-]+$"),
            "statement": "nonempty",
            "priority": {"CRITICAL", "HIGH", "MEDIUM", "LOW"},
            "rationale": "nonempty",
            "testability": {"EXACT", "DETERMINISTIC", "MANUAL_REVIEW"},
            "implementation_class": "nonempty",
            "failure_code": re.compile(r"^ERR_STSF_[A-Z0-9_]+$"),
        },
    },
    "interfaces": {
        "id_field": "interface_id",
        "required": [
            "interface_id",
            "purpose",
            "input_schema_ref",
            "output_schema_ref",
            "error_schema_ref",
            "determinism_class",
            "idempotency",
            "side_effect_class",
        ],
        "validators": {
            "interface_id": re.compile(r"^IFACE-STSF-[0-9]{3}$"),
            "purpose": "nonempty",
            "input_schema_ref": re.compile(r"^SCHEMA_[A-Z0-9_]+$"),
            "output_schema_ref": re.compile(r"^SCHEMA_[A-Z0-9_]+$"),
            "error_schema_ref": re.compile(r"^SCHEMA_[A-Z0-9_]+$"),
            "determinism_class": {"deterministic"},
            "idempotency": {"idempotent", "non_idempotent"},
            "side_effect_class": {"none", "controlled"},
        },
    },
    "artifacts": {
        "id_field": "artifact_id",
        "required": ["artifact_id", "artifact_type", "required", "path_pattern", "generation_source"],
        "validators": {
            "artifact_id": re.compile(r"^ART-[A-Z0-9-]+$"),
            "artifact_type": {"canonical_ast", "sidecar", "schema", "vector", "traceability", "report", "source_spec"},
            "required": "bool",
            "path_pattern": RELATIVE_ARTIFACT_PATH_PATTERN,
            "generation_source": {
                "canonical_ast_json",
                "requirement_records",
                "interface_records",
                "artifact_records",
                "validation_rule_records",
                "traceability_records",
            },
            "validation_rule_ids": "validation_rule_array",
        },
    },
    "traceability": {
        "id_field": "traceability_id",
        "required": ["traceability_id", "source_requirement_id", "target_surface"],
        "validators": {
            "traceability_id": re.compile(r"^TRACE-[A-Z0-9-]+$"),
            "source_requirement_id": re.compile(r"^REQ-[A-Z0-9-]+$"),
            "target_surface": "nonempty",
            "validation_rule_id": re.compile(r"^VAL-STSF-[0-9]{3}$"),
            "artifact_id": re.compile(r"^ART-[A-Z0-9-]+$"),
        },
    },
    "validation_rules": {
        "id_field": "rule_id",
        "required": ["rule_id", "severity", "assertion", "failure_condition", "error_code"],
        "validators": {
            "rule_id": re.compile(r"^VAL-STSF-[0-9]{3}$"),
            "severity": {"CRITICAL", "MAJOR", "MINOR", "INFORMATIONAL"},
            "assertion": "nonempty",
            "failure_condition": "nonempty",
            "error_code": re.compile(r"^ERR_STSF_[A-Z0-9_]+$"),
        },
    },
}


def _record_field_value_conforms(validator: Any, value: Any) -> bool:
    if validator == "nonempty":
        return isinstance(value, str) and value != ""
    if validator == "bool":
        return isinstance(value, bool)
    if validator == "validation_rule_array":
        if not isinstance(value, list):
            return False
        if any(not isinstance(v, str) or not re.match(r"^VAL-STSF-[0-9]{3}$", v) for v in value):
            return False
        return len(set(value)) == len(value)
    if isinstance(validator, set):
        return value in validator
    if hasattr(validator, "match"):
        return isinstance(value, str) and bool(validator.match(value))
    return False



def validate_record_fields(family: str, raw_fields: Dict[str, Any], *, enforce_closed: bool = True) -> bool:
    schema = RECORD_SCHEMAS[family]
    allowed_keys = set(schema["validators"].keys())
    for key in schema["required"]:
        if key not in raw_fields:
            return False
    if enforce_closed and any(key not in allowed_keys for key in raw_fields):
        return False
    for key, value in raw_fields.items():
        validator = schema["validators"].get(key)
        if validator is None:
            if enforce_closed:
                return False
            continue
        if not _record_field_value_conforms(validator, value):
            return False
    return True


def extract_records(lines: Sequence[str], body_context: Sequence[bool]) -> Dict[str, List[Dict[str, Any]]]:
    extracted: Dict[str, List[Dict[str, Any]]] = {family: [] for family in RECORD_FAMILY_ORDER}
    idx = 0
    current_semantic_heading: str | None = None
    while idx < len(lines):
        line = lines[idx]
        if body_context[idx] and line.startswith("### ") and len(line) > 4:
            current_semantic_heading = line[4:]
            idx += 1
            continue
        if body_context[idx] and line in RECORD_WRAPPERS:
            family = RECORD_WRAPPERS[line]
            start_line = idx + 1
            j = idx + 1
            raw_fields: Dict[str, Any] = {}
            duplicate_fields: List[str] = []
            malformed_field_lines: List[Dict[str, Any]] = []
            while j < len(lines):
                next_line = lines[j]
                if next_line == "" or not next_line.startswith((" ", "\t")):
                    break
                m = re.fullmatch(r"  ([a-z][a-z0-9_]*): (.+)", next_line)
                if not m:
                    malformed_field_lines.append({"line_no": j + 1, "content": next_line})
                    j += 1
                    continue
                key, raw_value = m.group(1), m.group(2)
                try:
                    value = parse_record_literal(raw_value)
                except (ValueError, json.JSONDecodeError):
                    malformed_field_lines.append({"line_no": j + 1, "content": next_line})
                    j += 1
                    continue
                if key in raw_fields:
                    duplicate_fields.append(key)
                else:
                    raw_fields[key] = value
                j += 1
            schema_conformant = validate_record_fields(family, raw_fields) and not duplicate_fields and not malformed_field_lines
            id_field = RECORD_SCHEMAS[family]["id_field"]
            record_identifier = raw_fields.get(id_field)
            candidate = {
                "record_family": f"{family[:-1] if family.endswith('s') else family}_record" if family != "traceability" else "traceability_record",
                "wrapper_label": line,
                "source_start_line": start_line,
                "source_end_line": max(start_line, j),
                "raw_field_map": raw_fields,
                "schema_conformant": schema_conformant,
                "duplicate_fields": list(dict.fromkeys(duplicate_fields)),
                "malformed_field_lines": malformed_field_lines,
                "semantic_heading": current_semantic_heading,
                "placement_conformant": current_semantic_heading == SEMANTIC_RECORD_HEADINGS[family],
            }
            if isinstance(record_identifier, str) and record_identifier:
                candidate["record_identifier"] = record_identifier
            extracted[family].append(candidate)
            idx = j
            continue
        idx += 1
    return extracted


def public_record_candidates(candidates: Dict[str, List[Dict[str, Any]]]) -> Dict[str, List[Dict[str, Any]]]:
    return {
        family: [{key: value for key, value in item.items() if key not in _RECORD_INTERNAL_FIELDS} for item in items]
        for family, items in candidates.items()
    }


def canonical_records_from_candidates(candidates: Dict[str, List[Dict[str, Any]]], *, enforce_placement: bool = False) -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = {family: [] for family in RECORD_FAMILY_ORDER}
    for family, items in candidates.items():
        out[family] = [
            dict(item["raw_field_map"])
            for item in items
            if item.get("schema_conformant") and (not enforce_placement or item.get("placement_conformant"))
        ]
    return out


def describe_record_schema_failure(family: str, candidate: Dict[str, Any]) -> str:
    raw_fields = candidate.get("raw_field_map", {}) if isinstance(candidate, dict) else {}
    schema = RECORD_SCHEMAS[family]
    allowed_keys = set(schema["validators"].keys())
    missing = [key for key in schema["required"] if key not in raw_fields]
    extra = sorted(key for key in raw_fields if key not in allowed_keys)
    invalid = sorted(
        key for key, value in raw_fields.items()
        if key in schema["validators"] and not _record_field_value_conforms(schema["validators"][key], value)
    )
    duplicate_fields = candidate.get("duplicate_fields", []) if isinstance(candidate, dict) else []
    malformed_field_lines = candidate.get("malformed_field_lines", []) if isinstance(candidate, dict) else []
    parts: List[str] = []
    if missing:
        parts.append(f"missing_required={missing}")
    if extra:
        parts.append(f"undeclared_fields={extra}")
    if invalid:
        parts.append(f"invalid_fields={invalid}")
    if duplicate_fields:
        parts.append(f"duplicate_fields={duplicate_fields}")
    if malformed_field_lines:
        rendered = [f"line {entry['line_no']}: {entry['content']}" for entry in malformed_field_lines[:5]]
        parts.append(f"malformed_record_lines={rendered}")
    return "; ".join(parts) if parts else "nonconformant_record_instance"


def validate_record_candidates(record_candidates: Dict[str, List[Dict[str, Any]]], ctx: ValidationContext, *, enforce_placement: bool = False) -> None:
    for family, candidates in record_candidates.items():
        for candidate in candidates:
            identifier = candidate.get("record_identifier") or f"line-{candidate.get('source_start_line')}"
            if not candidate.get("schema_conformant"):
                ctx.add_defect(
                    rule_id="VAL-STSF-010",
                    location=f"/record/{family}/{identifier}",
                    message="Record instance is not conformant to its closed schema.",
                    expected=f"{family} record contains only declared fields, includes all required fields, and every emitted value satisfies its schema.",
                    observed=describe_record_schema_failure(family, candidate),
                    remediation_class="SEMANTIC",
                    auto_fix_allowed=False,
                )
                continue
            if enforce_placement and not candidate.get("placement_conformant"):
                ctx.add_defect(
                    rule_id="VAL-STSF-010",
                    location=f"/record/{family}/{identifier}/placement",
                    message="Intrinsic record instance appears under the wrong third-level semantic family heading.",
                    expected=f"heading={SEMANTIC_RECORD_HEADINGS[family]}",
                    observed=f"heading={candidate.get('semantic_heading')}",
                    remediation_class="SEMANTIC",
                    auto_fix_allowed=False,
                )


def validate_section_structure(
    top_sections: Sequence[Dict[str, Any]],
    recognized_positions: Dict[str, List[int]],
    literal_positions_outside_body: Dict[str, List[int]],
    unknown_top_level_headings: Sequence[Dict[str, Any]],
    ctx: ValidationContext,
) -> None:
    observed_order: List[str] = [section["recognized_section_name"] for section in sorted(top_sections, key=lambda s: s["start_line"])]
    expected_order = CANONICAL_SECTION_NAMES
    problems: List[str] = []
    for name in expected_order:
        count = len(recognized_positions[name])
        if count == 0:
            problems.append(f"missing {name}")
        elif count > 1:
            problems.append(f"duplicate {name}")
    if observed_order != expected_order:
        problems.append(f"reordered canonical headings: observed={observed_order}")
    if unknown_top_level_headings:
        problems.append(
            "unknown top-level headings: "
            + ", ".join(f"line {item['line']}={item['emitted_heading_literal']!r}" for item in unknown_top_level_headings)
        )
    if problems:
        ctx.add_defect(
            rule_id="VAL-STSF-001",
            location="/document",
            message="Canonical top-level section set is missing, duplicated, renamed, or out of order.",
            expected="All fifteen canonical top-level headings appear exactly once and in exact order.",
            observed="; ".join(problems),
            remediation_class="STRUCTURAL",
            auto_fix_allowed=False,
        )

    for literal, outside_lines in literal_positions_outside_body.items():
        if outside_lines:
            _, section_name = HEADING_LITERAL_TO_INFO[literal]
            if not recognized_positions[section_name]:
                ctx.add_defect(
                    rule_id="VAL-STSF-002",
                    location=f"/section/{section_name}",
                    message="A required section heading exists only outside document-body scanning context.",
                    expected=f"{literal} is emitted as an actual top-level heading in document-body context.",
                    observed=f"Found only outside body context at lines {outside_lines}.",
                    remediation_class="STRUCTURAL",
                    auto_fix_allowed=False,
                )


def validate_subsection_headers(subsection_headers: Sequence[Dict[str, Any]], ctx: ValidationContext) -> None:
    for entry in subsection_headers:
        if entry.get("grammar_conformant") and entry.get("belongs_to_recognized_section"):
            continue
        ctx.add_defect(
            rule_id="VAL-STSF-002",
            location="/document",
            message="Malformed or unbound subsection header detected.",
            expected='Subsection headers match "## <numeric-label> <UPPERCASE_TITLE>" exactly and belong to a recognized top-level section.',
            observed=f"line {entry.get('start_line')}: {entry.get('emitted_header_literal')!r}",
            remediation_class="STRUCTURAL",
            auto_fix_allowed=False,
        )


def validate_context_integrity(
    lines: Sequence[str],
    body_context: Sequence[bool],
    fence_spans: Sequence[Tuple[int, int]],
    unclosed_fence: bool,
    ctx: ValidationContext,
) -> None:
    if not unclosed_fence:
        return
    affected_literals: List[str] = []
    for line_no, line in enumerate(lines, start=1):
        literal = line.rstrip("\n")
        if body_context[line_no - 1]:
            continue
        if literal in CANONICAL_HEADING_LITERALS or literal in RECORD_WRAPPERS:
            affected_literals.append(f"line {line_no}: {literal}")
    if affected_literals:
        span = fence_spans[-1] if fence_spans else (len(lines), len(lines))
        ctx.add_defect(
            rule_id="VAL-STSF-015",
            location="/document",
            message="Malformed scanning context could alter heading or wrapper recognition.",
            expected="Fenced and other non-body contexts terminate deterministically without affecting structural recognition.",
            observed=f"Unterminated fenced region {span[0]}-{span[1]} contains heading-like or wrapper-like literals: {'; '.join(affected_literals[:6])}",
            remediation_class="STRUCTURAL",
            auto_fix_allowed=False,
        )


def record_id_lookup(records: Dict[str, List[Dict[str, Any]]], family: str, id_field: str) -> Dict[str, List[Dict[str, Any]]]:
    lookup: Dict[str, List[Dict[str, Any]]] = {}
    for record in records.get(family, []):
        rid = record.get(id_field)
        if isinstance(rid, str):
            lookup.setdefault(rid, []).append(record)
    return lookup


def _version_claim_match_is_negated(line: str, match_start: int, match_end: int) -> bool:
    prefix_patterns = NEGATIVE_VERSION_CLAIM_PATTERNS + GENERIC_NEGATIVE_CLAIM_PATTERNS
    suffix_patterns = [
        re.compile(r"(?i)\bforbidden\b"),
        re.compile(r"(?i)\bprohibited\b"),
        re.compile(r"(?i)\bdisallowed\b"),
        re.compile(r"(?i)\bnot permitted\b"),
    ]

    last_negation_end = -1
    for pattern in prefix_patterns:
        for neg_match in pattern.finditer(line):
            if neg_match.end() <= match_start and neg_match.end() > last_negation_end:
                last_negation_end = neg_match.end()
    if last_negation_end >= 0:
        intervening_text = line[last_negation_end:match_start]
        if not ADVERSATIVE_CLAIM_BREAK_PATTERN.search(intervening_text):
            return True

    earliest_suffix_start = None
    for pattern in suffix_patterns:
        neg_match = pattern.search(line, pos=match_end)
        if neg_match and (earliest_suffix_start is None or neg_match.start() < earliest_suffix_start):
            earliest_suffix_start = neg_match.start()
    if earliest_suffix_start is not None:
        intervening_text = line[match_end:earliest_suffix_start]
        if not ADVERSATIVE_CLAIM_BREAK_PATTERN.search(intervening_text):
            return True
    return False


def validate_version_claims(lines: Sequence[str], body_context: Sequence[bool], ctx: ValidationContext) -> None:
    matched: List[str] = []
    for line_no, line in enumerate(lines, start=1):
        if not body_context[line_no - 1]:
            continue
        stripped = line.strip()
        if stripped.startswith(VERSION_CLAIM_LINE_EXEMPT_PREFIXES):
            continue
        for pattern in VERSION_CLAIM_PATTERNS:
            m = pattern.search(line)
            if not m:
                continue
            if _version_claim_match_is_negated(line, m.start(), m.end()):
                continue
            matched.append(f"line {line_no}: {m.group(0)}")
            break
    if matched:
        ctx.add_defect(
            rule_id="VAL-STSF-005",
            location="/document",
            message="Backward-compatibility or inherited-validity claim language is present.",
            expected="No current-version conformance claim is based on backward compatibility, grandfathering, partial migration, aliasing, relabeling, or inherited validity.",
            observed="; ".join(matched[:6]),
            remediation_class="VERSIONING",
            auto_fix_allowed=False,
        )


def validate_codebase_profile(metadata: Dict[str, Any], records: Dict[str, List[Dict[str, Any]]], ctx: ValidationContext) -> None:
    profiles = metadata.get("PROFILE_CLAIMS", ["STSF_BASE_PROFILE"])
    if "STSF_CODEBASE_PROFILE" not in profiles:
        return

    missing_families = [family for family in RECORD_FAMILY_ORDER if not records.get(family)]
    if missing_families:
        ctx.add_defect(
            rule_id="VAL-STSF-010",
            location="/record",
            message="Codebase-profile record families are incomplete.",
            expected="Requirement, interface, artifact, traceability, and validation-rule records are all declared and instantiated.",
            observed=f"Missing or empty families: {', '.join(missing_families)}",
            remediation_class="SEMANTIC",
            auto_fix_allowed=False,
        )

    for family in RECORD_FAMILY_ORDER:
        id_field = RECORD_SCHEMAS[family]["id_field"]
        ids = [record.get(id_field) for record in records.get(family, []) if isinstance(record.get(id_field), str)]
        if len(set(ids)) != len(ids):
            ctx.add_defect(
                rule_id="VAL-STSF-010",
                location=f"/record/{family}",
                message=f"Duplicate identifiers detected in {family} records.",
                expected=f"{family} identifiers are unique within document scope.",
                observed=repr(ids),
                remediation_class="SEMANTIC",
                auto_fix_allowed=False,
            )

    if metadata.get("IDENTIFIER") == "STD-STSF-001":
        validation_rule_records = records.get("validation_rules", [])
        observed_by_id: Dict[str, List[Dict[str, Any]]] = {}
        for record in validation_rule_records:
            rule_id = record.get("rule_id")
            if isinstance(rule_id, str):
                observed_by_id.setdefault(rule_id, []).append(record)
        expected_ids = set(CANONICAL_VALIDATION_RULE_SPECS)
        observed_ids = set(observed_by_id)
        missing_ids = sorted(expected_ids - observed_ids)
        extra_ids = sorted(observed_ids - expected_ids)
        mismatched: List[str] = []
        for rule_id in sorted(expected_ids & observed_ids):
            expected_severity, expected_error = CANONICAL_VALIDATION_RULE_SPECS[rule_id]
            for record in observed_by_id[rule_id]:
                if record.get("severity") != expected_severity or record.get("error_code") != expected_error:
                    mismatched.append(f"{rule_id}:severity={record.get('severity')},error_code={record.get('error_code')}")
        if missing_ids or extra_ids or mismatched or any(len(items) != 1 for items in observed_by_id.values()):
            duplicate_ids = sorted(rule_id for rule_id, items in observed_by_id.items() if len(items) != 1)
            ctx.add_defect(
                rule_id="VAL-STSF-010",
                location="/record/validation_rules",
                message="Self-hosting canonical validation-rule record projection is incomplete or inconsistent.",
                expected=f"Exactly one record for each canonical rule with matching severity and error_code; expected_count={len(expected_ids)}.",
                observed=f"record_count={len(validation_rule_records)}; missing={missing_ids}; extra={extra_ids}; duplicates={duplicate_ids}; mismatched={mismatched}",
                remediation_class="SEMANTIC",
                auto_fix_allowed=False,
            )

    artifact_records = records.get("artifacts", [])
    declared_paths = metadata.get("CANONICAL_MATERIALIZED_SURFACE_PATHS", metadata.get("CANONICAL_CURRENT_STATE_ARTIFACTS", []))
    required_output_artifacts = [
        record for record in artifact_records if record.get("required") is True and record.get("artifact_type") in {"canonical_ast", "sidecar"}
    ]

    if not artifact_records or not required_output_artifacts:
        ctx.add_defect(
            rule_id="VAL-STSF-011",
            location="/record/artifacts",
            message="Artifact declarations are absent or incomplete for codebase-profile requirements.",
            expected="Artifact records include required canonical_ast and/or sidecar outputs supporting current-state artifact generation.",
            observed=f"artifact_count={len(artifact_records)}, required_output_artifact_count={len(required_output_artifacts)}",
            remediation_class="SEMANTIC",
            auto_fix_allowed=False,
        )
    else:
        required_paths = [record.get("path_pattern") for record in required_output_artifacts]
        missing_from_metadata = [path for path in required_paths if path not in declared_paths]
        extra_in_metadata = [path for path in declared_paths if path not in required_paths]
        if missing_from_metadata or extra_in_metadata:
            ctx.add_defect(
                rule_id="VAL-STSF-011",
                location="/metadata/CANONICAL_MATERIALIZED_SURFACE_PATHS",
                message="Materialized-surface artifact declarations do not reconcile with required artifact records.",
                expected="Metadata and required canonical_ast/sidecar artifact records match exactly by relative path.",
                observed=f"missing_from_metadata={missing_from_metadata}; extra_in_metadata={extra_in_metadata}",
                remediation_class="SEMANTIC",
                auto_fix_allowed=False,
            )

    requirement_lookup = record_id_lookup(records, "requirements", "requirement_id")
    artifact_lookup = record_id_lookup(records, "artifacts", "artifact_id")
    rule_lookup = record_id_lookup(records, "validation_rules", "rule_id")
    traceability_records = records.get("traceability", [])
    if not traceability_records:
        ctx.add_defect(
            rule_id="VAL-STSF-012",
            location="/record/traceability",
            message="Traceability records are absent.",
            expected="Codebase-profile documents include deterministic traceability records.",
            observed="traceability_count=0",
            remediation_class="SEMANTIC",
            auto_fix_allowed=False,
        )
    else:
        unresolved: List[str] = []
        for record in traceability_records:
            trace_id = record.get("traceability_id", "<unknown>")
            req_id = record.get("source_requirement_id")
            if not isinstance(req_id, str) or req_id not in requirement_lookup:
                unresolved.append(f"{trace_id}:source_requirement_id={req_id}")
            validation_rule_id = record.get("validation_rule_id")
            artifact_id = record.get("artifact_id")
            if validation_rule_id is None and artifact_id is None:
                unresolved.append(f"{trace_id}:no target binding")
            if isinstance(validation_rule_id, str) and validation_rule_id not in rule_lookup:
                unresolved.append(f"{trace_id}:validation_rule_id={validation_rule_id}")
            if isinstance(artifact_id, str) and artifact_id not in artifact_lookup:
                unresolved.append(f"{trace_id}:artifact_id={artifact_id}")
        if unresolved:
            ctx.add_defect(
                rule_id="VAL-STSF-012",
                location="/record/traceability",
                message="Traceability records are unresolved or non-deterministic.",
                expected="Each traceability record links a declared requirement to declared validation or artifact surfaces deterministically.",
                observed="; ".join(unresolved[:10]),
                remediation_class="SEMANTIC",
                auto_fix_allowed=False,
            )


def build_canonical_ast(
    metadata: Dict[str, Any],
    top_sections: Sequence[Dict[str, Any]],
    subsection_headers: Sequence[Dict[str, Any]],
    records: Dict[str, List[Dict[str, Any]]],
    lines: Sequence[str],
    record_candidates: Dict[str, List[Dict[str, Any]]],
) -> Dict[str, Any]:
    section_map = {section["recognized_section_name"]: section for section in top_sections}

    record_spans: set[int] = set()
    for family_items in record_candidates.values():
        for item in family_items:
            for line_no in range(item["source_start_line"], item["source_end_line"] + 1):
                record_spans.add(line_no)

    subsection_by_section: Dict[str, List[Dict[str, Any]]] = {name: [] for name in CANONICAL_SECTION_NAMES}
    for subsection in subsection_headers:
        if subsection.get("belongs_to_recognized_section"):
            subsection_by_section[subsection["parent_section_name"]].append(subsection)
    for items in subsection_by_section.values():
        items.sort(key=lambda x: x["start_line"])

    sections_output: List[Dict[str, Any]] = []
    for ordinal, section_name, _ in CANONICAL_TOP_LEVEL_HEADINGS:
        section = section_map[section_name]
        section_start = section["start_line"]
        section_end = section["end_line"]
        subsections = subsection_by_section[section_name]

        prelude_start = section_start + 1
        prelude_end = (subsections[0]["start_line"] - 1) if subsections else section_end
        prelude_lines = [
            lines[line_no - 1].rstrip("\n")
            for line_no in range(prelude_start, prelude_end + 1)
            if line_no not in record_spans
        ]

        subsection_entries: List[Dict[str, Any]] = []
        for i, subsection in enumerate(subsections):
            body_start = subsection["start_line"] + 1
            body_end = (subsections[i + 1]["start_line"] - 1) if i + 1 < len(subsections) else section_end
            body_lines = [
                lines[line_no - 1].rstrip("\n")
                for line_no in range(body_start, body_end + 1)
                if line_no not in record_spans
            ]
            subsection_entries.append(
                {
                    "parent_section_name": section_name,
                    "subsection_label": subsection["subsection_label"],
                    "subsection_title": subsection["subsection_title"],
                    "normalized_body": trimmed_join(body_lines),
                }
            )

        sections_output.append(
            {
                "section_name": section_name,
                "section_ordinal": ordinal,
                "normalized_body": trimmed_join(prelude_lines),
                "subsections": subsection_entries,
            }
        )

    metadata_out = {key: metadata[key] for key in sorted(metadata.keys()) if key in ALL_METADATA_KEYS and key in metadata}
    records_out = {family: records.get(family, []) for family in LEXICOGRAPHIC_RECORD_ORDER}
    return {
        "metadata": metadata_out,
        "sections": sections_output,
        "records": records_out,
    }


def _parsed_top_level_section_entry_numeric_domain_conforms(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    if not _integer_at_least(value.get("start_line"), 1) or not _integer_at_least(value.get("end_line"), 1):
        return False
    if value["end_line"] < value["start_line"]:
        return False
    if "section_ordinal" in value and not _integer_at_least(value.get("section_ordinal"), 1):
        return False
    return True


def _parsed_subsection_header_numeric_domain_conforms(value: Any) -> bool:
    return isinstance(value, dict) and _integer_at_least(value.get("start_line"), 1)


def _extracted_record_candidate_numeric_domain_conforms(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and _integer_at_least(value.get("source_start_line"), 1)
        and _integer_at_least(value.get("source_end_line"), 1)
        and value["source_end_line"] >= value["source_start_line"]
    )


def _numeric_domain_standard_conforms(document_text: str) -> bool:
    required = {
        "SCHEMA_DEFECT_SEVERITY_COUNTS": {"CRITICAL": 0, "MAJOR": 0, "MINOR": 0, "INFORMATIONAL": 0},
        "SCHEMA_DEFECT_LOCATION_SUMMARY_ENTRY": {"count": 1},
        "SCHEMA_CANONICAL_SECTION_ENTRY": {"section_ordinal": 1},
        "SCHEMA_CANONICAL_STREAM_DESCRIPTOR": {"byte_length": 0},
        "SCHEMA_GENERATED_ARTIFACT_ENTRY": {"byte_length": 0},
        "SCHEMA_PARSED_TOP_LEVEL_SECTION_ENTRY": {"section_ordinal": 1, "start_line": 1, "end_line": 1},
        "SCHEMA_PARSED_SUBSECTION_HEADER": {"start_line": 1},
        "SCHEMA_EXTRACTED_RECORD_CANDIDATE": {"source_start_line": 1, "source_end_line": 1},
    }
    blocks: Dict[str, str] = {}
    matches = list(re.finditer(r"(?m)^## [^\n]* (SCHEMA_[A-Z0-9_]+)\n", document_text))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(document_text)
        blocks[match.group(1)] = document_text[match.start():end]
    for schema_id, fields in required.items():
        block = blocks.get(schema_id, "")
        for field, minimum in fields.items():
            pattern = rf"(?m)^  {re.escape(field)}:\n    type: integer\n    minimum: {minimum}$"
            if re.search(pattern, block) is None:
                return False
    return True


def parse_document_output_conforms(parsed_document: Any) -> bool:
    if not isinstance(parsed_document, dict):
        return False
    if set(parsed_document.keys()) != {"metadata", "normalized_document_text", "section_inventory", "extracted_records", "structural_acceptance_status", "defects"}:
        return False
    if not isinstance(parsed_document.get("normalized_document_text"), str):
        return False
    if parsed_document.get("structural_acceptance_status") not in {"STRUCTURALLY_ACCEPTED", "STRUCTURALLY_REJECTED"}:
        return False

    metadata = parsed_document.get("metadata")
    if not isinstance(metadata, dict):
        return False

    section_inventory = parsed_document.get("section_inventory")
    if not isinstance(section_inventory, dict):
        return False
    if set(section_inventory.keys()) != {"top_level_sections", "subsection_headers"}:
        return False
    top_level_sections = section_inventory.get("top_level_sections")
    subsection_headers = section_inventory.get("subsection_headers")
    if not isinstance(top_level_sections, list) or not isinstance(subsection_headers, list):
        return False
    if any(not _parsed_top_level_section_entry_numeric_domain_conforms(item) for item in top_level_sections):
        return False
    if any(not _parsed_subsection_header_numeric_domain_conforms(item) for item in subsection_headers):
        return False

    extracted_records = parsed_document.get("extracted_records")
    if not isinstance(extracted_records, dict):
        return False
    if set(extracted_records.keys()) != set(RECORD_FAMILY_ORDER):
        return False
    if any(not isinstance(extracted_records.get(family), list) for family in RECORD_FAMILY_ORDER):
        return False
    for family in RECORD_FAMILY_ORDER:
        if any(not _extracted_record_candidate_numeric_domain_conforms(item) for item in extracted_records[family]):
            return False

    defects = parsed_document.get("defects")
    if not isinstance(defects, list):
        return False
    required_defect_keys = {
        "defect_id",
        "rule_id",
        "severity",
        "location",
        "message",
        "expected",
        "observed",
        "error_code",
        "remediation_class",
        "auto_fix_allowed",
    }
    for defect in defects:
        if not isinstance(defect, dict):
            return False
        if set(defect.keys()) != required_defect_keys:
            return False
    return True


def metadata_record_conforms(metadata: Any) -> bool:
    if not isinstance(metadata, dict):
        return False
    if any(key not in ALL_METADATA_KEYS for key in metadata):
        return False
    if any(key not in metadata for key in REQUIRED_METADATA_KEYS):
        return False
    for key in REQUIRED_METADATA_KEYS:
        value = metadata.get(key)
        if not isinstance(value, str):
            return False
        if key == "STATUS":
            if value not in STATUS_ENUM or value == "LEGACY":
                return False
        elif key in {"AUTHOR", "AUTHORITATIVE_BODY"}:
            if value == "":
                return False
        elif key in METADATA_PATTERNS and not METADATA_PATTERNS[key].match(value):
            return False
    profile_claims = metadata.get("PROFILE_CLAIMS")
    if profile_claims is not None:
        if not isinstance(profile_claims, list) or not all(isinstance(item, str) for item in profile_claims):
            return False
        if any(item not in PROFILE_ENUM for item in profile_claims):
            return False
        if len(set(profile_claims)) != len(profile_claims):
            return False
        if "STSF_CODEBASE_PROFILE" in profile_claims and "STSF_BASE_PROFILE" not in profile_claims:
            return False
    for key in ["CANONICAL_REPOSITORY_LAYOUT", "CANONICAL_CURRENT_STATE_ARTIFACTS"]:
        arr = metadata.get(key)
        if arr is None:
            continue
        if not isinstance(arr, list) or not all(isinstance(item, str) for item in arr):
            return False
        if len(set(arr)) != len(arr):
            return False
    return True


def canonical_section_entry_conforms(section: Any, expected_name: str, expected_ordinal: int) -> bool:
    if not isinstance(section, dict):
        return False
    if set(section.keys()) != {"section_name", "section_ordinal", "normalized_body", "subsections"}:
        return False
    if section.get("section_name") != expected_name:
        return False
    if not _integer_at_least(section.get("section_ordinal"), 1) or section.get("section_ordinal") != expected_ordinal:
        return False
    if not isinstance(section.get("normalized_body"), str):
        return False
    subsections = section.get("subsections")
    if not isinstance(subsections, list):
        return False
    for subsection in subsections:
        if not isinstance(subsection, dict):
            return False
        if set(subsection.keys()) != {"parent_section_name", "subsection_label", "subsection_title", "normalized_body"}:
            return False
        if subsection.get("parent_section_name") != expected_name:
            return False
        if not isinstance(subsection.get("subsection_label"), str) or subsection["subsection_label"] == "":
            return False
        if not isinstance(subsection.get("subsection_title"), str) or subsection["subsection_title"] == "":
            return False
        if not isinstance(subsection.get("normalized_body"), str):
            return False
    return True


def record_container_conforms(records: Any) -> bool:
    if not isinstance(records, dict):
        return False
    if set(records.keys()) != set(RECORD_FAMILY_ORDER):
        return False
    for family in RECORD_FAMILY_ORDER:
        items = records.get(family)
        if not isinstance(items, list):
            return False
        id_field = RECORD_SCHEMAS[family]["id_field"]
        ids: List[str] = []
        for item in items:
            if not isinstance(item, dict):
                return False
            if not validate_record_fields(family, item, enforce_closed=True):
                return False
            rid = item.get(id_field)
            if not isinstance(rid, str):
                return False
            ids.append(rid)
        if len(set(ids)) != len(ids):
            return False
    return True


def canonical_ast_container_conforms(canonical_ast_json: Any) -> bool:
    if not isinstance(canonical_ast_json, dict):
        return False
    if set(canonical_ast_json.keys()) != {"metadata", "sections", "records"}:
        return False
    if not metadata_record_conforms(canonical_ast_json.get("metadata")):
        return False
    sections = canonical_ast_json.get("sections")
    if not isinstance(sections, list) or len(sections) != len(CANONICAL_TOP_LEVEL_HEADINGS):
        return False
    for ordinal, section_name, _ in CANONICAL_TOP_LEVEL_HEADINGS:
        section = sections[ordinal - 1]
        if not canonical_section_entry_conforms(section, section_name, ordinal):
            return False
    if not record_container_conforms(canonical_ast_json.get("records")):
        return False
    return True


def _parse_document_state(document_text: str) -> Dict[str, Any]:
    normalized_text = normalize_text(document_text)
    lines = normalized_text.splitlines()
    ctx = ValidationContext()

    body_context, fence_spans, unclosed_fence = scan_contexts(lines)
    top_sections, recognized_positions, literal_positions_outside_body, unknown_top_level_headings = extract_top_level_sections(lines, body_context)
    subsection_headers = extract_subsections(lines, top_sections, body_context)
    parsed_metadata = parse_metadata_block(lines, top_sections)
    validated_metadata = validate_metadata(parsed_metadata, ctx)
    record_candidates = extract_records(lines, body_context)

    validate_section_structure(top_sections, recognized_positions, literal_positions_outside_body, unknown_top_level_headings, ctx)
    validate_subsection_headers(subsection_headers, ctx)
    validate_context_integrity(lines, body_context, fence_spans, unclosed_fence, ctx)

    structural_rule_ids = {"VAL-STSF-001", "VAL-STSF-002", "VAL-STSF-003", "VAL-STSF-015"}
    structural_acceptance_status = (
        "STRUCTURALLY_REJECTED"
        if any(d["rule_id"] in structural_rule_ids and d["severity"] == "CRITICAL" for d in ctx.defects)
        else "STRUCTURALLY_ACCEPTED"
    )

    parse_output = {
        "metadata": parsed_metadata,
        "normalized_document_text": normalized_text,
        "section_inventory": {
            "top_level_sections": top_sections,
            "subsection_headers": [{k: v for k, v in entry.items() if k != "grammar_conformant"} for entry in subsection_headers],
        },
        "extracted_records": public_record_candidates(record_candidates),
        "structural_acceptance_status": structural_acceptance_status,
        "defects": sort_and_dedupe_defects([d for d in ctx.defects if d["rule_id"] in structural_rule_ids]),
    }

    return {
        "normalized_text": normalized_text,
        "lines": lines,
        "body_context": body_context,
        "ctx": ctx,
        "top_sections": top_sections,
        "unknown_top_level_headings": unknown_top_level_headings,
        "subsection_headers": subsection_headers,
        "validated_metadata": validated_metadata,
        "record_candidates": record_candidates,
        "structural_acceptance_status": structural_acceptance_status,
        "parse_output": parse_output,
    }


def parse_document(document_bytes_base64: str) -> Dict[str, Any]:
    _raw, document_text, decode_defect = _decode_document_bytes_base64(document_bytes_base64)
    if decode_defect is not None or document_text is None:
        return _decode_failure_parse_output(decode_defect)
    return _parse_document_state(document_text)["parse_output"]


def canonicalize_document(
    parsed_document: Dict[str, Any],
    structural_acceptance_status: str = "STRUCTURALLY_ACCEPTED",
    canonical_evidence_mode: str = "standard",
) -> Dict[str, Any]:
    parsed_document = _require_mapping(parsed_document, parameter_name="parsed_document")
    structural_acceptance_status = _require_version_string(structural_acceptance_status, parameter_name="structural_acceptance_status")
    canonical_evidence_mode = _require_version_string(canonical_evidence_mode, parameter_name="canonical_evidence_mode")
    if canonical_evidence_mode not in {"standard", "audit"}:
        raise ValueError("canonical_evidence_mode must be standard or audit")
    if structural_acceptance_status != "STRUCTURALLY_ACCEPTED" or parsed_document.get("structural_acceptance_status") != "STRUCTURALLY_ACCEPTED":
        return {
            "defects": [
                build_defect(
                    rule_id="VAL-STSF-006",
                    location="/ast",
                    message="Intrinsic canonicalization requires structurally accepted parsed input.",
                    expected="parsed_document.structural_acceptance_status=STRUCTURALLY_ACCEPTED and interface structural_acceptance_status=STRUCTURALLY_ACCEPTED.",
                    observed=f"parsed_document.structural_acceptance_status={parsed_document.get('structural_acceptance_status')}, interface structural_acceptance_status={structural_acceptance_status}",
                    remediation_class="STRUCTURAL",
                    auto_fix_allowed=False,
                )
            ]
        }
    if not parse_document_output_conforms(parsed_document):
        return {
            "defects": [
                build_defect(
                    rule_id="VAL-STSF-006",
                    location="/ast",
                    message="Intrinsic canonicalization requires parsed_document to conform exactly to the parse_document output schema.",
                    expected="parsed_document matches the parse_document interface shape and field model.",
                    observed="parsed_document is malformed or incomplete.",
                    remediation_class="STRUCTURAL",
                    auto_fix_allowed=False,
                )
            ]
        }

    # All canonical content must be reconstructed from the closed parse result.
    document_text = parsed_document["normalized_document_text"]
    reparsed_state = _parse_document_state(document_text)
    reparsed_output = reparsed_state["parse_output"]
    if parsed_document != reparsed_output:
        return {
            "defects": [
                build_defect(
                    rule_id="VAL-STSF-006",
                    location="/ast",
                    message="Intrinsic canonicalization requires parsed_document to match the supplied source document exactly.",
                    expected="parsed_document equals parse_document(document_bytes_base64) for the supplied source document.",
                    observed="parsed_document differs from the deterministic parse result for document_text.",
                    remediation_class="STRUCTURAL",
                    auto_fix_allowed=False,
                )
            ]
        }

    top_sections = reparsed_state["top_sections"]
    subsection_headers = reparsed_state["subsection_headers"]
    record_candidates = reparsed_state["record_candidates"]
    lines = reparsed_state["lines"]
    metadata_ctx = ValidationContext()
    validated_metadata = validate_metadata(reparsed_output.get("metadata", {}), metadata_ctx)
    enforce_record_placement = validated_metadata.get("IDENTIFIER") == "STD-STSF-001"
    records = canonical_records_from_candidates(record_candidates, enforce_placement=enforce_record_placement)

    try:
        canonical_ast = build_canonical_ast(
            validated_metadata,
            top_sections,
            subsection_headers,
            records,
            lines,
            record_candidates,
        )
        if not canonical_ast_container_conforms(canonical_ast):
            raise ValueError("canonical AST does not conform to SCHEMA_CANONICAL_AST_CONTAINER")
        canonical_text = canonical_json(canonical_ast)
        canonical_bytes = canonical_text.encode("utf-8")
        canonical_hash = hashlib.sha256(canonical_bytes).hexdigest()
        result: Dict[str, Any] = {
            "canonical_ast_json": canonical_ast,
            "canonical_ast_digest": canonical_hash,
            "canonical_hash": canonical_hash,
        }
        if canonical_evidence_mode == "audit":
            canonical_hex = canonical_bytes.hex()
            if not _canonical_byte_sequence_hex_conforms(canonical_hex):
                raise ValueError("canonical byte-sequence hex must encode complete bytes")
            result["canonical_byte_sequence_hex"] = canonical_hex
        return result
    except Exception as exc:
        return {
            "defects": [
                build_defect(
                    rule_id="VAL-STSF-006",
                    location="/ast",
                    message="Intrinsic canonicalization failed.",
                    expected="Canonical AST construction, canonical JSON serialization, byte-sequence derivation, and hashing are fully defined and deterministic.",
                    observed=repr(exc),
                    remediation_class="STRUCTURAL",
                    auto_fix_allowed=False,
                )
            ]
        }


def classify_version_status(metadata: Dict[str, Any], target_stsf_version: str, archival_mode: bool) -> Dict[str, str]:
    metadata = _require_mapping(metadata, parameter_name="metadata")
    target_stsf_version = _require_version_string(target_stsf_version, parameter_name="target_stsf_version")
    archival_mode = _require_bool(archival_mode, parameter_name="archival_mode")
    compatibility = metadata.get("COMPATIBILITY")
    identifier = metadata.get("IDENTIFIER")
    version = metadata.get("VERSION")

    archival_status = "ARCHIVAL_ONLY" if archival_mode else "ACTIVE_EVALUATION"
    exact = (
        target_stsf_version == STSF_VERSION
        and compatibility == TARGET_COMPATIBILITY
    )
    if identifier == "STD-STSF-001":
        exact = exact and version == STSF_VERSION

    if exact:
        exact_version_status = "EXACT_VERSION"
    else:
        compat_match = isinstance(compatibility, str) and re.match(r"^STSF==([0-9]+\.[0-9]+\.[0-9]+)$", compatibility)
        if target_stsf_version == STSF_VERSION and compat_match:
            compat_version = compat_match.group(1)
            exact_version_status = "LEGACY" if version_tuple(compat_version) < version_tuple(STSF_VERSION) else "MISMATCHED_VERSION"
        else:
            exact_version_status = "MISMATCHED_VERSION"

    return {
        "exact_version_status": exact_version_status,
        "archival_status": archival_status,
    }


def version_tuple(value: str) -> Tuple[int, int, int]:
    parts = value.split(".")
    return int(parts[0]), int(parts[1]), int(parts[2])


def sort_and_dedupe_defects(defects: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    ordered = sorted(
        defects,
        key=lambda d: (
            d["location"],
            SEVERITY_WEIGHT[d["severity"]],
            d["rule_id"],
            d["error_code"],
            d["expected"],
            d["observed"],
            d["message"],
            d["defect_id"],
        ),
    )
    deduped: List[Dict[str, Any]] = []
    seen_defect_ids: set[str] = set()
    for defect in ordered:
        defect_id = defect["defect_id"]
        if defect_id in seen_defect_ids:
            continue
        seen_defect_ids.add(defect_id)
        deduped.append(defect)
    return deduped


def validate_document(
    document_bytes_base64: str,
    target_stsf_version: str = STSF_VERSION,
    archival_mode: bool = False,
    validation_output_mode: str = "standard",
) -> Dict[str, Any]:
    target_stsf_version = _require_version_string(target_stsf_version, parameter_name="target_stsf_version")
    archival_mode = _require_bool(archival_mode, parameter_name="archival_mode")
    if validation_output_mode not in {"summary", "standard", "audit"}:
        raise ValueError("validation_output_mode must be summary, standard, or audit")
    _raw, document_text, decode_defect = _decode_document_bytes_base64(document_bytes_base64)
    if decode_defect is not None or document_text is None:
        version_status = classify_version_status({}, target_stsf_version, archival_mode)
        raw_output = {"validation_result": {
            "structural_acceptance_status": "STRUCTURALLY_REJECTED",
            "validity_classification": "INVALID",
            "compliance_classification": "NON_COMPLIANT",
            "exact_version_status": version_status["exact_version_status"],
            "archival_status": version_status["archival_status"],
            "defects": [decode_defect],
            "hash_computation_status": "NOT_ATTEMPTED",
        }}
        return _shape_validation(raw_output, validation_output_mode)
    parse_state = _parse_document_state(document_text)
    ctx: ValidationContext = parse_state["ctx"]
    lines = parse_state["lines"]
    body_context = parse_state["body_context"]
    validated_metadata = parse_state["validated_metadata"]
    record_candidates = parse_state["record_candidates"]
    structural_acceptance_status = parse_state["structural_acceptance_status"]
    parse_output = parse_state["parse_output"]

    enforce_record_placement = validated_metadata.get("IDENTIFIER") == "STD-STSF-001"
    records = canonical_records_from_candidates(record_candidates, enforce_placement=enforce_record_placement)
    validate_record_candidates(record_candidates, ctx, enforce_placement=enforce_record_placement)

    current_version_claimed = validated_metadata.get("COMPATIBILITY") == TARGET_COMPATIBILITY
    if current_version_claimed and (
        target_stsf_version != STSF_VERSION or validated_metadata.get("COMPATIBILITY") != TARGET_COMPATIBILITY
    ):
        ctx.add_defect(
            rule_id="VAL-STSF-004", location="/metadata/COMPATIBILITY",
            message="Exact current-version compatibility requirements are not satisfied for a current-version STSF claim.",
            expected=f"target_stsf_version={STSF_VERSION}, COMPATIBILITY={TARGET_COMPATIBILITY}.",
            observed=f"target_stsf_version={target_stsf_version}, COMPATIBILITY={validated_metadata.get('COMPATIBILITY')}",
            remediation_class="VERSIONING", auto_fix_allowed=False,
        )

    validate_version_claims(lines, body_context, ctx)
    validate_codebase_profile(validated_metadata, records, ctx)

    if validated_metadata.get("IDENTIFIER") == "STD-STSF-001":
        if validated_metadata.get("VERSION") != STSF_VERSION or validated_metadata.get("COMPATIBILITY") != TARGET_COMPATIBILITY:
            ctx.add_defect(
                rule_id="VAL-STSF-014", location="/metadata/IDENTIFIER",
                message="The governing standard does not use exact self-hosting identity/version metadata.",
                expected=f"IDENTIFIER=STD-STSF-001, VERSION={STSF_VERSION}, COMPATIBILITY={TARGET_COMPATIBILITY}.",
                observed=f"IDENTIFIER={validated_metadata.get('IDENTIFIER')}, VERSION={validated_metadata.get('VERSION')}, COMPATIBILITY={validated_metadata.get('COMPATIBILITY')}",
                remediation_class="VERSIONING", auto_fix_allowed=False,
            )

    version_status = classify_version_status(validated_metadata, target_stsf_version, archival_mode)
    hash_computation_status = "NOT_ATTEMPTED"
    canonical_hash: Optional[str] = None
    canonical_ast_digest: Optional[str] = None
    canonical_byte_sequence_hex: Optional[str] = None

    if structural_acceptance_status == "STRUCTURALLY_ACCEPTED":
        canonical_attempt = canonicalize_document(parse_output, structural_acceptance_status=structural_acceptance_status, canonical_evidence_mode="audit" if validation_output_mode == "audit" else "standard")
        if {"canonical_ast_json", "canonical_ast_digest", "canonical_hash"}.issubset(canonical_attempt.keys()):
            canonical_hash = canonical_attempt["canonical_hash"]
            canonical_ast_digest = canonical_attempt["canonical_ast_digest"]
            canonical_byte_sequence_hex = canonical_attempt.get("canonical_byte_sequence_hex")
            hash_computation_status = "SUCCEEDED"
        else:
            hash_computation_status = "FAILED"
            ctx.extend(canonical_attempt.get("defects", []))

    for defect in ctx.defects:
        if not re.match(r"^/(document|metadata|section|subsection|record|ast)(/[A-Za-z0-9_.:-]+)*$", defect["location"]):
            bad_location = defect["location"]
            defect.update({
                "location":"/document", "rule_id":"VAL-STSF-008",
                "severity":RULE_SPECS["VAL-STSF-008"][0], "error_code":RULE_SPECS["VAL-STSF-008"][1],
                "message":"Defect location is not deterministically resolvable.",
                "expected":"Defect location follows the canonical location-path grammar.", "observed":bad_location,
                "remediation_class":"STRUCTURAL", "auto_fix_allowed":False,
            })
            defect["defect_id"] = derive_defect_id(defect)

    ordered_defects = sort_and_dedupe_defects(ctx.defects)
    if validated_metadata.get("IDENTIFIER") == "STD-STSF-001":
        self_hosting_failures = [d for d in ordered_defects if d["rule_id"] in {"VAL-STSF-001","VAL-STSF-002","VAL-STSF-003","VAL-STSF-004","VAL-STSF-006","VAL-STSF-007","VAL-STSF-014","VAL-STSF-015"}]
        if self_hosting_failures:
            extra = {
                "rule_id":"VAL-STSF-009", "severity":RULE_SPECS["VAL-STSF-009"][0], "location":"/document",
                "message":"The governing standard violates one or more self-applicable mandatory rules.",
                "expected":"The self-hosting governing standard satisfies all mandatory structural, metadata, canonicalization, and versioning rules.",
                "observed":", ".join(sorted({d['rule_id'] for d in self_hosting_failures})),
                "error_code":RULE_SPECS["VAL-STSF-009"][1], "remediation_class":"STRUCTURAL", "auto_fix_allowed":False,
            }
            extra["defect_id"] = derive_defect_id(extra)
            ordered_defects = sort_and_dedupe_defects(ordered_defects + [extra])

    critical_present = any(d["severity"] == "CRITICAL" for d in ordered_defects)
    major_present = any(d["severity"] == "MAJOR" for d in ordered_defects)
    validity_classification = "INVALID" if critical_present else "VALID"
    compliance_classification = "NON_COMPLIANT"
    if (validity_classification == "VALID" and not major_present and version_status["exact_version_status"] == "EXACT_VERSION"
        and version_status["archival_status"] == "ACTIVE_EVALUATION" and hash_computation_status == "SUCCEEDED"
        and canonical_hash is not None and canonical_ast_digest is not None):
        compliance_classification = "COMPLIANT"

    if archival_mode and compliance_classification == "COMPLIANT":
        archival_defect = {
            "rule_id":"VAL-STSF-013", "severity":RULE_SPECS["VAL-STSF-013"][0], "location":"/document",
            "message":"Archival processing was labeled COMPLIANT.",
            "expected":"Archival processing yields NON_COMPLIANT for current-version purposes.",
            "observed":"compliance_classification=COMPLIANT under archival_mode=true",
            "error_code":RULE_SPECS["VAL-STSF-013"][1], "remediation_class":"VERSIONING", "auto_fix_allowed":False,
        }
        archival_defect["defect_id"] = derive_defect_id(archival_defect)
        ordered_defects = sort_and_dedupe_defects(ordered_defects + [archival_defect])
        compliance_classification = "NON_COMPLIANT"

    validation_result: Dict[str, Any] = {
        "structural_acceptance_status": structural_acceptance_status,
        "validity_classification": validity_classification,
        "compliance_classification": compliance_classification,
        "exact_version_status": version_status["exact_version_status"],
        "archival_status": version_status["archival_status"],
        "defects": ordered_defects,
        "hash_computation_status": hash_computation_status,
    }
    if hash_computation_status == "SUCCEEDED" and canonical_hash and canonical_ast_digest:
        validation_result["canonical_hash"] = canonical_hash
        validation_result["canonical_ast_digest"] = canonical_ast_digest
        if validation_output_mode == "audit" and canonical_byte_sequence_hex is not None:
            validation_result["canonical_byte_sequence_hex"] = canonical_byte_sequence_hex
    return _shape_validation({"validation_result": validation_result}, validation_output_mode)


def generate_current_state_artifacts(
    canonical_ast_json: Dict[str, Any],
    requested_artifact_ids: Sequence[str],
    canonical_source_hash: str,
) -> Dict[str, Any]:
    canonical_ast_json = _require_mapping(canonical_ast_json, parameter_name="canonical_ast_json")
    requested_artifact_ids = _require_requested_artifact_ids(requested_artifact_ids)
    canonical_source_hash = _require_lower_sha256(canonical_source_hash, parameter_name="canonical_source_hash")

    computed_canonical_source_hash = hashlib.sha256(canonical_json(canonical_ast_json).encode("utf-8")).hexdigest()
    request_results: List[Dict[str, Any]] = []
    generated_artifacts: List[Dict[str, Any]] = []
    defects: List[Dict[str, Any]] = []

    if computed_canonical_source_hash != canonical_source_hash:
        for request_index, requested_artifact_id in enumerate(requested_artifact_ids):
            defect = build_defect(
                rule_id="VAL-STSF-023",
                location=f"/ast/requested_artifact_ids/index-{request_index}",
                message="Canonical source verification failed before artifact-specific processing.",
                expected=f"canonical_source_hash={canonical_source_hash}",
                observed=f"computed_canonical_source_hash={computed_canonical_source_hash}",
                remediation_class="INTEGRITY",
                auto_fix_allowed=False,
            )
            request_results.append({"requested_artifact_id": requested_artifact_id, "outcome": "rejected", "defect": defect})
            defects.append(defect)
        return {
            "request_results": request_results,
            "generated_artifacts": generated_artifacts,
            "defects": sort_and_dedupe_defects(defects),
        }

    container_valid = canonical_ast_container_conforms(canonical_ast_json)
    records_raw = canonical_ast_json.get("records", {}) if isinstance(canonical_ast_json, dict) else {}
    metadata_raw = canonical_ast_json.get("metadata", {}) if isinstance(canonical_ast_json, dict) else {}
    records = records_raw if isinstance(records_raw, dict) else {}
    metadata = metadata_raw if isinstance(metadata_raw, dict) else {}
    artifact_records = records.get("artifacts", []) if isinstance(records.get("artifacts", []), list) else []
    declared_paths = metadata.get("CANONICAL_MATERIALIZED_SURFACE_PATHS", metadata.get("CANONICAL_CURRENT_STATE_ARTIFACTS", [])) if isinstance(metadata.get("CANONICAL_CURRENT_STATE_ARTIFACTS", []), list) else []

    artifact_by_id: Dict[str, List[Dict[str, Any]]] = {}
    for record in artifact_records:
        artifact_id = record.get("artifact_id")
        if isinstance(artifact_id, str):
            artifact_by_id.setdefault(artifact_id, []).append(record)

    seen_request_ids: set[str] = set()
    artifact_id_validator = RECORD_SCHEMAS["artifacts"]["validators"]["artifact_id"]

    invalid_request_sentinel = "ART-INVALID-REQUEST-ID"
    duplicate_values = {item for item in requested_artifact_ids if requested_artifact_ids.count(item) > 1}
    if duplicate_values:
        for request_index, requested_artifact_id in enumerate(requested_artifact_ids):
            defect = build_defect(
                rule_id="VAL-STSF-016",
                location=f"/ast/requested_artifact_ids/index-{request_index}",
                message="Requested artifact identifiers are not unique within one interface input.",
                expected="requested_artifact_ids contains no duplicate values before artifact generation begins.",
                observed=f"duplicate requested_artifact_id={requested_artifact_id}",
                remediation_class="SEMANTIC",
                auto_fix_allowed=False,
            )
            request_results.append({"requested_artifact_id": requested_artifact_id if _record_field_value_conforms(artifact_id_validator, requested_artifact_id) else invalid_request_sentinel, "outcome": "rejected", "defect": defect})
            defects.append(defect)
        return {
            "request_results": request_results,
            "generated_artifacts": generated_artifacts,
            "defects": sort_and_dedupe_defects(defects),
        }

    family_presence = {
        "requirement_records": container_valid and bool(records.get("requirements")),
        "interface_records": container_valid and bool(records.get("interfaces")),
        "artifact_records": container_valid and bool(records.get("artifacts")),
        "validation_rule_records": container_valid and bool(records.get("validation_rules")),
        "traceability_records": container_valid and bool(records.get("traceability")),
        "canonical_ast_json": container_valid,
    }

    for request_index, requested_artifact_id in enumerate(requested_artifact_ids):
        request_location = f"/ast/requested_artifact_ids/index-{request_index}"
        if requested_artifact_id in seen_request_ids:
            defect = build_defect(
                rule_id="VAL-STSF-016",
                location=request_location,
                message="Requested artifact identifier repeats within one interface input.",
                expected="requested_artifact_ids are unique within one interface invocation.",
                observed=f"duplicate requested_artifact_id={requested_artifact_id}",
                remediation_class="SEMANTIC",
                auto_fix_allowed=False,
            )
            entry = {"requested_artifact_id": requested_artifact_id if _record_field_value_conforms(artifact_id_validator, requested_artifact_id) else invalid_request_sentinel, "outcome": "rejected", "defect": defect}
            request_results.append(entry)
            defects.append(defect)
            continue
        seen_request_ids.add(requested_artifact_id)

        if not _record_field_value_conforms(artifact_id_validator, requested_artifact_id):
            defect = build_defect(
                rule_id="VAL-STSF-016",
                location=request_location,
                message="Requested artifact identifier is syntactically invalid.",
                expected="Each requested_artifact_id satisfies ^ART-[A-Z0-9-]+$.",
                observed=repr(requested_artifact_id),
                remediation_class="FORMAT_ONLY",
                auto_fix_allowed=False,
            )
            entry = {"requested_artifact_id": invalid_request_sentinel, "outcome": "rejected", "defect": defect}
            request_results.append(entry)
            defects.append(defect)
            continue

        matches = artifact_by_id.get(requested_artifact_id, [])
        if len(matches) != 1:
            defect = build_defect(
                rule_id="VAL-STSF-016",
                location=request_location,
                message="Requested artifact identifier does not resolve to exactly one declared artifact record.",
                expected=f"Exactly one declared artifact record exists for {requested_artifact_id}.",
                observed=f"resolution_count={len(matches)}",
                remediation_class="SEMANTIC",
                auto_fix_allowed=False,
            )
            entry = {"requested_artifact_id": requested_artifact_id, "outcome": "rejected", "defect": defect}
            request_results.append(entry)
            defects.append(defect)
            continue

        record = matches[0]
        generation_source = record.get("generation_source")
        path_pattern = record.get("path_pattern")
        eligible = bool(family_presence.get(str(generation_source), False)) and path_pattern in declared_paths
        if not eligible:
            defect = build_defect(
                rule_id="VAL-STSF-017",
                location=f"/record/artifacts/{requested_artifact_id}",
                message="Requested artifact is declared but intrinsically ineligible for generation.",
                expected="Declared artifact path is present in metadata declarations, canonical_ast_json conforms to SCHEMA_CANONICAL_AST_CONTAINER, and generation_source prerequisites are satisfied.",
                observed=f"canonical_ast_valid={container_valid}, generation_source={generation_source}, path_declared={path_pattern in declared_paths}, source_present={family_presence.get(str(generation_source), False)}",
                remediation_class="SEMANTIC",
                auto_fix_allowed=False,
            )
            entry = {"requested_artifact_id": requested_artifact_id, "outcome": "rejected", "defect": defect}
            request_results.append(entry)
            defects.append(defect)
            continue

        payload_by_source = {
            "canonical_ast_json": canonical_ast_json,
            "requirement_records": {"requirements": records.get("requirements", [])},
            "interface_records": {"interfaces": records.get("interfaces", [])},
            "artifact_records": {"artifacts": records.get("artifacts", [])},
            "validation_rule_records": {"validation_rules": records.get("validation_rules", [])},
            "traceability_records": {"traceability": records.get("traceability", [])},
        }
        payload_object = payload_by_source[str(generation_source)]
        payload_bytes = canonical_json(payload_object).encode("utf-8")
        generated = {
            "artifact_id": requested_artifact_id,
            "path": path_pattern,
            "media_type": "application/json",
            "encoding": "base64",
            "content_base64": base64.b64encode(payload_bytes).decode("ascii"),
            "sha256": hashlib.sha256(payload_bytes).hexdigest(),
            "byte_length": len(payload_bytes),
        }
        if not _generated_artifact_numeric_domain_conforms(generated):
            raise ValueError("generated artifact numeric domain violation")
        entry = {"requested_artifact_id": requested_artifact_id, "outcome": "generated", "generated_artifact": generated}
        request_results.append(entry)
        generated_artifacts.append(generated)

    return {
        "request_results": request_results,
        "generated_artifacts": generated_artifacts,
        "defects": sort_and_dedupe_defects(defects),
    }


def serialize_inline_literal(value: Any) -> str:
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, list):
        return "[" + ", ".join(serialize_inline_literal(item) for item in value) + "]"
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=False)
    return json.dumps(value, ensure_ascii=False)


LEGACY_METADATA_ALIASES = {
    "CANONICAL_ARTIFACT_SIDECARS": "CANONICAL_CURRENT_STATE_ARTIFACTS",
}
CANONICAL_METADATA_ORDER = REQUIRED_METADATA_KEYS + OPTIONAL_METADATA_KEYS


def dedupe_preserve_order(values: Sequence[Any]) -> List[Any]:
    out: List[Any] = []
    seen: set[str] = set()
    for item in values:
        token = json.dumps(item, ensure_ascii=False, sort_keys=True)
        if token in seen:
            continue
        seen.add(token)
        out.append(item)
    return out




from typing import Any as _Any, Dict as _Dict, List as _List, Sequence as _Sequence, Tuple as _Tuple

def _summarize_defect_locations(defects: _Sequence[_Dict[str, _Any]]) -> _Tuple[_Dict[str, int], _List[_Dict[str, _Any]]]:
    canonical_defects = sort_and_dedupe_defects([dict(defect) for defect in defects])
    counts = {"CRITICAL": 0, "MAJOR": 0, "MINOR": 0, "INFORMATIONAL": 0}
    locations: _Dict[str, _Dict[str, _Any]] = {}
    for defect in canonical_defects:
        severity = defect["severity"]
        counts[severity] += 1
        location = defect["location"]
        entry = locations.setdefault(location, {"location": location, "highest_severity": severity, "count": 0})
        entry["count"] += 1
        if SEVERITY_WEIGHT[severity] < SEVERITY_WEIGHT[entry["highest_severity"]]:
            entry["highest_severity"] = severity
    return counts, [locations[location] for location in sorted(locations)]


def _shape_validation(raw: _Dict[str, _Any], mode: str) -> _Dict[str, _Any]:
    r = dict(raw.get("validation_result", raw))
    r["validation_output_mode"] = mode
    r["canonical_evidence_mode"] = mode
    if "canonical_hash" in r and "canonical_ast_digest" not in r:
        r["canonical_ast_digest"] = r["canonical_hash"]
    if mode != "audit":
        r.pop("canonical_byte_sequence_hex", None)
    if mode == "summary":
        defects = r.pop("defects", [])
        counts, location_evidence = _summarize_defect_locations(defects)
        keep = ["structural_acceptance_status", "validity_classification", "compliance_classification", "exact_version_status", "archival_status", "hash_computation_status", "validation_output_mode", "canonical_evidence_mode", "canonical_hash", "canonical_ast_digest"]
        s = {k:r[k] for k in keep if k in r}
        s["defect_counts_by_severity"] = counts
        s["defect_location_evidence"] = location_evidence
        if not _defect_severity_counts_conform(counts) or any(not _defect_location_summary_entry_conforms(entry) for entry in location_evidence):
            raise ValueError("summary numeric domain violation")
        return {"validation_output_mode":"summary", "validation_summary_result":s}
    return {"validation_output_mode":mode, "validation_result":r}


def _document_validation_succeeded(output: object) -> bool:
    """Current conformance requires all classifications, not just VALID/exit 0."""
    if not isinstance(output, dict):
        return False
    value = output.get("validation_summary_result", output.get("validation_result"))
    if not isinstance(value, dict):
        return False
    expected = {
        "structural_acceptance_status": "STRUCTURALLY_ACCEPTED",
        "validity_classification": "VALID",
        "compliance_classification": "COMPLIANT",
        "exact_version_status": "EXACT_VERSION",
        "archival_status": "ACTIVE_EVALUATION",
        "hash_computation_status": "SUCCEEDED",
    }
    digest = value.get("canonical_hash")
    return (all(value.get(key) == wanted for key, wanted in expected.items())
            and isinstance(digest, str) and len(digest) == 64
            and all(char in "0123456789abcdef" for char in digest))


def _document_command(argv: list[str]) -> int:
    """Read-only adapters to the native logical document interfaces."""
    admission = _verify_manifest(ROOT)
    if admission:
        print(json.dumps({"operation": argv[0], "status": "FAIL", "gate": "MANIFEST_FIRST", "errors": admission}, indent=2))
        return 1
    command = argv[0]
    parser = argparse.ArgumentParser(prog="./stsf.py " + command)
    parser.add_argument("document", type=Path)
    if command == "validate-document":
        parser.add_argument("--mode", choices=("summary", "standard", "audit"), default="standard")
        parser.add_argument("--target-stsf-version", default=STSF_TARGET_VERSION)
        parser.add_argument("--archival-mode", action="store_true")
    else:
        parser.add_argument("--mode", choices=("standard", "audit"), default="standard")
    args = parser.parse_args(argv[1:])
    try:
        encoded = _encode_document_bytes_base64(args.document.read_bytes())
        if command == "validate-document":
            result = validate_document(encoded, target_stsf_version=args.target_stsf_version,
                                       archival_mode=args.archival_mode, validation_output_mode=args.mode)
            passed = _document_validation_succeeded(result)
        else:
            parsed = parse_document(encoded)
            result = canonicalize_document(parsed, parsed.get("structural_acceptance_status", "STRUCTURALLY_REJECTED"), canonical_evidence_mode=args.mode)
            passed = bool(result.get("canonical_hash")) and not result.get("defects")
    except (OSError, ValueError, TypeError) as error:
        print(json.dumps({"operation": command, "status": "FAIL", "error": type(error).__name__, "detail": str(error)}, indent=2))
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0 if passed else 2


# Native current-version source-system interfaces and bounded host adapter.
from pathlib import Path as _Path

MAX_SCAN_FILES_VALIDATE = 4096


MAX_FILE_BYTES_VALIDATE = 64 * 1024 * 1024


SOURCE_SYSTEM_BINDING_NAME = "SOURCE_SYSTEM_BINDING.json"


SOURCE_SYSTEM_BINDING_SCHEMA_ID = "STSF_SOURCE_SYSTEM_BINDING_DESCRIPTOR"


SOURCE_SYSTEM_BINDING_SCHEMA_VERSION = "1.0.0"


SOURCE_SYSTEM_BINDING_REQUIRED_FIELDS = {'allowed_top_level_entries', 'std_container', 'schema_version', 'prg_container', 'materialized_integral_surface_paths', 'target_stsf_version', 'cmp_container', 'schema_id', 'spl_container', 'parent_standard_path', 'runnable_entrypoint', 'system_root_name', 'human_access_document'}


def _rel_path_safe(rel: str) -> bool:
    if not isinstance(rel, str) or rel == "" or rel.startswith("/"):
        return False
    return ".." not in _Path(rel).parts


def _iter_regular_files(root: _Path, max_files: int = MAX_SCAN_FILES_VALIDATE, excluded_manifest_rel: str | None = None):
    root = root.resolve(strict=False)
    emitted = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for name in sorted(filenames):
            p = _Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if rel == excluded_manifest_rel or rel.endswith(".pyc") or "__pycache__" in p.parts:
                continue
            if p.is_symlink() or not p.is_file():
                continue
            emitted += 1
            if emitted > max_files:
                raise RuntimeError(f"file scan limit exceeded: {max_files}")
            yield p, rel


def _source_rule_id_for_code(code: str, path: str | None = None) -> str:
    if "SPL_LANGUAGE_INVALID" in code or (("SOURCE_TEXT" in code or "SOURCE_CONTENT_HASH" in code) and isinstance(path, str) and "spl_language" in path):
        return "VAL-STSF-025"
    if "SOURCE_TEXT" in code or "SOURCE_CONTENT_HASH" in code:
        return "VAL-STSF-020"
    if "SPL_SOURCE_BINDING" in code:
        return "VAL-STSF-026"
    if "PRG_SOURCE_BINDING" in code or "ENTRYPOINT" in code or "REQUIRED_FILE" in code:
        return "VAL-STSF-021"
    if "PRG_BLOCK" in code:
        return "VAL-STSF-022"
    if "INTEGRAL_SURFACE" in code or "INVENTORY" in code or "MATERIALIZED" in code:
        return "VAL-STSF-019"
    if "LAYER" in code or "PARENT_STANDARD" in code:
        return "VAL-STSF-020"
    return "VAL-STSF-018"


def _failure(code: str, message: str, path: str | None = None, severity: str = "CRITICAL") -> _Dict[str, _Any]:
    rule_id = _source_rule_id_for_code(code, path)
    location = path if isinstance(path, str) and path.startswith("/source_system") else "/source_system"
    return build_defect(
        rule_id=rule_id, location=location, message=message,
        expected=f"Source-system input and package state satisfy {rule_id}.",
        observed=f"{code}" + (f" at {path}" if path else ""),
        remediation_class="STRUCTURAL" if rule_id in {"VAL-STSF-018","VAL-STSF-019","VAL-STSF-025"} else "SEMANTIC",
        auto_fix_allowed=False,
    )


def _binding_defect(code: str, message: str, path: str = "/source_system/binding/SOURCE_SYSTEM_BINDING.json") -> _Dict[str, _Any]:
    return _failure(code, message, path, "MAJOR")


def load_source_system_binding(rootp: Path) -> tuple[dict | None, list[dict]]:
    failures = []
    path = rootp / SOURCE_SYSTEM_BINDING_NAME
    if path.is_symlink() or not path.is_file():
        return None, [_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_MISSING", "Missing regular binding descriptor")]
    try:
        raw = path.read_bytes()
        if not raw or len(raw) > MAX_FILE_BYTES_VALIDATE:
            raise ValueError("descriptor outside size limits")
        manifests = [p for p in (rootp/'MANIFEST.sha256', rootp/'manifest/MANIFEST.sha256') if p.is_file() and not p.is_symlink()]
        protected = False
        for manifest in manifests:
            matches = [r.split('  ',1)[0] for r in manifest.read_text(encoding='utf-8').splitlines() if '  ' in r and r.split('  ',1)[1] == SOURCE_SYSTEM_BINDING_NAME]
            protected = protected or (len(matches) == 1 and matches[0] == hashlib.sha256(raw).hexdigest())
        if not protected:
            failures.append(_binding_defect("ERR_STSF_SOURCE_BINDING_INTEGRITY", "Descriptor is not checksum-protected"))
        binding = json.loads(raw.decode('utf-8', errors='strict'))
    except (OSError, UnicodeError, ValueError) as error:
        return None, [_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_INVALID", type(error).__name__)]
    if not isinstance(binding, dict):
        return None, [_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_TYPE", "Descriptor must be an object")]
    if set(binding) != SOURCE_SYSTEM_BINDING_REQUIRED_FIELDS:
        failures.append(_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_CLOSED", "Descriptor fields differ from the governing closed schema"))
    if binding.get('schema_id') != SOURCE_SYSTEM_BINDING_SCHEMA_ID or binding.get('schema_version') != SOURCE_SYSTEM_BINDING_SCHEMA_VERSION:
        failures.append(_binding_defect('ERR_STSF_SOURCE_BINDING_DESCRIPTOR_IDENTITY','Wrong schema identity'))
    if binding.get('system_root_name') != rootp.name:
        failures.append(_binding_defect('ERR_STSF_SOURCE_ROOT_NAME','Root identity mismatch'))
    if binding.get('target_stsf_version') != STSF_VERSION:
        failures.append(_binding_defect('ERR_STSF_SOURCE_TARGET_VERSION','Wrong exact target version'))
    for key, expected in [('std_container','std'),('prg_container','prg'),('spl_container','spl'),('cmp_container','cmp'),('human_access_document','read me.txt')]:
        if binding.get(key) != expected:
            failures.append(_binding_defect('ERR_STSF_SOURCE_BINDING_DESCRIPTOR_CONTAINER','Invalid '+key))
    for key in ('runnable_entrypoint','human_access_document','parent_standard_path'):
        if not _source_path_safe(binding.get(key)):
            failures.append(_binding_defect('ERR_STSF_SOURCE_BINDING_DESCRIPTOR_PATH','Invalid '+key))
    for key in ('materialized_integral_surface_paths','allowed_top_level_entries'):
        value = binding.get(key)
        if not isinstance(value,list) or not all(_source_path_safe(p) for p in value) or len(set(value)) != len(value):
            failures.append(_binding_defect('ERR_STSF_SOURCE_BINDING_DESCRIPTOR_ARRAY','Invalid '+key))
    allowed = binding.get('allowed_top_level_entries')
    if isinstance(allowed,list) and all(isinstance(p,str) for p in allowed):
        if SOURCE_SYSTEM_BINDING_NAME not in allowed or any('/' in p for p in allowed):
            failures.append(_binding_defect('ERR_STSF_SOURCE_BINDING_DESCRIPTOR_TOP_LEVEL','Invalid immediate root entries'))
        actual = {p.name for p in rootp.iterdir()}
        for p in sorted(actual-set(allowed)):
            failures.append(_binding_defect('ERR_STSF_SOURCE_ROOT_UNKNOWN_ENTRY','Unknown root entry: '+p))
        for p in sorted(set(allowed)-actual):
            failures.append(_binding_defect('ERR_STSF_SOURCE_ROOT_REQUIRED_ENTRY','Missing root entry: '+p))
    return binding, failures


def _source_path_safe(value: object) -> bool:
    # Inventory paths follow SCHEMA_FILE_INVENTORY_ENTRY, whose character
    # domain includes spaces (in particular the required "read me.txt").
    return (isinstance(value, str) and bool(value)
            and re.fullmatch(r"[A-Za-z0-9._ -]+(?:/[A-Za-z0-9._ -]+)*", value) is not None
            and all(part not in (".", "..") for part in value.split("/")))


def _source_text_sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def build_source_system_input(root: str | Path, binding: dict | None = None) -> dict:
    supplied = Path(root)
    if supplied.is_symlink():
        raise ValueError('Root symlink rejected')
    rootp = supplied.resolve(strict=False)
    if not rootp.is_dir():
        raise ValueError('Root must be a directory')
    if binding is None:
        binding, failures = load_source_system_binding(rootp)
        if binding is None or failures:
            raise ValueError('Invalid source descriptor: '+repr(failures))
    mats = binding.get('materialized_integral_surface_paths',[])
    if not isinstance(mats,list) or not all(_source_path_safe(p) for p in mats):
        raise ValueError('Invalid materialized path array')
    inventory = []
    for path, rel in _iter_regular_files(rootp, max_files=MAX_SCAN_FILES_VALIDATE, excluded_manifest_rel=None):
        raw = path.read_bytes()
        if len(raw) > MAX_FILE_BYTES_VALIDATE:
            raise ValueError('Source exceeds byte bound')
        role = 'other'
        for prefix, candidate in [('std/','std_authority'),('prg/','prg_source'),('cmp/','cmp_component')]:
            if rel.startswith(prefix): role = candidate
        if rel == binding['runnable_entrypoint']:role = 'operator_entrypoint'
        elif rel == binding['human_access_document']:role = 'human_access_document'
        elif rel in mats:role = 'materialized_integral_surface'
        entry = {'path':rel,'file_role':role,'hash_algorithm':'SHA-256','hash_value':hashlib.sha256(raw).hexdigest(),'content_bytes_base64':base64.b64encode(raw).decode('ascii')}
        if role == 'materialized_integral_surface':entry['parent_authority'] = binding['parent_standard_path']
        inventory.append(entry)
    indexed = {e['path']:e for e in inventory}
    contents = {e['path']:base64.b64decode(e['content_bytes_base64']) for e in inventory}
    for path in _declared_spl_paths(indexed, contents):
        if path in indexed:indexed[path]['file_role'] = 'spl_language'
    return {'system_root_name':rootp.name,'file_inventory':inventory,'runnable_entrypoint':binding['runnable_entrypoint'],'human_access_document':binding['human_access_document'],'std_container':binding['std_container'],'prg_container':binding['prg_container'],'spl_container':binding['spl_container'],'cmp_container':binding['cmp_container'],'parent_standard_path':binding['parent_standard_path'],'target_stsf_version':binding['target_stsf_version'],'archival_mode':False,'materialized_integral_surface_paths':list(mats)}


def _spl_declared_source_paths(raw: bytes) -> tuple[list[str], list[str]]:
    text = raw.decode("utf-8", errors="strict").replace("\r\n", "\n").replace("\r", "\n")
    refs = []
    for paragraph in re.split(r"\n[ \t]*\n", text):
        if re.search(r"\b(?:subordinate\s+to|binds?)\b", paragraph, flags=re.I):
            refs.extend(re.findall(r"(?<![A-Za-z0-9._/-])(?:std|prg)/(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+", paragraph))
    refs = [p for p in dict.fromkeys(refs) if _source_path_safe(p)]
    return [p for p in refs if p.startswith("std/")], [p for p in refs if p.startswith("prg/")]


def _spl_inventory_binding_defects(
    spl_path: str, raw: bytes, inventory: _Dict[str, _Dict[str, _Any]],
    primary_std_path: _Any,
) -> _List[_Dict[str, _Any]]:
    """VAL-STSF-026: check declared associations, never infer function conformance."""
    location = f"/source_system/file/{spl_path}"
    defects: _List[_Dict[str, _Any]] = []
    try:
        std_refs, prg_refs = _spl_declared_source_paths(raw)
    except UnicodeDecodeError:
        return defects  # VAL-STSF-025 / content validation handles invalid text.
    def defect(why: str) -> None:
        defects.append(_failure("ERR_STSF_SPL_SOURCE_BINDING", why, location, "MAJOR"))
    if len(std_refs) != 1:
        defect(f"{spl_path}: expected one explicit applicable parent STD; found {len(std_refs)}")
    for ref in std_refs:
        if inventory.get(ref, {}).get("file_role") != "std_authority":
            defect(f"{spl_path}: declared parent STD is not in the bound STD inventory: {ref}")
    if not prg_refs:
        defect(f"{spl_path}: no explicit governed PRG association")
    for ref in prg_refs:
        if inventory.get(ref, {}).get("file_role") != "prg_source":
            defect(f"{spl_path}: declared PRG is not in the bound PRG inventory: {ref}")
    # STSF's language binding is the only SPL document specifically tied
    # to the unique primary STSF core STD. Other SPL documents may bind
    # different governing STDs and multiple PRG files.
    if (spl_path.startswith("spl/SPL-STSF-CORE-") and
            isinstance(primary_std_path, str) and
            std_refs != [primary_std_path]):
        defect(f"{spl_path}: governing STSF SPL parent differs from primary STD {primary_std_path}")
    return defects


def validate_source_system_input(source_input: object, adapter_failures: list[dict] | None = None, root_label: str | None = None) -> dict:
    failures = list(adapter_failures or [])
    def req(condition, code, message, location='/source_system', severity='CRITICAL'):
        if not condition:failures.append(_failure(code,message,location,severity))
    required = {'system_root_name','file_inventory','runnable_entrypoint','human_access_document','std_container','prg_container','spl_container','cmp_container','parent_standard_path','target_stsf_version','archival_mode'}
    if not isinstance(source_input,dict):
        req(False,'ERR_STSF_SOURCE_INPUT_TYPE','Expected an object');source_input = {}
    req(required <= set(source_input),'ERR_STSF_SOURCE_INPUT_REQUIRED','Missing required fields')
    req(set(source_input) <= required|{'materialized_integral_surface_paths'},'ERR_STSF_SOURCE_INPUT_CLOSED','Undeclared fields')
    req(isinstance(source_input.get('system_root_name'),str) and bool(source_input.get('system_root_name')),'ERR_STSF_SOURCE_ROOT_NAME','Missing root name')
    for field, literal in [('std_container','std'),('prg_container','prg'),('spl_container','spl'),('cmp_container','cmp'),('human_access_document','read me.txt')]:
        req(source_input.get(field)==literal,'ERR_STSF_SOURCE_CONTAINER','Invalid '+field)
    for field in ('runnable_entrypoint','human_access_document','parent_standard_path'):
        req(_source_path_safe(source_input.get(field)),'ERR_STSF_SOURCE_PATH','Invalid '+field)
    req(source_input.get('target_stsf_version')==STSF_VERSION,'ERR_STSF_SOURCE_TARGET_VERSION','Wrong target version')
    req(type(source_input.get('archival_mode')) is bool,'ERR_STSF_SOURCE_ARCHIVAL_MODE','Expected boolean archival mode')
    mats = source_input.get('materialized_integral_surface_paths',[])
    mats_valid = isinstance(mats,list) and all(_source_path_safe(p) for p in mats) and len(set(mats))==len(mats)
    req(mats_valid,'ERR_STSF_SOURCE_MATERIALIZED_PATHS','Invalid materialized paths')
    mats = set(mats) if mats_valid else set()
    entries = source_input.get('file_inventory')
    req(isinstance(entries,list),'ERR_STSF_SOURCE_INVENTORY_TYPE','Expected an inventory array')
    if not isinstance(entries,list):entries=[]
    req(len(entries)<=MAX_SCAN_FILES_VALIDATE,'ERR_STSF_SOURCE_INVENTORY_LIMIT','Inventory exceeds bound')
    roles = {'operator_entrypoint','human_access_document','std_authority','prg_source','spl_language','cmp_component','materialized_integral_surface','other'}
    inventory = {}; contents = {}
    for index, entry in enumerate(entries[:MAX_SCAN_FILES_VALIDATE]):
        loc = '/source_system/file_inventory/'+str(index)
        if not isinstance(entry,dict):req(False,'ERR_STSF_SOURCE_INVENTORY_ENTRY','Expected an object',loc);continue
        req(set(entry)<={'path','file_role','hash_algorithm','hash_value','content_bytes_base64','parent_authority'},'ERR_STSF_SOURCE_INVENTORY_ENTRY_CLOSED','Undeclared fields',loc)
        path = entry.get('path');role = entry.get('file_role')
        if not _source_path_safe(path):req(False,'ERR_STSF_SOURCE_INVENTORY_PATH','Unsafe inventory path',loc);continue
        if path in inventory:req(False,'ERR_STSF_SOURCE_INVENTORY_DUPLICATE','Duplicate path: '+path,loc);continue
        inventory[path] = entry
        valid_role = isinstance(role,str) and role in roles
        req(valid_role,'ERR_STSF_SOURCE_INVENTORY_ROLE','Invalid role',loc)
        req(('hash_algorithm' in entry)==('hash_value' in entry),'ERR_STSF_SOURCE_INVENTORY_HASH_PAIR','Hash fields must occur together',loc)
        if 'hash_algorithm' in entry:
            req(entry.get('hash_algorithm')=='SHA-256' and isinstance(entry.get('hash_value'),str) and bool(re.fullmatch('[a-f0-9]{64}',entry['hash_value'])),'ERR_STSF_SOURCE_INVENTORY_HASH_VALUE','Invalid SHA-256 pair',loc)
        if 'parent_authority' in entry:
            req(_source_path_safe(entry['parent_authority']),'ERR_STSF_SOURCE_PARENT_AUTHORITY_TYPE','parent_authority must be a normalized nonempty string',loc)
        if not valid_role:continue
        for prefix, expected in [('std/','std_authority'),('prg/','prg_source'),('cmp/','cmp_component')]:
            if path.startswith(prefix) and path not in mats:req(role==expected,'ERR_STSF_SOURCE_INVENTORY_ROLE','Wrong inventory role for '+path,loc)
        if role in {'std_authority','prg_source','spl_language','cmp_component'}:
            req(path.startswith({'std_authority':'std/','prg_source':'prg/','spl_language':'spl/','cmp_component':'cmp/'}[role]),'ERR_STSF_SOURCE_INVENTORY_ROLE','Role/container mismatch',loc)
        encoded = entry.get('content_bytes_base64')
        if role in {'std_authority','prg_source','spl_language','cmp_component'} or 'content_bytes_base64' in entry:
            try:
                if not isinstance(encoded,str):raise ValueError('Missing content')
                raw = base64.b64decode(encoded,validate=True)
                if len(raw)>MAX_FILE_BYTES_VALIDATE or base64.b64encode(raw).decode('ascii')!=encoded:raise ValueError('Noncanonical or oversized content')
                if entry.get('hash_algorithm')!='SHA-256' or entry.get('hash_value')!=hashlib.sha256(raw).hexdigest():raise ValueError('Content hash mismatch')
                contents[path]=raw
            except (ValueError,TypeError,base64.binascii.Error) as error:
                req(False,'ERR_STSF_SOURCE_CONTENT_HASH' if 'hash' in str(error) else 'ERR_STSF_SOURCE_INVENTORY_CONTENT','Invalid bound content: '+path,loc)
    for prefix, role in [('std/','std_authority'),('prg/','prg_source'),('spl/','spl_language'),('cmp/','cmp_component')]:
        req(any(p.startswith(prefix) and e.get('file_role')==role for p,e in inventory.items()),'ERR_STSF_SOURCE_AUTHORITY_CONTAINER_EMPTY','Missing '+prefix+' inventory')
    for field, role in [('runnable_entrypoint','operator_entrypoint'),('human_access_document','human_access_document'),('parent_standard_path','std_authority')]:
        path = source_input.get(field)
        req(isinstance(path,str) and inventory.get(path,{}).get('file_role')==role,'ERR_STSF_SOURCE_BOUND_PATH_MISSING','Unbound '+field)
        if role!='std_authority':req(sum(e.get('file_role')==role for e in inventory.values())==1,'ERR_STSF_SOURCE_BOUND_ROLE_DUPLICATE','Expected one '+role)
    primary = source_input.get('parent_standard_path')
    primary = primary if isinstance(primary,str) else ''
    req(primary.startswith('std/'),'ERR_STSF_PRIMARY_STD','Primary must be under std/')
    authorities = {p for p,e in inventory.items() if e.get('file_role') in ('std_authority','prg_source')}
    for path,entry in inventory.items():
        value=entry.get('parent_authority')
        if 'parent_authority' in entry and isinstance(value,str):req(value in authorities,'ERR_STSF_INTEGRAL_SURFACE_AUTHORITY','Unbound parent authority: '+value,'/source_system/file/'+path,'MAJOR')
        if entry.get('file_role')=='materialized_integral_surface':
            req(path in mats,'ERR_STSF_INTEGRAL_SURFACE_AUTHORITY','Undeclared materialized surface','/source_system/file/'+path,'MAJOR')
            req(isinstance(value,str) and value in authorities,'ERR_STSF_INTEGRAL_SURFACE_AUTHORITY','Missing or invalid surface authority','/source_system/file/'+path,'MAJOR')
    for path in mats:req(inventory.get(path,{}).get('file_role')=='materialized_integral_surface','ERR_STSF_INTEGRAL_SURFACE_AUTHORITY','Missing materialized surface: '+path,severity='MAJOR')
    for path in _declared_spl_paths(inventory,contents):req(inventory.get(path,{}).get('file_role')=='spl_language','ERR_STSF_SPL_SOURCE_BINDING','Declared language document is missing or wrongly classified: '+path)
    failures.extend(_prg_inventory_defects(source_input,inventory,contents))
    fallback = validate_document(base64.b64encode(b' ').decode(),target_stsf_version=STSF_VERSION,archival_mode=True)['validation_result']
    governing=[];parent=fallback
    context_valid = isinstance(source_input.get('target_stsf_version'),str) and bool(source_input['target_stsf_version']) and type(source_input.get('archival_mode')) is bool
    for path in sorted(inventory):
        role=inventory[path].get('file_role')
        if role not in ('std_authority','spl_language'):continue
        raw=contents.get(path)
        if raw is not None:
            try:
                raw.decode('utf-8',errors='strict')
            except UnicodeError:
                req(False,'ERR_STSF_SOURCE_TEXT','Invalid UTF-8 governing source','/source_system/file/'+path)
        if raw is None or not context_valid:
            result=fallback
        else:
            result=validate_document(base64.b64encode(raw).decode(),target_stsf_version=source_input['target_stsf_version'],archival_mode=source_input['archival_mode'])['validation_result']
        governing.append({'path':path,'validation_result':result})
        if path==primary:parent=result
        if role=='spl_language':
            if result.get('validity_classification')!='VALID':req(False,'ERR_STSF_SPL_LANGUAGE_INVALID','Invalid governing SPL document','/source_system/file/'+path)
            if raw is not None:failures.extend(_spl_inventory_binding_defects(path,raw,inventory,primary))
    if primary not in contents:req(False,'ERR_STSF_PRIMARY_STD_CONTENT','Missing primary bytes')
    defects=sort_and_dedupe_defects(failures)
    valid=not any(d['severity']=='CRITICAL' for d in defects)
    compliant=valid and not defects and source_input.get('archival_mode') is False and parent.get('compliance_classification')=='COMPLIANT' and bool(governing) and all(x['validation_result'].get('compliance_classification')=='COMPLIANT' for x in governing)
    return {'source_system_result':{'source_system_validity_classification':'VALID' if valid else 'INVALID','source_system_compliance_classification':'COMPLIANT' if compliant else 'NON_COMPLIANT','defects':defects,'parent_document_validation_result':parent,'governing_document_validation_results':governing}}


def run_validate_source_system(root: str | None = None, source_system_input: object = None) -> dict:
    if source_system_input is not None:return validate_source_system_input(source_system_input)
    supplied=Path(root) if root is not None else Path(__file__).resolve().parent
    if supplied.is_symlink() or not supplied.is_dir():return validate_source_system_input({},[_failure('ERR_STSF_VALIDATE_ROOT_MISSING','Missing directory or root symlink','/source_system/root')])
    rootp=supplied.resolve(strict=False)
    binding,failures=load_source_system_binding(rootp)
    if binding is None or failures:return validate_source_system_input({},failures)
    for field in ('std_container','prg_container','spl_container','cmp_container'):
        path=rootp/binding[field]
        if path.is_symlink() or not path.is_dir():failures.append(_failure('ERR_STSF_VALIDATE_AUTHORITY_CONTAINERS','Missing or unsafe container','/source_system/container/'+binding[field]))
    for path in rootp.rglob('*'):
        if path.is_symlink():failures.append(_failure('ERR_STSF_SOURCE_ADAPTER','Package symlink rejected','/source_system/root'))
        if path.name=='__pycache__' or path.suffix=='.pyc':failures.append(_failure('ERR_STSF_VALIDATE_RUNTIME_RESIDUE','Runtime residue','/source_system/root','MAJOR'))
    if failures:return validate_source_system_input({},failures)
    try:
        logical=build_source_system_input(rootp,binding)
    except (ValueError,TypeError,OSError,UnicodeError,RuntimeError) as error:
        return validate_source_system_input({},[_failure('ERR_STSF_SOURCE_ADAPTER',str(error))])
    return validate_source_system_input(logical)


def _source_system_validation_succeeded(output: object) -> bool:
    if not isinstance(output, dict):
        return False
    result = output.get("source_system_result")
    if not isinstance(result, dict):
        return False
    if (result.get("source_system_validity_classification") != "VALID"
            or result.get("source_system_compliance_classification") != "COMPLIANT"
            or result.get("defects") != []):
        return False
    if not _document_validation_succeeded({"validation_result": result.get("parent_document_validation_result")}):
        return False
    governing = result.get("governing_document_validation_results")
    return (isinstance(governing, list) and bool(governing)
            and all(isinstance(item, dict)
                    and _document_validation_succeeded({"validation_result": item.get("validation_result")})
                    for item in governing))


def _source_system_command(argv: list[str]) -> int:
    """Read-only host adapter; logical input never triggers inventory reads."""
    admission = _verify_manifest(ROOT)
    if admission:
        print(json.dumps({"operation": "stsf.validate-source-system", "status": "FAIL", "gate": "MANIFEST_FIRST", "errors": admission}, indent=2))
        return 1
    parser = argparse.ArgumentParser(prog="./stsf.py validate-source-system")
    parser.add_argument("root", nargs="?", type=Path)
    parser.add_argument("--input-json", metavar="PATH_OR_DASH")
    args = parser.parse_args(argv[1:])
    if args.root is not None and args.input_json is not None:
        parser.error("root and --input-json are mutually exclusive")
    try:
        if args.input_json is not None:
            if args.input_json == "-":
                raw = sys.stdin.buffer.read(MAX_FILE_BYTES_VALIDATE + 1)
            else:
                with Path(args.input_json).open("rb") as stream:
                    raw = stream.read(MAX_FILE_BYTES_VALIDATE + 1)
            if not raw or len(raw) > MAX_FILE_BYTES_VALIDATE:
                raise ValueError("logical input JSON size is outside bounded limits")
            result = validate_source_system_input(json.loads(raw.decode("utf-8", errors="strict")))
        else:
            result = run_validate_source_system(str(args.root) if args.root is not None else None)
    except (OSError, UnicodeError, ValueError, TypeError, RuntimeError) as error:
        print(json.dumps({"operation": "stsf.validate-source-system", "status": "FAIL", "error": type(error).__name__, "detail": str(error)}, indent=2))
        return 3
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0 if _source_system_validation_succeeded(result) else 3


# R11/F03 stage 3: native self-test. Legacy constants below describe only
# the retained reference-protocol probes; package identity remains separate.




OUT_OF_SCOPE_SURFACES = {"repair", "manager", "mgr", "daemon", "socket", "diagnostic", "artifact", "artifacts", "package", "certify", "safe-python", "decode", "semantic", "math"}


MANIFEST_NAME = "MANIFEST.sha256"


DEFAULT_MANIFEST_REL_PATH = "manifest/MANIFEST.sha256"


def _sha256_file(path: _Path, limit: int = MAX_FILE_BYTES_VALIDATE) -> str:
    h = hashlib.sha256(); total = 0
    with path.open("rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            total += len(b)
            if total > limit:
                raise ValueError("file exceeds bounded hash limit")
            h.update(b)
    return h.hexdigest()



def _manifest_rows(root: _Path, manifest_rel_path: str, max_files: int = MAX_SCAN_FILES_VALIDATE) -> _List[str]:
    rows = []
    for p, rel in _iter_regular_files(root, max_files=max_files, excluded_manifest_rel=manifest_rel_path):
        rows.append(f"{_sha256_file(p)}  {rel}")
    return rows



def _manifest_relative_path(rootp: _Path, manp: _Path) -> str:
    try:
        rel = manp.resolve(strict=False).relative_to(rootp.resolve(strict=False)).as_posix()
    except ValueError as exc:
        raise ValueError("manifest path must remain inside root") from exc
    if not _rel_path_safe(rel):
        raise ValueError("unsafe manifest path")
    return rel



def run_validate(document: str, mode: str = "standard", target_stsf_version: str = STSF_VERSION, archival_mode: bool = False) -> _Dict[str, _Any]:
    document_bytes_base64 = _encode_document_bytes_base64(_Path(document).read_bytes())
    return validate_document(
        document_bytes_base64, target_stsf_version=target_stsf_version, archival_mode=archival_mode,
        validation_output_mode=mode,
    )



def run_manifest_verify(root: str, manifest: str | None = None) -> _Dict[str, _Any]:
    rootp = _Path(root).resolve(strict=False)
    manp = _Path(manifest).resolve(strict=False) if manifest else rootp / DEFAULT_MANIFEST_REL_PATH
    bad: _List[_Dict[str, _Any]] = []
    checked = 0
    if manp.is_symlink() or not manp.is_file():
        return {"ok": False, "action": "manifest_verify", "error": "manifest missing or not a regular file", "manifest": str(manp)}
    try:
        manifest_rel = _manifest_relative_path(rootp, manp)
    except Exception as exc:
        return {"ok": False, "action": "manifest_verify", "error": str(exc), "manifest": str(manp)}
    entries: _Dict[str, str] = {}
    for line_no, line in enumerate(manp.read_text(encoding="utf-8").splitlines(), start=1):
        if not line:
            bad.append({"line": line_no, "error": "blank manifest line"}); continue
        if "  " not in line:
            bad.append({"line": line_no, "error": "malformed manifest line"}); continue
        exp, rel = line.split("  ", 1)
        if len(exp) != 64 or any(ch not in "0123456789abcdef" for ch in exp):
            bad.append({"line": line_no, "error": "invalid digest"}); continue
        if not _rel_path_safe(rel) or rel in entries:
            bad.append({"path": rel, "error": "unsafe or duplicate manifest path"}); continue
        entries[rel] = exp
    actual = {rel for _, rel in _iter_regular_files(rootp, excluded_manifest_rel=manifest_rel)}
    missing = sorted(actual - set(entries))
    extra = sorted(set(entries) - actual)
    if missing or extra:
        bad.append({"error": "manifest coverage mismatch", "missing": missing[:20], "extra": extra[:20]})
    for rel, exp in entries.items():
        target = rootp / rel
        try:
            if target.is_symlink() or not target.is_file():
                bad.append({"path": rel, "error": "manifest target is not a regular non-symlink file"}); continue
            got = _sha256_file(target)
            checked += 1
            if got != exp:
                bad.append({"path": rel, "expected": exp, "actual": got})
        except Exception as exc:
            bad.append({"path": rel, "error": str(exc)})
    return {"ok": not bad, "action": "manifest_verify", "checked": checked, "bad": bad[:20], "manifest": str(manp), "policy": "exact-manifest-self-excluded; nested-manifests-included; exact-coverage"}



def _help_text_exposes_excluded() -> _List[str]:
    # The runtime does not register excluded surfaces; this guard catches future source drift.
    runtime_text = _Path(__file__).read_text(encoding="utf-8")
    exposed = []
    for name in OUT_OF_SCOPE_SURFACES:
        if f'sub.add_parser("{name}"' in runtime_text:
            exposed.append(name)
    return sorted(exposed)



def _copy_root_for_probe(rootp: _Path, suffix: str) -> _Path:
    temp_parent = _Path(tempfile.mkdtemp(prefix=f"std_validate_001_{suffix}_"))
    temp_root = temp_parent / rootp.name
    def ignore(dirpath: str, names: _List[str]):
        return {n for n in names if n in {"__pycache__", ".pytest_cache"} or n.endswith(".pyc")}
    shutil.copytree(rootp, temp_root, ignore=ignore)
    return temp_root



def run_canonical(document: str, emit_ast: str | None = None, canonical_evidence_mode: str = "standard") -> _Dict[str, _Any]:
    document_bytes = _Path(document).read_bytes()
    document_bytes_base64 = _encode_document_bytes_base64(document_bytes)
    parsed = parse_document(document_bytes_base64)
    out = canonicalize_document(parsed, parsed.get("structural_acceptance_status", "STRUCTURALLY_REJECTED"), canonical_evidence_mode=canonical_evidence_mode)
    if "canonical_hash" not in out:
        raise ValueError("document is not eligible for canonicalization")
    if emit_ast:
        raise ValueError("canonical artifact writing requires a separately declared DVA mutation")
    return out



def run_self_test() -> _Dict[str, _Any]:
    rootp = ROOT
    source_spl_path = 'spl/SPL-STSF-CORE-001_v0.2.20.txt'
    probes: _List[_Dict[str, _Any]] = []
    temp_roots: _List[_Path] = []
    def add(name: str, ok: bool, detail: _Any = None) -> None:
        probes.append({"probe": name, "ok": bool(ok), "detail": detail})
    probe_write_roots: set[_Path] = set()
    def run_manifest_build(root: str, output: str | None = None, max_files: int = MAX_SCAN_FILES_VALIDATE) -> _Dict[str, _Any]:
        rootp = _Path(root).resolve(strict=False)
        if rootp not in probe_write_roots:
            raise ValueError("self-test writer is restricted to its disposable fixture root")
        outp = _Path(output).resolve(strict=False) if output else rootp / DEFAULT_MANIFEST_REL_PATH
        manifest_rel = _manifest_relative_path(rootp, outp)
        rows = _manifest_rows(rootp, manifest_rel_path=manifest_rel, max_files=max_files)
        outp.parent.mkdir(parents=True, exist_ok=True)
        outp.write_text("\n".join(rows) + "\n", encoding="utf-8")
        return {"ok": True, "action": "manifest_build", "entries": len(rows), "manifest": str(outp), "policy": "regular-files-only; exact-manifest-self-excluded; nested-manifests-included; pycache-excluded; bounded-scan", "max_files": max_files}


    try:
        add("package_version_matches_manifest", json.loads((ROOT/"MANIFEST.json").read_text())["version"] == PACKAGE_VERSION, PACKAGE_VERSION)
        add("default_mode_standard", run_validate.__defaults__[0] == "standard", run_validate.__defaults__)
        add("current_evaluator_target", STSF_VERSION == STSF_TARGET_VERSION == "7.8.31", TOOL_VERSION)
        valid_boundary_b64 = _encode_document_bytes_base64("é\n".encode("utf-8"))
        boundary_raw, boundary_text, boundary_defect = _decode_document_bytes_base64(valid_boundary_b64)
        add("byte_boundary_valid_roundtrip", boundary_raw == "é\n".encode("utf-8") and boundary_text == "é\n" and boundary_defect is None)
        invalid_base64_parse = parse_document("@@@=")
        add("byte_boundary_invalid_base64_rejected", invalid_base64_parse.get("structural_acceptance_status") == "STRUCTURALLY_REJECTED" and [d.get("rule_id") for d in invalid_base64_parse.get("defects", [])] == ["VAL-STSF-024"], invalid_base64_parse)
        invalid_utf8_b64 = _encode_document_bytes_base64(b"\xff")
        invalid_utf8_validation = validate_document(invalid_utf8_b64).get("validation_result", {})
        add("byte_boundary_invalid_utf8_rejected", invalid_utf8_validation.get("validity_classification") == "INVALID" and invalid_utf8_validation.get("hash_computation_status") == "NOT_ATTEMPTED" and [d.get("rule_id") for d in invalid_utf8_validation.get("defects", [])] == ["VAL-STSF-024"], invalid_utf8_validation)
        invalid_utf8_file = _Path(tempfile.mkdtemp(prefix="std_validate_001_invalid_utf8_")) / "invalid.stsf"
        invalid_utf8_file.write_bytes(b"\xff")
        invalid_utf8_cli = run_validate(str(invalid_utf8_file))
        shutil.rmtree(invalid_utf8_file.parent, ignore_errors=True)
        add("byte_boundary_cli_preserves_invalid_utf8_for_validation", invalid_utf8_cli.get("validation_result", {}).get("validity_classification") == "INVALID" and invalid_utf8_cli.get("validation_result", {}).get("defects", [{}])[0].get("rule_id") == "VAL-STSF-024", invalid_utf8_cli)
        add("grammar_metadata_bare_string", parse_metadata_literal("Robert Michael Holliday") == "Robert Michael Holliday")
        add("grammar_metadata_double_quoted_string", parse_metadata_literal('"Robert Michael Holliday"') == "Robert Michael Holliday")
        add("grammar_metadata_double_quoted_reverse_solidus_preserved", parse_metadata_literal(r'"^prg/file_v0\.1\.0\.py$"') == r"^prg/file_v0\.1\.0\.py$")
        add("grammar_metadata_string_array", parse_metadata_literal('["std","prg","spl"]') == ["std", "prg", "spl"])
        try:
            parse_metadata_literal('["std", "prg"]')
            metadata_whitespace_rejected = False
        except ValueError:
            metadata_whitespace_rejected = True
        add("grammar_metadata_array_whitespace_rejected", metadata_whitespace_rejected)
        add("grammar_record_forms", [parse_record_literal("`alpha beta`"), parse_record_literal('"alpha beta"'), parse_record_literal("ALPHA_1"), parse_record_literal("true"), parse_record_literal('[`A`,"B"]')] == ["alpha beta", "alpha beta", "ALPHA_1", True, ["A", "B"]])
        try:
            parse_record_literal("[A,B]")
            record_bare_array_rejected = False
        except ValueError:
            record_bare_array_rejected = True
        add("grammar_record_array_requires_delimited_strings", record_bare_array_rejected)
        subsection_probe = extract_subsections(["# 1. DOCUMENT_METADATA", "## 7.4A SCHEMA_TEST"], [{"recognized_section_name": "DOCUMENT_METADATA", "start_line": 1, "end_line": 2}], [True, True])
        add("grammar_subsection_exact_split", len(subsection_probe) == 1 and subsection_probe[0].get("subsection_label") == "7.4A" and subsection_probe[0].get("subsection_title") == "SCHEMA_TEST", subsection_probe)
        spaced_subsection_probe = extract_subsections(["# 1. DOCUMENT_METADATA", "## 5.1 REQUIRED PRG ARTIFACT FIELDS"], [{"recognized_section_name": "DOCUMENT_METADATA", "start_line": 1, "end_line": 2}], [True, True])
        add("grammar_subsection_spaced_title", len(spaced_subsection_probe) == 1 and spaced_subsection_probe[0].get("subsection_label") == "5.1" and spaced_subsection_probe[0].get("subsection_title") == "REQUIRED PRG ARTIFACT FIELDS", spaced_subsection_probe)
        hyphenated_subsection_probe = extract_subsections(["# 1. DOCUMENT_METADATA", "## 5.6 SELF-HOSTING CONTROL"], [{"recognized_section_name": "DOCUMENT_METADATA", "start_line": 1, "end_line": 2}], [True, True])
        add("grammar_subsection_hyphenated_title", len(hyphenated_subsection_probe) == 1 and hyphenated_subsection_probe[0].get("subsection_title") == "SELF-HOSTING CONTROL", hyphenated_subsection_probe)
        lower_heading_probe = extract_subsections(["# 1. DOCUMENT_METADATA", "### Requirement Records"], [{"recognized_section_name": "DOCUMENT_METADATA", "start_line": 1, "end_line": 2}], [True, True])
        add("grammar_lower_heading_not_subsection_candidate", lower_heading_probe == [], lower_heading_probe)
        malformed_subsection = extract_subsections(["# 1. DOCUMENT_METADATA", "## ambiguous title"], [{"recognized_section_name": "DOCUMENT_METADATA", "start_line": 1, "end_line": 2}], [True, True])
        add("grammar_subsection_malformed_not_interpreted", len(malformed_subsection) == 1 and malformed_subsection[0].get("grammar_conformant") is False and "subsection_label" not in malformed_subsection[0], malformed_subsection)
        canonical_string_vector = canonical_json({"solidus": "/", "non_ascii": "é😀", "controls": "\b\t\n\f\r\x00\x1f", "quote_slash": '"\\'})
        expected_string_vector = '{"controls":"\\b\\t\\n\\f\\r\\u0000\\u001f","non_ascii":"é😀","quote_slash":"\\"\\\\","solidus":"/"}'
        add("canonical_json_exact_string_escaping", canonical_string_vector == expected_string_vector, {"actual": canonical_string_vector, "expected": expected_string_vector})
        add("canonical_json_unicode_not_normalized", canonical_json({"value": "é"}) != canonical_json({"value": "e\u0301"}), {"composed": canonical_json({"value": "é"}), "decomposed": canonical_json({"value": "e\u0301"})})
        try:
            canonical_json({"value": "\ud800"})
            surrogate_rejected = False
        except ValueError:
            surrogate_rejected = True
        add("canonical_json_surrogate_rejected", surrogate_rejected)
        try:
            canonical_json({"value": 1.5})
            float_rejected = False
        except TypeError:
            float_rejected = True
        add("canonical_json_float_rejected", float_rejected)
        add("canonical_json_key_order", canonical_json({"z": 1, "a": 2}) == '{"a":2,"z":1}', canonical_json({"z": 1, "a": 2}))
        add("canonical_hex_complete_bytes_accept", _canonical_byte_sequence_hex_conforms("00ff"))
        add("canonical_hex_odd_length_reject", not _canonical_byte_sequence_hex_conforms("0"))
        add("canonical_hex_empty_reject", not _canonical_byte_sequence_hex_conforms(""))
        add("canonical_hex_uppercase_reject", not _canonical_byte_sequence_hex_conforms("0A"))
        add("canonical_hex_nonhex_reject", not _canonical_byte_sequence_hex_conforms("0g"))
        add("relative_path_single_component_accept", _relative_artifact_path_conforms("canonical.json"))
        add("relative_path_multi_component_accept", _relative_artifact_path_conforms("artifacts/canonical.json"))
        add("relative_path_absolute_reject", not _relative_artifact_path_conforms("/canonical.json"))
        add("relative_path_dot_prefix_reject", not _relative_artifact_path_conforms("./canonical.json"))
        add("relative_path_parent_segment_reject", not _relative_artifact_path_conforms("artifacts/../canonical.json"))
        add("relative_path_current_segment_reject", not _relative_artifact_path_conforms("artifacts/./canonical.json"))
        add("relative_path_empty_segment_reject", not _relative_artifact_path_conforms("artifacts//canonical.json"))
        add("relative_path_trailing_slash_reject", not _relative_artifact_path_conforms("artifacts/"))
        add("relative_path_backslash_reject", not _relative_artifact_path_conforms("artifacts\\canonical.json"))
        add("canonical_json_top_level_order", canonical_json({"records": {}, "metadata": {}, "sections": []}).startswith('{"metadata":{},"sections":[],"records":{}'), canonical_json({"records": {}, "metadata": {}, "sections": []}))
        archival_exact = classify_version_status({"COMPATIBILITY": TARGET_COMPATIBILITY}, STSF_VERSION, True)
        add("archival_exact_version_preserved", archival_exact == {"exact_version_status": "EXACT_VERSION", "archival_status": "ARCHIVAL_ONLY"}, archival_exact)
        archival_legacy = classify_version_status({"COMPATIBILITY": "STSF==7.8.22"}, STSF_VERSION, True)
        add("archival_legacy_version_preserved", archival_legacy == {"exact_version_status": "LEGACY", "archival_status": "ARCHIVAL_ONLY"}, archival_legacy)
        archival_mismatch = classify_version_status({"COMPATIBILITY": "STSF==7.8.32"}, STSF_VERSION, True)
        add("archival_mismatch_version_preserved", archival_mismatch == {"exact_version_status": "MISMATCHED_VERSION", "archival_status": "ARCHIVAL_ONLY"}, archival_mismatch)
        parent_bytes = (rootp / PRIMARY_STANDARD_REL).read_bytes()
        parent_bytes_base64 = _encode_document_bytes_base64(parent_bytes)
        parent_text = parent_bytes.decode("utf-8", errors="strict")
        add("relative_path_schema_current_standard", _relative_path_schema_standard_conforms(parent_text))
        parent_parsed = parse_document(parent_bytes_base64)
        parent_canonical = canonicalize_document(parent_parsed)
        parent_ast = parent_canonical["canonical_ast_json"]
        parent_hash = parent_canonical["canonical_hash"]
        canonical_rule_ids = sorted(CANONICAL_VALIDATION_RULE_SPECS)
        extracted_rule_records = parent_ast.get("records", {}).get("validation_rules", [])
        extracted_rule_ids = sorted(record.get("rule_id") for record in extracted_rule_records if isinstance(record.get("rule_id"), str))
        add("self_hosting_rule_record_exact_inventory", extracted_rule_ids == canonical_rule_ids and len(extracted_rule_records) == len(canonical_rule_ids), {"expected": canonical_rule_ids, "observed": extracted_rule_ids})
        exact_rule_fields = all((record.get("severity"), record.get("error_code")) == CANONICAL_VALIDATION_RULE_SPECS.get(record.get("rule_id")) for record in extracted_rule_records)
        add("self_hosting_rule_record_fields_match", exact_rule_fields, extracted_rule_records)
        rule_artifact_result = generate_current_state_artifacts(parent_ast, ["ART-STSF-CURRENT-STATE-005"], parent_hash)
        rule_payload = rule_artifact_result.get("generated_artifacts", [{}])[0]
        decoded_rule_payload = json.loads(base64.b64decode(rule_payload.get("content_base64", ""), validate=True).decode("utf-8"))
        generated_rule_ids = sorted(record.get("rule_id") for record in decoded_rule_payload.get("validation_rules", []) if isinstance(record.get("rule_id"), str))
        add("validation_rules_index_complete", generated_rule_ids == canonical_rule_ids and len(decoded_rule_payload.get("validation_rules", [])) == len(canonical_rule_ids), decoded_rule_payload)
        missing_rule_ast = json.loads(json.dumps(parent_ast))
        missing_rule_ast["records"]["validation_rules"] = missing_rule_ast["records"]["validation_rules"][1:]
        missing_ctx = ValidationContext()
        validate_codebase_profile(missing_rule_ast["metadata"], missing_rule_ast["records"], missing_ctx)
        add("self_hosting_missing_rule_record_rejected", any(d.get("rule_id") == "VAL-STSF-010" and "missing=" in d.get("observed", "") for d in missing_ctx.defects), missing_ctx.defects)
        mismatched_rule_ast = json.loads(json.dumps(parent_ast))
        mismatched_rule_ast["records"]["validation_rules"][0]["severity"] = "MAJOR"
        mismatched_ctx = ValidationContext()
        validate_codebase_profile(mismatched_rule_ast["metadata"], mismatched_rule_ast["records"], mismatched_ctx)
        add("self_hosting_rule_field_mismatch_rejected", any(d.get("rule_id") == "VAL-STSF-010" and "mismatched=" in d.get("observed", "") for d in mismatched_ctx.defects), mismatched_ctx.defects)
        core_layer_requirements = [record for record in parent_ast.get("records", {}).get("requirements", []) if record.get("requirement_id") == "REQ-STSF-CORE-LAYER-001"]
        add("semantic_record_placement_current_standard", len(core_layer_requirements) == 1, core_layer_requirements)
        misplaced_lines = [
            "### Validation Rule Records",
            "requirement_record:",
            "  requirement_id: `REQ-STSF-PLACEMENT-PROBE-001`",
            "  statement: `Probe requirement.`",
            "  priority: `CRITICAL`",
            "  rationale: `Probe rationale.`",
            "  testability: `EXACT`",
            "  implementation_class: `placement_probe`",
            "  failure_code: `ERR_STSF_PLACEMENT_PROBE`",
        ]
        misplaced_candidates = extract_records(misplaced_lines, [True] * len(misplaced_lines))
        misplaced_ctx = ValidationContext()
        validate_record_candidates(misplaced_candidates, misplaced_ctx, enforce_placement=True)
        add("semantic_record_placement_mismatch_rejected", any(d.get("rule_id") == "VAL-STSF-010" and d.get("location", "").endswith("/placement") for d in misplaced_ctx.defects), misplaced_ctx.defects)
        add("semantic_record_placement_mismatch_excluded_from_canonical_records", canonical_records_from_candidates(misplaced_candidates, enforce_placement=True).get("requirements") == [], canonical_records_from_candidates(misplaced_candidates, enforce_placement=True))
        public_misplaced = public_record_candidates(misplaced_candidates)
        add("semantic_record_placement_internal_state_not_exposed", all(not (_RECORD_INTERNAL_FIELDS & set(candidate)) for candidate in public_misplaced.get("requirements", [])), public_misplaced)
        valid_artifact_result = generate_current_state_artifacts(parent_ast, ["ART-STSF-CURRENT-STATE-004"], parent_hash)
        add("artifact_source_hash_verified_before_generation", len(valid_artifact_result.get("generated_artifacts", [])) == 1 and not valid_artifact_result.get("defects"), valid_artifact_result)
        generated_payload = valid_artifact_result.get("generated_artifacts", [{}])[0]
        decoded_payload = base64.b64decode(generated_payload.get("content_base64", ""), validate=True)
        expected_payload = canonical_json({"artifacts": parent_ast.get("records", {}).get("artifacts", [])}).encode("utf-8")
        add("artifact_generation_returns_complete_payload", decoded_payload == expected_payload and generated_payload.get("byte_length") == len(decoded_payload) and generated_payload.get("sha256") == hashlib.sha256(decoded_payload).hexdigest() and generated_payload.get("media_type") == "application/json" and generated_payload.get("encoding") == "base64", generated_payload)
        add("artifact_generation_is_path_declarative_only", set(generated_payload) == {"artifact_id", "path", "media_type", "encoding", "content_base64", "sha256", "byte_length"}, generated_payload)
        mismatched_artifact_result = generate_current_state_artifacts(parent_ast, ["ART-STSF-CURRENT-STATE-004", "ART-STSF-CURRENT-STATE-005"], "0" * 64)
        mismatch_rules = [entry.get("defect", {}).get("rule_id") for entry in mismatched_artifact_result.get("request_results", [])]
        add("artifact_source_hash_mismatch_rejects_all_requests", mismatch_rules == ["VAL-STSF-023", "VAL-STSF-023"] and not mismatched_artifact_result.get("generated_artifacts"), mismatched_artifact_result)
        add("artifact_source_hash_mismatch_precedes_eligibility", all(rule not in {"VAL-STSF-016", "VAL-STSF-017"} for rule in mismatch_rules), mismatch_rules)
        archival_document = validate_document(parent_bytes_base64, target_stsf_version=STSF_VERSION, archival_mode=True).get("validation_result", {})
        add("archival_document_noncompliant_not_invalid", archival_document.get("exact_version_status") == "EXACT_VERSION" and archival_document.get("archival_status") == "ARCHIVAL_ONLY" and archival_document.get("validity_classification") == "VALID" and archival_document.get("compliance_classification") == "NON_COMPLIANT" and not archival_document.get("defects"), {k: archival_document.get(k) for k in ["exact_version_status", "archival_status", "validity_classification", "compliance_classification", "defects"]})
        summary_base = {"structural_acceptance_status":"STRUCTURALLY_ACCEPTED","validity_classification":"INVALID","compliance_classification":"NON_COMPLIANT","exact_version_status":"EXACT_VERSION","archival_status":"ACTIVE_EVALUATION","hash_computation_status":"SUCCEEDED","validation_output_mode":"standard","canonical_evidence_mode":"standard","canonical_hash":"0"*64,"canonical_ast_digest":"0"*64}
        summary_a_critical = build_defect(rule_id="VAL-STSF-001", location="/metadata/A", message="critical", expected="expected", observed="observed-a", remediation_class="STRUCTURAL", auto_fix_allowed=False)
        summary_a_major = build_defect(rule_id="VAL-STSF-010", location="/metadata/A", message="major", expected="expected", observed="observed-b", remediation_class="SEMANTIC", auto_fix_allowed=False)
        summary_z_major = build_defect(rule_id="VAL-STSF-011", location="/metadata/Z", message="major-z", expected="expected", observed="observed-z", remediation_class="STRUCTURAL", auto_fix_allowed=False)
        summary_probe = _shape_validation({**summary_base, "defects":[summary_z_major, summary_a_major, summary_a_critical, summary_a_major]}, "summary").get("validation_summary_result", {})
        add("summary_location_exact_grouping", summary_probe.get("defect_location_evidence") == [{"location":"/metadata/A","highest_severity":"CRITICAL","count":2},{"location":"/metadata/Z","highest_severity":"MAJOR","count":1}], summary_probe.get("defect_location_evidence"))
        add("summary_location_counts_deduplicated", summary_probe.get("defect_counts_by_severity") == {"CRITICAL":1,"MAJOR":2,"MINOR":0,"INFORMATIONAL":0}, summary_probe.get("defect_counts_by_severity"))
        add("summary_location_order_unicode_scalar", [entry.get("location") for entry in summary_probe.get("defect_location_evidence", [])] == ["/metadata/A","/metadata/Z"], summary_probe.get("defect_location_evidence"))
        many_defects = [build_defect(rule_id="VAL-STSF-010", location=f"/metadata/K{i:03d}", message=f"m{i}", expected="expected", observed=f"o{i}", remediation_class="SEMANTIC", auto_fix_allowed=False) for i in range(80)]
        many_summary = _shape_validation({**summary_base, "defects":many_defects}, "summary").get("validation_summary_result", {})
        add("summary_location_not_truncated", len(many_summary.get("defect_location_evidence", [])) == 80 and many_summary.get("defect_location_evidence", [])[-1].get("location") == "/metadata/K079", len(many_summary.get("defect_location_evidence", [])))
        empty_summary = _shape_validation({**summary_base, "defects":[]}, "summary").get("validation_summary_result", {})
        add("summary_location_empty_exact", empty_summary.get("defect_location_evidence") == [] and empty_summary.get("defect_counts_by_severity") == {"CRITICAL":0,"MAJOR":0,"MINOR":0,"INFORMATIONAL":0}, empty_summary)
        add("numeric_domain_standard_minimums_complete", _numeric_domain_standard_conforms(parent_text), None)
        add("numeric_domain_severity_counts_reject_negative", not _defect_severity_counts_conform({"CRITICAL":-1,"MAJOR":0,"MINOR":0,"INFORMATIONAL":0}), None)
        add("numeric_domain_summary_count_reject_zero", not _defect_location_summary_entry_conforms({"location":"/metadata/A","highest_severity":"MAJOR","count":0}), None)
        add("numeric_domain_stream_length_reject_negative", not _canonical_stream_descriptor_numeric_domain_conforms({"byte_length":-1}), None)
        add("numeric_domain_artifact_length_reject_negative", not _generated_artifact_numeric_domain_conforms({"byte_length":-1}), None)
        add("numeric_domain_section_ordinal_reject_zero", not canonical_section_entry_conforms({"section_name":"DOCUMENT_METADATA","section_ordinal":0,"normalized_body":"","subsections":[]}, "DOCUMENT_METADATA", 1), None)
        add("numeric_domain_parsed_lines_reject_zero", not _parsed_top_level_section_entry_numeric_domain_conforms({"start_line":0,"end_line":1}), None)
        add("numeric_domain_parsed_line_order_rejected", not _parsed_top_level_section_entry_numeric_domain_conforms({"start_line":3,"end_line":2}), None)
        add("numeric_domain_record_lines_reject_zero", not _extracted_record_candidate_numeric_domain_conforms({"source_start_line":0,"source_end_line":1}), None)
        exposed = _help_text_exposes_excluded()
        add("excluded_commands_not_registered", not exposed, exposed)
        source_input = build_source_system_input(rootp)
        source_result = validate_source_system_input(source_input)
        add("source_system_explicit_input", source_result.get("source_system_result", {}).get("source_system_validity_classification") == "VALID" and set(source_result) == {"source_system_result"}, source_result.get("source_system_result", {}).get("defects"))
        own_source_inner = source_result.get("source_system_result", {})
        add(
            "source_system_own_package_compliant",
            own_source_inner.get("source_system_validity_classification") == "VALID"
            and own_source_inner.get("source_system_compliance_classification") == "COMPLIANT"
            and own_source_inner.get("parent_document_validation_result", {}).get("compliance_classification") == "COMPLIANT"
            and all(x["validation_result"].get("compliance_classification") == "COMPLIANT" for x in own_source_inner.get("governing_document_validation_results", []))
            and not own_source_inner.get("defects"),
            own_source_inner,
        )
        spl_validation_result = next((entry["validation_result"] for entry in
            own_source_inner.get("governing_document_validation_results", [])
            if entry.get("path") == source_spl_path), {})
        add("source_system_spl_document_validated", spl_validation_result.get("validity_classification") == "VALID", spl_validation_result)
        # Source-system self-tests use the same closed inventory contract
        # as the logical interface, not removed singular PRG/SPL fields.
        def alter_inventory_bytes(payload: _Dict[str, _Any], path: str, raw: bytes) -> None:
            entry = next((e for e in payload["file_inventory"] if e.get("path") == path), None)
            if entry is None:
                raise AssertionError(f"self-test inventory missing {path}")
            entry["content_bytes_base64"] = _encode_document_bytes_base64(raw)
            entry["hash_value"] = hashlib.sha256(raw).hexdigest()
        spl_original = next((base64.b64decode(e["content_bytes_base64"], validate=True)
                             for e in source_input["file_inventory"] if e.get("path") == source_spl_path), b"")
        noncompliant_spl_input = json.loads(json.dumps(source_input))
        noncompliant_spl_bytes = spl_original.replace(
            b'COMPATIBILITY: "STSF==7.8.31"', b'COMPATIBILITY: "STSF==7.8.22"', 1)
        alter_inventory_bytes(noncompliant_spl_input, source_spl_path, noncompliant_spl_bytes)
        noncompliant_spl_result = validate_source_system_input(noncompliant_spl_input).get("source_system_result", {})
        changed_spl_doc = next((e.get("validation_result", {}) for e in noncompliant_spl_result.get("governing_document_validation_results", [])
                                if e.get("path") == source_spl_path), {})
        add("source_system_noncompliant_spl_propagates",
            noncompliant_spl_result.get("source_system_compliance_classification") == "NON_COMPLIANT"
            and changed_spl_doc.get("compliance_classification") == "NON_COMPLIANT",
            changed_spl_doc)
        malformed_spl_input = json.loads(json.dumps(source_input))
        alter_inventory_bytes(malformed_spl_input, source_spl_path, b"not an STSF document\n")
        malformed_spl_inner = validate_source_system_input(malformed_spl_input).get("source_system_result", {})
        add("source_system_invalid_spl_document_rejected",
            any("SPL_LANGUAGE_INVALID" in d.get("observed", "") for d in malformed_spl_inner.get("defects", [])),
            malformed_spl_inner.get("defects", []))
        for field, probe in (("parent_standard_path", "source_system_spl_parent_binding_required"),
                             ("prg_source_path", "source_system_spl_prg_binding_required")):
            binding_input = json.loads(json.dumps(source_input))
            token = (source_input.get("parent_standard_path") if field == "parent_standard_path"
                     else 'prg/PRG-STSF-CORE-001_v0.1.34.py')
            altered_spl = spl_original.replace(token.encode("utf-8"), b"x" * len(token))
            alter_inventory_bytes(binding_input, source_spl_path, altered_spl)
            binding_inner = validate_source_system_input(binding_input).get("source_system_result", {})
            add(probe,
                any("SPL_SOURCE_BINDING" in d.get("observed", "") for d in binding_inner.get("defects", [])),
                binding_inner.get("defects", []))
        source_root_result = run_validate_source_system(str(rootp))
        add("source_system_root_adapter", source_root_result.get("source_system_result", {}).get("source_system_validity_classification") == "VALID", source_root_result.get("source_system_result", {}).get("defects"))
        missing_input = json.loads(json.dumps(source_input))
        missing_input["file_inventory"] = [e for e in missing_input["file_inventory"]
                                            if e.get("path") != missing_input["parent_standard_path"]]
        missing_result = validate_source_system_input(missing_input)
        missing_inner = missing_result.get("source_system_result", {})
        add("source_system_missing_content_rejected",
            missing_inner.get("source_system_compliance_classification") == "NON_COMPLIANT" and
            any("PRIMARY_STD_CONTENT" in d.get("observed", "") for d in missing_inner.get("defects", [])),
            missing_inner.get("defects", []))
        hash_input = json.loads(json.dumps(source_input))
        prg_path = next((e["path"] for e in hash_input["file_inventory"]
                         if e.get("file_role") == "prg_source"), hash_input["parent_standard_path"])
        prg_entry = next(e for e in hash_input["file_inventory"] if e.get("path") == prg_path)
        prg_entry["content_bytes_base64"] = _encode_document_bytes_base64(
            base64.b64decode(prg_entry["content_bytes_base64"], validate=True) + b"\n")
        hash_inner = validate_source_system_input(hash_input).get("source_system_result", {})
        add("source_system_content_hash_rejected",
            hash_inner.get("source_system_compliance_classification") == "NON_COMPLIANT" and
            any("SOURCE_CONTENT_HASH" in d.get("observed", "") for d in hash_inner.get("defects", [])),
            hash_inner.get("defects", []))
        invalid_source_input = json.loads(json.dumps(source_input))
        alter_inventory_bytes(invalid_source_input, invalid_source_input["parent_standard_path"], b"\xff")
        invalid_inner = validate_source_system_input(invalid_source_input).get("source_system_result", {})
        add("source_system_invalid_utf8_rejected_inside_logical_interface",
            any("SOURCE_TEXT" in d.get("observed", "") for d in invalid_inner.get("defects", [])),
            invalid_inner.get("defects", []))
        detached_tmp = _copy_root_for_probe(rootp, "detached_input")
        detached_input = build_source_system_input(detached_tmp)
        shutil.rmtree(detached_tmp.parent, ignore_errors=True)
        detached_result = validate_source_system_input(detached_input)
        add("source_system_input_independent_of_filesystem", detached_result.get("source_system_result", {}).get("source_system_validity_classification") == "VALID" and set(detached_result) == {"source_system_result"}, detached_result.get("source_system_result", {}).get("defects"))
        manifest_result = run_manifest_verify(str(rootp),str(rootp/"MANIFEST.sha256"))
        add("manifest_default_path", manifest_result.get("ok") is True, manifest_result.get("manifest"))
        with tempfile.TemporaryDirectory() as manifest_tmp:
            manifest_root = _Path(manifest_tmp) / "package"
            probe_write_roots.add(manifest_root.resolve(strict=False))
            (manifest_root / "manifest").mkdir(parents=True)
            (manifest_root / "nested" / "manifest").mkdir(parents=True)
            (manifest_root / "data.txt").write_text("data\n", encoding="utf-8")
            (manifest_root / "nested" / "manifest" / MANIFEST_NAME).write_text("nested evidence\n", encoding="utf-8")
            built = run_manifest_build(str(manifest_root))
            built_text = _Path(built["manifest"]).read_text(encoding="utf-8")
            add("manifest_nested_manifest_included", "nested/manifest/MANIFEST.sha256" in built_text, built_text)
            verified = run_manifest_verify(str(manifest_root))
            add("manifest_exact_coverage", verified.get("ok") is True, verified)
            (manifest_root / "unlisted.txt").write_text("extra\n", encoding="utf-8")
            rejected_extra = run_manifest_verify(str(manifest_root))
            add("manifest_unlisted_file_rejected", rejected_extra.get("ok") is False, rejected_extra)

        tmp = _copy_root_for_probe(rootp, "validation_folder")
        temp_roots.append(tmp)
        (tmp / "unlisted_validation_fixture").mkdir()
        r = run_validate_source_system(str(tmp))
        add("undeclared_validation_fixture_rejected", r.get("source_system_result", {}).get("source_system_compliance_classification") == "NON_COMPLIANT" and bool(r.get("source_system_result", {}).get("defects")), r.get("source_system_result", {}).get("defects"))

        tmp = _copy_root_for_probe(rootp, "unknown_folder")
        temp_roots.append(tmp)
        (tmp / "random_unknown_folder").mkdir()
        r = run_validate_source_system(str(tmp))
        add("unknown_top_level_rejected", r.get("source_system_result", {}).get("source_system_compliance_classification") == "NON_COMPLIANT" and bool(r.get("source_system_result", {}).get("defects")), r.get("source_system_result", {}).get("defects"))

        tmp = _copy_root_for_probe(rootp, "old_standard")
        temp_roots.append(tmp)
        (tmp / "standard").mkdir()
        r = run_validate_source_system(str(tmp))
        add("old_standard_folder_rejected", r.get("source_system_result", {}).get("source_system_compliance_classification") == "NON_COMPLIANT" and bool(r.get("source_system_result", {}).get("defects")), r.get("source_system_result", {}).get("defects"))

        tmp = _copy_root_for_probe(rootp, "old_spec")
        temp_roots.append(tmp)
        (tmp / "spec").mkdir()
        r = run_validate_source_system(str(tmp))
        add("old_spec_folder_rejected", r.get("source_system_result", {}).get("source_system_compliance_classification") == "NON_COMPLIANT" and bool(r.get("source_system_result", {}).get("defects")), r.get("source_system_result", {}).get("defects"))

        residue = [p.relative_to(rootp).as_posix() for p in rootp.rglob("__pycache__")]
        residue += [p.relative_to(rootp).as_posix() for p in rootp.rglob("*.pyc")]
        add("no_runtime_residue", not residue, residue[:5])
    finally:
        for tmp in temp_roots:
            shutil.rmtree(tmp.parent, ignore_errors=True)
    contract_doc = run_validate(str(rootp / PRIMARY_STANDARD_REL), mode="standard")
    add("contract_validate_closed_output", set(contract_doc) == {"validation_output_mode", "validation_result"} and set(contract_doc["validation_result"]) <= {"structural_acceptance_status","validity_classification","compliance_classification","exact_version_status","archival_status","defects","hash_computation_status","validation_output_mode","canonical_evidence_mode","canonical_hash","canonical_ast_digest","canonical_ast_path","canonical_stream_descriptor","canonical_byte_sequence_hex"}, contract_doc)
    contract_canonical = run_canonical(str(rootp / PRIMARY_STANDARD_REL), canonical_evidence_mode="standard")
    add("contract_canonical_closed_output", set(contract_canonical) == {"canonical_ast_json","canonical_ast_digest","canonical_hash"}, sorted(contract_canonical))
    contract_canonical_audit = run_canonical(str(rootp / PRIMARY_STANDARD_REL), canonical_evidence_mode="audit")
    add("contract_canonical_audit_closed_output", set(contract_canonical_audit) == {"canonical_ast_json","canonical_ast_digest","canonical_hash","canonical_byte_sequence_hex"}, sorted(contract_canonical_audit))
    audit_hex = contract_canonical_audit.get("canonical_byte_sequence_hex")
    add("contract_canonical_audit_hex_exact", audit_hex == canonical_json(contract_canonical_audit.get("canonical_ast_json")).encode("utf-8").hex(), audit_hex)
    add("contract_canonical_audit_hex_complete_bytes", _canonical_byte_sequence_hex_conforms(audit_hex), audit_hex)
    invalid_canonical_mode_rejected = False
    try:
        run_canonical(str(rootp / PRIMARY_STANDARD_REL), canonical_evidence_mode="invalid")
    except ValueError:
        invalid_canonical_mode_rejected = True
    add("contract_canonical_invalid_mode_rejected", invalid_canonical_mode_rejected)
    contract_source = run_validate_source_system(str(rootp))
    source_inner = contract_source.get("source_system_result", {})
    add("contract_source_system_closed_output", set(contract_source) == {"source_system_result"} and set(source_inner) == {"source_system_validity_classification","source_system_compliance_classification","defects","parent_document_validation_result","governing_document_validation_results"}, contract_source)
    add("contract_source_defects_schema", all(set(d) == {"defect_id","rule_id","severity","location","message","expected","observed","error_code","remediation_class","auto_fix_allowed"} for d in source_inner.get("defects", [])), source_inner.get("defects"))
    current_source = run_validate_source_system(str(ROOT))
    add("current_package_compliant", _source_system_validation_succeeded(current_source), current_source)
    ok = all(p["ok"] for p in probes)
    return {"ok": ok, "status": "PASS" if ok else "FAIL", "action": "self-test", "package": PACKAGE, "package_version": PACKAGE_VERSION, "evaluator_version": TOOL_VERSION, "stsf_version": STSF_VERSION, "governing_stsf_version": STSF_TARGET_VERSION, "probe_count": len(probes), "probes": probes}



def _self_test_command() -> int:
    admission = _verify_manifest(ROOT)
    if admission:
        print(json.dumps({"operation": "stsf.self-test", "status": "FAIL", "gate": "MANIFEST_FIRST", "errors": admission}, indent=2))
        return 1
    try:
        result = run_self_test()
    except (OSError, ValueError, TypeError, RuntimeError, KeyError, AssertionError) as error:
        print(json.dumps({"operation": "stsf.self-test", "status": "FAIL", "error": type(error).__name__, "detail": str(error)}, indent=2))
        return 8
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0 if result.get("ok") is True and result.get("status") == "PASS" else 8


def _literal_source_constants(raw: bytes) -> dict[str, object]:
    tree = ast.parse(raw.decode("utf-8", errors="strict"))
    result = {}
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            try:
                value = ast.literal_eval(node.value)
            except (ValueError, TypeError, SyntaxError, RecursionError):
                continue
            for target in targets:
                if isinstance(target, ast.Name):
                    result[target.id] = value
    return result


def _defined_function_inventory(raw: bytes) -> dict[str, str]:
    """Enumerate all named functions, methods, nested functions and lambdas."""
    tree = ast.parse(raw.decode("utf-8", errors="strict"))
    def normalized(value):
        if isinstance(value, ast.AST):
            return [type(value).__name__, sorted((key, normalized(item)) for key,item in ast.iter_fields(value) if item is not None and item != [])]
        if isinstance(value,list):
            return [normalized(item) for item in value]
        if isinstance(value,bytes):
            return ["bytes",value.hex()]
        return [type(value).__name__,repr(value)]
    def fingerprint(node):
        return hashlib.sha256(json.dumps(normalized(node),ensure_ascii=False,separators=(",",":"),sort_keys=True).encode()).hexdigest()
    result = {}
    def visit(node, scope):
        counters = {}
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                qualified = scope + child.name
                if not isinstance(child, ast.ClassDef):
                    result[qualified] = fingerprint(child)
                visit(child, qualified + ".")
            elif isinstance(child, ast.Lambda):
                index = counters.get("lambda", 0) + 1
                counters["lambda"] = index
                qualified = scope + "lambda_" + str(index)
                while qualified in result:
                    index += 1
                    qualified = scope + "lambda_" + str(index)
                result[qualified] = fingerprint(child)
                visit(child, qualified + ".")
            else:
                visit(child, scope)
    visit(tree, "")
    return result


def _declared_spl_paths(inventory: dict[str, dict], contents: dict[str, bytes]) -> set[str]:
    declared = set()
    for path, entry in inventory.items():
        if entry.get("file_role") != "prg_source" or path not in contents:
            continue
        try:
            constants = _literal_source_constants(contents[path])
        except (UnicodeError, SyntaxError, ValueError, RecursionError):
            continue
        if _source_path_safe(constants.get("SPL_LANGUAGE_PATH")):
            declared.add(constants["SPL_LANGUAGE_PATH"])
        binding = constants.get("PRG_SOURCE_BINDING")
        if isinstance(binding, dict) and isinstance(binding.get("spl_language_paths"), list):
            declared.update(p for p in binding["spl_language_paths"] if _source_path_safe(p))
    return declared


def _prg_inventory_defects(source: dict, inventory: dict[str, dict], contents: dict[str, bytes]) -> list[dict]:
    """Audit exact implemented functions against independently bound PRG reasons."""
    failures = []
    primary = source.get("parent_standard_path")
    kernel = source.get("runnable_entrypoint")
    candidates = []
    for path, entry in inventory.items():
        if entry.get("file_role") != "prg_source" or path not in contents:
            continue
        try:
            constants = _literal_source_constants(contents[path])
        except (UnicodeError, SyntaxError, ValueError, RecursionError):
            failures.append(_failure("ERR_STSF_PRG_SOURCE_BINDING", "PRG source is not valid current Python source: " + path, "/source_system/prg"))
            continue
        binding = constants.get("PRG_SOURCE_BINDING")
        if isinstance(binding, dict) and binding.get("parent_standard_path") == primary and binding.get("runnable_entrypoint") == kernel:
            candidates.append((path, constants, binding))
    if len(candidates) != 1:
        return failures + [_failure("ERR_STSF_PRG_TRACEABILITY_UNVERIFIED", "Expected exactly one bound primary PRG function inventory", "/source_system/prg")]
    path, constants, binding = candidates[0]
    paths = binding.get("program_source_paths")
    records = constants.get("PRG_FUNCTION_RECORDS")
    if (not isinstance(paths, list) or not paths or not all(_source_path_safe(p) for p in paths)
            or len(set(paths)) != len(paths) or kernel not in paths or path not in paths or not isinstance(records, list)):
        return failures + [_failure("ERR_STSF_PRG_TRACEABILITY_UNVERIFIED", "Malformed or incomplete PRG source/function inventory", "/source_system/prg")]
    required_sources = {kernel} | {p for p,e in inventory.items() if e.get("file_role") == "prg_source"}
    for candidate, entry in inventory.items():
        if entry.get("file_role") == "cmp_component" and candidate in contents:
            try:
                if _defined_function_inventory(contents[candidate]):required_sources.add(candidate)
            except (UnicodeError, SyntaxError, ValueError, RecursionError):
                pass
    if not required_sources <= set(paths):
        failures.append(_failure("ERR_STSF_PRG_TRACEABILITY_UNVERIFIED", "Declared program sources omit implemented inventory members: " + repr(sorted(required_sources-set(paths))), "/source_system/prg"))
    expected = {}
    for program in paths:
        if program not in contents:
            failures.append(_failure("ERR_STSF_PRG_SOURCE_BINDING", "Unbound program source: " + program, "/source_system/prg"))
            continue
        try:
            for qualified, body_hash in _defined_function_inventory(contents[program]).items():
                expected[program + "::" + qualified] = (program, qualified, body_hash)
        except (UnicodeError, SyntaxError, ValueError, RecursionError):
            failures.append(_failure("ERR_STSF_PRG_SOURCE_BINDING", "Invalid program source: " + program, "/source_system/prg"))
    actual = {}
    required = {"function_id", "source_path", "qualified_name", "body_ast_sha256", "prg_binding_ref", "authority_ref", "purpose", "input_description", "output_description", "side_effect_class", "deterministic_state", "failure_states", "validation_ref"}
    for record in records:
        if (not isinstance(record, dict) or not required <= set(record)
                or not all(isinstance(record.get(k), str) and bool(record[k]) for k in required - {"failure_states"})
                or not isinstance(record.get("failure_states"), list) or not record["failure_states"]
                or not all(isinstance(x, str) and x for x in record["failure_states"])):
            failures.append(_failure("ERR_STSF_PRG_TRACEABILITY_UNVERIFIED", "Malformed per-function contract", "/source_system/prg"))
            continue
        if record["prg_binding_ref"] != Path(path).stem or record["validation_ref"] not in CANONICAL_VALIDATION_RULE_SPECS:
            failures.append(_failure("ERR_STSF_PRG_TRACEABILITY_UNVERIFIED", "Wrong PRG or validation binding for " + record["function_id"], "/source_system/prg"))
        key = record["function_id"]
        if key in actual:
            failures.append(_failure("ERR_STSF_PRG_TRACEABILITY_UNVERIFIED", "Duplicate function contract: " + key, "/source_system/prg"))
        actual[key] = record
        authority, separator, section = record["authority_ref"].partition("#")
        raw = contents.get(authority)
        authority_role = inventory.get(authority, {}).get("file_role")
        valid_reason = authority == primary and separator and section and authority_role == "std_authority" and raw is not None
        if valid_reason:
            try:
                text = raw.decode("utf-8", errors="strict")
                valid_reason = bool(re.search(r"(?m)^#{1,3} " + re.escape(section) + r"(?:\.?\s)", text))
            except UnicodeError:
                valid_reason = False
        if not valid_reason:
            failures.append(_failure("ERR_STSF_PRG_TRACEABILITY_UNVERIFIED", "Unresolved STD reason for " + key, "/source_system/prg"))
    if set(actual) != set(expected):
        failures.append(_failure("ERR_STSF_PRG_TRACEABILITY_UNVERIFIED", "Function inventory mismatch; missing=" + repr(sorted(set(expected)-set(actual))) + "; extra=" + repr(sorted(set(actual)-set(expected))), "/source_system/prg"))
    for key in set(expected) & set(actual):
        program, qualified, body_hash = expected[key]
        record = actual[key]
        if (record["source_path"], record["qualified_name"], record["body_ast_sha256"]) != (program, qualified, body_hash):
            failures.append(_failure("ERR_STSF_PRG_TRACEABILITY_UNVERIFIED", "Function source binding mismatch: " + key, "/source_system/prg"))
    return failures


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _manifest_entries(path: Path, prefix: str) -> tuple[dict[str, str], list[str]]:
    entries: dict[str, str] = {}
    errors: list[str] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except Exception:
        return {}, [f"{prefix}_UNREADABLE"]
    for number, line in enumerate(lines, 1):
        if "  " not in line:
            errors.append(f"{prefix}_LINE_FORMAT:{number}")
            continue
        digest, rel = line.split("  ", 1)
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            errors.append(f"{prefix}_DIGEST_FORMAT:{number}")
            continue
        if not rel or rel.startswith("/") or any(part in ("", ".", "..") for part in rel.split("/")):
            errors.append(f"{prefix}_PATH_FORMAT:{number}")
            continue
        if rel in entries:
            errors.append(f"{prefix}_DUPLICATE:{rel}")
            continue
        entries[rel] = digest
    return entries, errors


def _regular_file_set(root: Path, excluded: Path) -> tuple[set[str], list[str]]:
    files: set[str] = set()
    errors: list[str] = []
    for path in root.rglob("*"):
        if "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        if path.is_symlink():
            errors.append(f"MANIFEST_SYMLINK_FORBIDDEN:{path.relative_to(root)}")
            continue
        if path.is_file() and path != excluded:
            files.add(path.relative_to(root).as_posix())
    return files, errors


def _verify_registered_tool_manifests(root: Path, root_entries: dict[str, str]) -> list[str]:
    errors: list[str] = []
    registry_path = root / "registry/TOOLS_REGISTRY.json"
    try:
        registry = json.loads(registry_path.read_text(encoding="utf-8"))
    except Exception:
        return ["NESTED_MANIFEST_REGISTRY_INVALID"]
    tools = registry.get("tools")
    if not isinstance(tools, dict):
        return ["NESTED_MANIFEST_REGISTRY_INVALID"]
    registered: set[str] = set()
    for tool_id, record in sorted(tools.items()):
        if not isinstance(record, dict):
            errors.append(f"NESTED_MANIFEST_TOOL_RECORD_INVALID:{tool_id}")
            continue
        tool_root_rel = record.get("root")
        manifest_rel = record.get("manifest")
        if not isinstance(tool_root_rel, str) or not isinstance(manifest_rel, str):
            errors.append(f"NESTED_MANIFEST_TOOL_RECORD_INVALID:{tool_id}")
            continue
        if any(not value or value.startswith("/") or any(part in ("", ".", "..") for part in value.split("/")) for value in (tool_root_rel, manifest_rel)):
            errors.append(f"NESTED_MANIFEST_PATH_INVALID:{tool_id}")
            continue
        tool_root = root / tool_root_rel
        manifest_path = root / manifest_rel
        try:
            manifest_path.relative_to(tool_root)
        except ValueError:
            errors.append(f"NESTED_MANIFEST_OUTSIDE_TOOL_ROOT:{tool_id}")
            continue
        registered.add(manifest_rel)
        if manifest_rel not in root_entries:
            errors.append(f"NESTED_MANIFEST_NOT_ROOT_PROTECTED:{tool_id}")
        if manifest_path.is_symlink() or not manifest_path.is_file():
            errors.append(f"NESTED_MANIFEST_MISSING:{tool_id}")
            continue
        nested_entries, nested_errors = _manifest_entries(manifest_path, f"NESTED_MANIFEST_{tool_id}")
        errors.extend(nested_errors)
        nested_actual, nested_file_errors = _regular_file_set(tool_root, manifest_path)
        errors.extend(f"NESTED_{tool_id}:{item}" for item in nested_file_errors)
        if set(nested_entries) != nested_actual:
            errors.append(f"NESTED_MANIFEST_COVERAGE_MISMATCH:{tool_id}")
        for rel, digest in nested_entries.items():
            target = tool_root / rel
            if target.is_symlink() or not target.is_file() or _sha256(target) != digest:
                errors.append(f"NESTED_MANIFEST_HASH_FAILURE:{tool_id}:{rel}")
    discovered = {
        path.relative_to(root).as_posix()
        for path in root.rglob("MANIFEST.sha256")
        if path != root / "MANIFEST.sha256" and path.is_file() and not path.is_symlink()
    }
    for rel in sorted(discovered - registered):
        errors.append(f"NESTED_MANIFEST_UNREGISTERED:{rel}")
    for rel in sorted(registered - discovered):
        errors.append(f"NESTED_MANIFEST_REGISTERED_MISSING:{rel}")
    return errors


def _release_identity_errors(root: Path, manifest: dict[str, object]) -> list[str]:
    """Check this release's identity separately from content integrity."""
    errors: list[str] = []
    if manifest.get("package") != PACKAGE or manifest.get("version") != PACKAGE_VERSION:
        errors.append("MANIFEST_IDENTITY_MISMATCH")
    if root.name != PACKAGE:
        errors.append("ROOT_IDENTITY_MISMATCH")
    try:
        binding = json.loads((root / "SOURCE_SYSTEM_BINDING.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        return errors + ["SOURCE_BINDING_IDENTITY_UNREADABLE"]
    if not isinstance(binding, dict):
        return errors + ["SOURCE_BINDING_IDENTITY_INVALID"]
    if binding.get("system_root_name") != PACKAGE:
        errors.append("SOURCE_BINDING_IDENTITY_MISMATCH")
    if binding.get("target_stsf_version") != STSF_TARGET_VERSION:
        errors.append("SOURCE_BINDING_TARGET_MISMATCH")
    if binding.get("parent_standard_path") != PRIMARY_STANDARD_REL:
        errors.append("SOURCE_BINDING_PARENT_MISMATCH")
    if binding.get("runnable_entrypoint") != "stsf.py":
        errors.append("SOURCE_BINDING_KERNEL_MISMATCH")
    try:
        metadata = (root / PRIMARY_STANDARD_REL).read_text(encoding="utf-8").split("# 2. PURPOSE_SCOPE", 1)[0]
        for key, expected in (("IDENTIFIER", "STD-STSF-001"),
                              ("VERSION", STSF_TARGET_VERSION),
                              ("COMPATIBILITY", "STSF==" + STSF_TARGET_VERSION)):
            values = [line[len(key) + 3:-1] for line in metadata.splitlines()
                      if line.startswith(key + ': "') and line.endswith('"')]
            if values != [expected]:
                errors.append("PRIMARY_STD_IDENTITY_MISMATCH:" + key)
    except (OSError, UnicodeError):
        errors.append("PRIMARY_STD_IDENTITY_UNREADABLE")
    try:
        registry = json.loads((root / "registry/PARENT_STANDARD_REGISTRY.json").read_text(encoding="utf-8"))
        if not isinstance(registry, dict) or registry.get("package") != PACKAGE:
            errors.append("PARENT_REGISTRY_IDENTITY_MISMATCH")
        elif registry.get("families", {}).get("STSF", {}).get("STD") != PRIMARY_STANDARD_REL:
            errors.append("PARENT_REGISTRY_STD_MISMATCH")
    except (OSError, UnicodeError, ValueError, AttributeError):
        errors.append("PARENT_REGISTRY_IDENTITY_INVALID")
    try:
        profile = json.loads((root / PROFILE_REL).read_text(encoding="utf-8"))
        if not isinstance(profile, dict) or profile.get("package") != PACKAGE or profile.get("version") != PROFILE_VERSION:
            errors.append("PROFILE_IDENTITY_MISMATCH")
        elif profile.get("target_stsf_version") != STSF_TARGET_VERSION:
            errors.append("PROFILE_TARGET_MISMATCH")
    except (OSError, UnicodeError, ValueError):
        errors.append("PROFILE_IDENTITY_INVALID")
    try:
        tools = json.loads((root / "registry/TOOLS_REGISTRY.json").read_text(encoding="utf-8"))
        if not isinstance(tools, dict) or tools.get("package_version") != PACKAGE:
            errors.append("TOOLS_REGISTRY_IDENTITY_MISMATCH")
    except (OSError, UnicodeError, ValueError):
        errors.append("TOOLS_REGISTRY_IDENTITY_INVALID")
    return errors


def _verify_manifest(root: Path) -> list[str]:
    checksum_path = root / "MANIFEST.sha256"
    if checksum_path.is_symlink() or not checksum_path.is_file():
        return ["MANIFEST_MISSING"]
    entries, errors = _manifest_entries(checksum_path, "MANIFEST")
    actual, file_errors = _regular_file_set(root, checksum_path)
    errors.extend(file_errors)
    if set(entries) != actual:
        errors.append("MANIFEST_COVERAGE_MISMATCH")
    for rel, digest in entries.items():
        path = root / rel
        if path.is_symlink() or not path.is_file() or _sha256(path) != digest:
            errors.append(f"MANIFEST_HASH_FAILURE:{rel}")
    if errors:
        return errors
    try:
        manifest = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    except Exception:
        return ["MANIFEST_JSON_INVALID"]
    if not isinstance(manifest, dict):
        return ["MANIFEST_JSON_INVALID"]
    files = manifest.get("files")
    if not isinstance(files, list) or not all(isinstance(item, str) for item in files) or len(files) != len(set(files)):
        return ["MANIFEST_JSON_FILES_INVALID"]
    expected = actual - {"MANIFEST.json"}
    if set(files) != expected:
        errors.append("MANIFEST_JSON_COVERAGE_MISMATCH")
    errors.extend(_release_identity_errors(root, manifest))
    if not errors:
        errors.extend(_verify_registered_tool_manifests(root, entries))
    return errors

def _constants_and_functions(path: Path) -> tuple[dict[str, object], set[str], list[str]]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        compile(tree, str(path), "exec")
    except Exception as exc:
        return {}, set(), [str(exc)]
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
    return constants, functions, []


def _run_gate(name: str, command: list[str], timeout: int = 60) -> tuple[dict[str, object], list[dict[str, object]]]:
    try:
        result = subprocess.run(command, cwd=ROOT, env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}, capture_output=True, text=True, timeout=timeout, check=False)
        gate = {
            "gate": name,
            "status": "PASS" if result.returncode == 0 else "FAIL",
            "returncode": result.returncode,
            "command": command,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }
        errors = [] if result.returncode == 0 else [{"code": f"{name}_FAILED", "detail": result.stdout + result.stderr}]
        return gate, errors
    except subprocess.TimeoutExpired:
        return {"gate": name, "status": "FAIL", "command": command, "error": "TIMEOUT"}, [{"code": f"{name}_TIMEOUT"}]


def validate() -> int:
    started = time.monotonic()
    manifest_errors = _verify_manifest(ROOT)
    if manifest_errors:
        result = {
            "package": PACKAGE,
            "operation": "stsf.validate",
            "status": "FAIL",
            "execution_blocked": True,
            "gates": [{"gate": "MANIFEST_VALIDATION", "status": "FAIL"}],
            "errors": [{"code": error} for error in manifest_errors],
            "cti_status": "CTI_EXTERNAL_UNAVAILABLE",
        }
        print(json.dumps(result, indent=2))
        return 1

    errors: list[dict[str, object]] = []
    gates: list[dict[str, object]] = [{"gate": "MANIFEST_VALIDATION", "status": "PASS", "execution_blocked": False}]
    profile = json.loads(PROFILE.read_text(encoding="utf-8"))

    root_errors: list[str] = []
    for rel in profile["required_directories"]:
        if not (ROOT / rel).is_dir():
            root_errors.append(f"missing directory: {rel}")
    for rel in profile["required_entrypoints"] + profile["required_registries"] + [profile["cmp_adapter"]]:
        if not (ROOT / rel).is_file():
            root_errors.append(f"missing file: {rel}")
    gates.append({"gate": "ROOT_SAFETY", "status": "PASS" if not root_errors else "FAIL", "errors": root_errors})
    errors.extend({"code": "ROOT_SAFETY_FAILURE", "detail": item} for item in root_errors)

    registry_errors: list[str] = []
    try:
        registry = json.loads((ROOT / "registry/PARENT_STANDARD_REGISTRY.json").read_text(encoding="utf-8"))
        if registry.get("package") != PACKAGE:
            registry_errors.append("package mismatch")
        if registry.get("authority_layer_order") != ["STD", "PRG", "SPL"]:
            registry_errors.append("authority layer order mismatch")
        if registry.get("execution_surface_order") != ["STD", "PRG", "SPL", "CMP"]:
            registry_errors.append("execution surface order mismatch")
        if list(registry.get("families", {})) != ["STSF", "PRG", "SPL", "CMP"]:
            registry_errors.append("family order mismatch")
        for family, record in registry.get("families", {}).items():
            if set(record) != {"STD", "PRG", "SPL", "ENTRYPOINT", "ADAPTER"}:
                registry_errors.append(f"{family}: record shape")
            for key, value in record.items():
                if value is not None and not (ROOT / value).is_file():
                    registry_errors.append(f"{family}: missing {key} {value}")
            parent = ROOT / record["STD"]
            if parent.is_file():
                identity = re.fullmatch(r"(STD-.+)_v([0-9]+\.[0-9]+\.[0-9]+)(?:_.+)?", parent.stem)
                metadata = _parse_document_state(parent.read_text(encoding="utf-8"))["validated_metadata"]
                if identity is None or metadata.get("IDENTIFIER") != identity[1] or metadata.get("VERSION") != identity[2]:
                    registry_errors.append(f"{family}: parent STD identifier or version mismatch: {record['STD']}")
        for forbidden in ("ACTIVE_ARTIFACTS.json", "AUTHORITY_REGISTRY.json", "FAMILY_REGISTRY.json", "LAYER_REGISTRY.json"):
            if (ROOT / "registry" / forbidden).exists():
                registry_errors.append(f"forbidden registry: {forbidden}")
    except Exception as exc:
        registry = {"families": {}}
        registry_errors.append(str(exc))
    gates.append({"gate": "PARENT_REGISTRY_VALIDATION", "status": "PASS" if not registry_errors else "FAIL", "errors": registry_errors})
    errors.extend({"code": "PARENT_REGISTRY_INVALID", "detail": item} for item in registry_errors)

    prg_results: list[dict[str, object]] = []
    required = {
        "STSF": ("identify", "describe", "trace", "validate", "report"),
        "PRG": ("identify", "validate_definition", "validate_binding", "resolve_spl", "execute", "report"),
        "SPL": ("parse_binding", "validate_binding", "resolve_runtime", "resolve_entrypoint", "execute_binding", "normalize_result"),
        "CMP": ("cmp",),
    }
    for family, record in registry.get("families", {}).items():
        path = ROOT / record["PRG"]
        constants, functions, item_errors = _constants_and_functions(path)
        expected_identifier = path.stem.split("_v", 1)[0]
        expected_version = path.stem.split("_v", 1)[1]
        if constants.get("IDENTIFIER", constants.get("PROGRAM_ID")) != expected_identifier:
            item_errors.append("identifier mismatch")
        if constants.get("VERSION", constants.get("PROGRAM_VERSION")) != expected_version:
            item_errors.append("version mismatch")
        if constants.get("IMPLEMENTS_STD") != Path(record["STD"]).stem.split("_reconstructed",1)[0]:
            item_errors.append("parent mismatch")
        if constants.get("USES_SPL") != Path(record["SPL"]).stem:
            item_errors.append("SPL mismatch")
        if tuple(constants.get("REQUIRED_OPERATIONS", ())) != required[family]:
            item_errors.append("operation contract mismatch")
        if family == "CMP" and constants.get("__all__") != ["cmp"]:
            item_errors.append("CMP public export mismatch")
        for operation in required[family]:
            if operation not in functions and not (family == "CMP" and operation == "cmp"):
                item_errors.append(f"missing operation: {operation}")
        passed = not item_errors
        prg_results.append({"family": family, "status": "PASS" if passed else "FAIL", "errors": item_errors})
        errors.extend({"code": "PRG_INVALID", "artifact": record["PRG"], "detail": item} for item in item_errors)
    gates.append({"gate": "PRG_STATIC_VALIDATION", "status": "PASS" if all(item["status"] == "PASS" for item in prg_results) else "FAIL", "results": prg_results})

    commands = [
        ("NATIVE_SELF_TEST", [str(ROOT / "stsf.py"), "self-test"], 180),
        ("SOURCE_SYSTEM_VALIDATION", [str(ROOT / "stsf.py"), "validate-source-system", str(ROOT)], 180),
        ("STD_VALIDATION", [str(ROOT / "std.py"), "validate"], 90),
        ("PRG_VALIDATION", [str(ROOT / "prg.py"), "validate"], 60),
        ("SPL_VALIDATION", [str(ROOT / "spl.py"), "validate"], 120),
        ("CMP_RUNTIME_TESTS", [str(ROOT / "cmp/tests/test_cmp_cli.py")], 60),
        ("CURRENT_CONFORMANCE_AND_SECURITY", [str(ROOT / "validation/test_current_contract_v0.1.4.py")], 240),
        ("SPL_UNIT_TESTS", [str(ROOT / "spl/tests/test_compiler_runtime.py")], 60),
    ]
    commands.append(('TEST_EIGHTEENTH_DEFECT', [str(ROOT / 'validation/test_eighteenth_defect_v0.1.6.py')], 60))
    commands.append(('TEST_FIFTEENTH_DEFECT', [str(ROOT / 'validation/test_fifteenth_defect_v0.1.3.py')], 60))
    commands.append(('TEST_FOURTEENTH_DEFECT', [str(ROOT / 'validation/test_fourteenth_defect_v0.1.3.py')], 60))
    commands.append(('TEST_SEVENTEENTH_DEFECT', [str(ROOT / 'validation/test_seventeenth_defect_v0.1.4.py')], 60))
    commands.append(('TEST_SIXTEENTH_DEFECT', [str(ROOT / 'validation/test_sixteenth_defect_v0.1.4.py')], 60))
    commands.append(('TEST_TWELFTH_DEFECT', [str(ROOT / 'validation/test_twelfth_defect_v0.1.2.py')], 60))
    for name, command, timeout in commands:
        gate, gate_errors = _run_gate(name, command, timeout)
        gates.append(gate)
        errors.extend(gate_errors)

    surface_errors = []
    try:
        canonical = run_canonical(str(ROOT / PRIMARY_STANDARD_REL))
        identifiers = [r["artifact_id"] for r in canonical["canonical_ast_json"]["records"]["artifacts"] if r.get("required")]
        generated = generate_current_state_artifacts(canonical["canonical_ast_json"], identifiers, canonical["canonical_hash"])
        if generated["defects"] or len(generated["generated_artifacts"]) != 6:
            surface_errors.append("Integral surface generation failed")
        for item in generated["generated_artifacts"]:
            if (ROOT/item["path"]).read_bytes() != base64.b64decode(item["content_base64"], validate=True):
                surface_errors.append("Integral surface differs: " + item["path"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        surface_errors.append(type(error).__name__ + ": " + str(error))
    gates.append({"gate":"INTEGRAL_SURFACES", "status":"PASS" if not surface_errors else "FAIL", "errors":surface_errors})
    errors.extend({"code":"INTEGRAL_SURFACE_FAILURE","detail":x} for x in surface_errors)

    forbidden: list[str] = []
    for pattern in ("std/STD-COMPUTE-001_*", "prg/PRG-COMPUTE-001_*", "spl/SPL-COMPUTE-PYTHON-001_*", "cmp/compute"):
        forbidden.extend(str(path.relative_to(ROOT)) for path in ROOT.glob(pattern))
    gates.append({"gate": "NORMALIZATION", "status": "PASS" if not forbidden else "FAIL", "artifacts": forbidden})
    if forbidden:
        errors.append({"code": "OBSOLETE_ACTIVE_SURFACE", "artifacts": forbidden})

    residue = [str(path.relative_to(ROOT)) for path in ROOT.rglob("*") if path.name == "__pycache__" or path.suffix == ".pyc"]
    gates.append({"gate": "RESIDUE", "status": "PASS" if not residue else "FAIL", "artifacts": residue})
    if residue:
        errors.append({"code": "RUNTIME_RESIDUE", "artifacts": residue})

    result = {
        "package": PACKAGE,
        "operation": "stsf.validate",
        "status": "PASS" if not errors else "FAIL",
        "duration_seconds": round(time.monotonic() - started, 3),
        "gates": gates,
        "errors": errors,
        "cti_status": "CTI_EXTERNAL_UNAVAILABLE",
    }
    print(json.dumps(result, indent=2))
    return 0 if not errors else 1


def main(argv: list[str] | None = None) -> int:
    argv = argv or sys.argv[1:]
    if not argv or argv[0] == "describe":
        print(PACKAGE + ": authority layers STD -> PRG -> SPL; CMP is a governed non-authority execution surface.")
        print("Document/source-system evaluator: " + DOCUMENT_ENGINE_PROVENANCE + "; current reconstruction.")
        return 0
    if argv[0] == "self-test":
        return _self_test_command()
    if argv[0] == "validate-source-system":
        return _source_system_command(argv)
    if argv[0] in ("validate-document", "canonical"):
        return _document_command(argv)
    if argv[0] == "validate":
        return validate()
    if argv[0] in ("--help", "-h"):
        print("Usage: ./stsf.py [describe|validate|validate-document DOCUMENT|canonical DOCUMENT|validate-source-system [ROOT|--input-json PATH_OR_DASH]|self-test]")
        return 0
    print("Usage: ./stsf.py [describe|self-test|validate|validate-document DOCUMENT [options]|canonical DOCUMENT [options]|validate-source-system [ROOT|--input-json PATH_OR_DASH]]")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
