#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations

import sys

if not sys.flags.isolated:
    sys.stderr.write("ERR_STSF_PYTHON_ISOLATION: execute this package entrypoint directly; do not invoke it through python3.\n")
    raise SystemExit(78)
sys.dont_write_bytecode = True

import argparse
import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

TOOL_VERSION = "7.8.23-validate-0.1.25"
STSF_VERSION = "7.8.23"
TARGET_COMPATIBILITY = f"STSF=={STSF_VERSION}"
__version__ = TOOL_VERSION
_PARSED_DOCUMENT_SOURCE_CACHE: Dict[str, str] = {}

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
    "CANONICAL_REPOSITORY_LAYOUT",
    "CANONICAL_CURRENT_STATE_ARTIFACTS",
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
PROFILE_ENUM = {"STSF_BASE_PROFILE", "STSF_CODEBASE_PROFILE", "STSF_SELF_CONTAINED_SOURCE_SYSTEM_PROFILE"}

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
                expected="PROFILE_CLAIMS items are STSF_BASE_PROFILE, STSF_CODEBASE_PROFILE, and/or STSF_SELF_CONTAINED_SOURCE_SYSTEM_PROFILE.",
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
            validated[array_key] = []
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
            "path_pattern": re.compile(r"^(?!/)(?!\./)(?!.*(?:^|/)\.{1,2}(?:/|$))[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+$"),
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

    if metadata.get("IDENTIFIER") == "STD-STSF-004":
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
    if set(parsed_document.keys()) != {"metadata", "section_inventory", "extracted_records", "structural_acceptance_status", "defects"}:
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
    parse_state = _parse_document_state(document_text)
    parse_output = parse_state["parse_output"]
    _PARSED_DOCUMENT_SOURCE_CACHE[canonical_json(parse_output)] = parse_state["normalized_text"]
    return parse_output


def canonicalize_document(
    parsed_document: Dict[str, Any],
    structural_acceptance_status: str = "STRUCTURALLY_ACCEPTED",
    canonical_evidence_mode: str = "standard",
    *,
    document_text: Optional[str] = None,
) -> Dict[str, Any]:
    parsed_document = _require_mapping(parsed_document, parameter_name="parsed_document")
    structural_acceptance_status = _require_version_string(structural_acceptance_status, parameter_name="structural_acceptance_status")
    canonical_evidence_mode = _require_version_string(canonical_evidence_mode, parameter_name="canonical_evidence_mode")
    if canonical_evidence_mode not in {"standard", "audit"}:
        raise ValueError("canonical_evidence_mode must be standard or audit")
    if document_text is not None:
        document_text = _require_document_text(document_text)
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
    if document_text is None:
        document_text = _PARSED_DOCUMENT_SOURCE_CACHE.get(canonical_json(parsed_document))
        if document_text is None:
            return {
                "defects": [
                    build_defect(
                        rule_id="VAL-STSF-006",
                        location="/ast",
                        message="Intrinsic canonicalization requires parsed input produced by parse_document in this process when source text is not supplied.",
                        expected="Call canonicalize_document(parse_document(document_bytes_base64), structural_acceptance_status) or supply document_text for deterministic body reconstruction.",
                        observed="parsed_document has no source-text cache entry.",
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
    enforce_record_placement = validated_metadata.get("IDENTIFIER") == "STD-STSF-004"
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
    if identifier == "STD-STSF-004":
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

    enforce_record_placement = validated_metadata.get("IDENTIFIER") == "STD-STSF-004"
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

    if validated_metadata.get("IDENTIFIER") == "STD-STSF-004":
        if validated_metadata.get("VERSION") != STSF_VERSION or validated_metadata.get("COMPATIBILITY") != TARGET_COMPATIBILITY:
            ctx.add_defect(
                rule_id="VAL-STSF-014", location="/metadata/IDENTIFIER",
                message="The governing standard does not use exact self-hosting identity/version metadata.",
                expected=f"IDENTIFIER=STD-STSF-004, VERSION={STSF_VERSION}, COMPATIBILITY={TARGET_COMPATIBILITY}.",
                observed=f"IDENTIFIER={validated_metadata.get('IDENTIFIER')}, VERSION={validated_metadata.get('VERSION')}, COMPATIBILITY={validated_metadata.get('COMPATIBILITY')}",
                remediation_class="VERSIONING", auto_fix_allowed=False,
            )

    version_status = classify_version_status(validated_metadata, target_stsf_version, archival_mode)
    hash_computation_status = "NOT_ATTEMPTED"
    canonical_hash: Optional[str] = None
    canonical_ast_digest: Optional[str] = None
    canonical_byte_sequence_hex: Optional[str] = None

    if structural_acceptance_status == "STRUCTURALLY_ACCEPTED":
        canonical_attempt = canonicalize_document(parse_output, structural_acceptance_status=structural_acceptance_status, canonical_evidence_mode="audit" if validation_output_mode == "audit" else "standard", document_text=document_text)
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
    if validated_metadata.get("IDENTIFIER") == "STD-STSF-004":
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



# ---- STD-VALIDATE-001 v0.1.5 STSF-aligned validation-core wrapper ----
import os, sys, tarfile, zipfile, shutil, tempfile
from pathlib import Path as _Path
from typing import Any as _Any, Dict as _Dict, List as _List

VALIDATE_PACKAGE_VERSION = "0.1.5"
PARENT_STANDARD_PATH = "std/STD-VALIDATE-001_v0.1.5.txt"
RUNNABLE_ENTRYPOINT = "prg/PRG-VALIDATE-001_v0.1.25.py"
SPL_LANGUAGE_PATH = "spl/SPL-VALIDATE-001_v0.1.5.txt"
VALIDATE_SURFACES = ["validate", "canonical", "manifest", "self-test", "task-json", "validate-source-system"]
OUT_OF_SCOPE_SURFACES = {"repair", "manager", "mgr", "daemon", "socket", "diagnostic", "artifact", "artifacts", "package", "certify", "safe-python", "decode", "semantic", "math"}
MANIFEST_NAME = "MANIFEST.sha256"
DEFAULT_MANIFEST_REL_PATH = "manifest/MANIFEST.sha256"
MAX_SCAN_FILES_VALIDATE = 4096
MAX_FILE_BYTES_VALIDATE = 64 * 1024 * 1024

SOURCE_SYSTEM_BINDING_NAME = "SOURCE_SYSTEM_BINDING.json"
SOURCE_SYSTEM_BINDING_SCHEMA_ID = "STSF_SOURCE_SYSTEM_BINDING_DESCRIPTOR"
SOURCE_SYSTEM_BINDING_SCHEMA_VERSION = "1.0.0"
SOURCE_SYSTEM_BINDING_REQUIRED_FIELDS = {
    "schema_id", "schema_version", "system_root_name", "target_stsf_version",
    "runnable_entrypoint", "human_access_document", "std_container", "prg_container",
    "spl_container", "parent_standard_path", "prg_source_path", "spl_language_path",
    "materialized_integral_surface_paths", "allowed_top_level_entries",
}

EXIT_CODES = {
    "PASS": 0,
    "GENERAL_FAILURE": 1,
    "DOCUMENT_VALIDATION_FAILURE": 2,
    "SOURCE_SYSTEM_VALIDATION_FAILURE": 3,
    "MANIFEST_FAILURE": 4,
    "TASK_JSON_FAILURE": 5,
    "EXCLUDED_SURFACE": 6,
    "ARGUMENT_ERROR": 7,
    "RUNTIME_SELF_TEST_FAILURE": 8,
    "INTERNAL_ERROR": 9,
}


def _json_emit(obj: _Any, exit_code: int | None = None) -> int:
    print(json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    if exit_code is not None:
        return exit_code
    if isinstance(obj, dict) and obj.get("ok") is False:
        return 1
    return 0


def _sha256_file(path: _Path, limit: int = MAX_FILE_BYTES_VALIDATE) -> str:
    h = hashlib.sha256(); total = 0
    with path.open("rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            total += len(b)
            if total > limit:
                raise ValueError("file exceeds bounded hash limit")
            h.update(b)
    return h.hexdigest()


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


def run_validate(document: str, mode: str = "standard", target_stsf_version: str = STSF_VERSION, archival_mode: bool = False) -> _Dict[str, _Any]:
    document_bytes_base64 = _encode_document_bytes_base64(_Path(document).read_bytes())
    return validate_document(
        document_bytes_base64, target_stsf_version=target_stsf_version, archival_mode=archival_mode,
        validation_output_mode=mode,
    )


def run_canonical(document: str, emit_ast: str | None = None, canonical_evidence_mode: str = "standard") -> _Dict[str, _Any]:
    document_bytes = _Path(document).read_bytes()
    document_bytes_base64 = _encode_document_bytes_base64(document_bytes)
    parsed = parse_document(document_bytes_base64)
    document_text = document_bytes.decode("utf-8", errors="strict")
    out = canonicalize_document(parsed, parsed.get("structural_acceptance_status", "STRUCTURALLY_REJECTED"), canonical_evidence_mode=canonical_evidence_mode, document_text=document_text)
    if "canonical_hash" not in out:
        raise ValueError("document is not eligible for canonicalization")
    if emit_ast:
        p = _Path(emit_ast)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(canonical_json(out["canonical_ast_json"]), encoding="utf-8")
        result = {
            "canonical_ast_path": str(p),
            "canonical_ast_digest": out["canonical_ast_digest"],
            "canonical_hash": out["canonical_hash"],
        }
        if canonical_evidence_mode == "audit":
            result["canonical_byte_sequence_hex"] = out["canonical_byte_sequence_hex"]
        return result
    return out


def run_manifest_build(root: str, output: str | None = None, max_files: int = MAX_SCAN_FILES_VALIDATE) -> _Dict[str, _Any]:
    rootp = _Path(root).resolve(strict=False)
    outp = _Path(output).resolve(strict=False) if output else rootp / DEFAULT_MANIFEST_REL_PATH
    manifest_rel = _manifest_relative_path(rootp, outp)
    rows = _manifest_rows(rootp, manifest_rel_path=manifest_rel, max_files=max_files)
    outp.parent.mkdir(parents=True, exist_ok=True)
    outp.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return {"ok": True, "action": "manifest_build", "entries": len(rows), "manifest": str(outp), "policy": "regular-files-only; exact-manifest-self-excluded; nested-manifests-included; pycache-excluded; bounded-scan", "max_files": max_files}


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


def _format_entry_path(path: _Path) -> str:
    return path.name + ("/" if path.is_dir() else "")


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


def load_source_system_binding(rootp: _Path) -> tuple[_Dict[str, _Any] | None, _List[_Dict[str, _Any]]]:
    failures: _List[_Dict[str, _Any]] = []
    path = rootp / SOURCE_SYSTEM_BINDING_NAME
    if path.is_symlink() or not path.is_file():
        return None, [_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_MISSING", f"missing regular non-symlink {SOURCE_SYSTEM_BINDING_NAME}")]
    try:
        raw = path.read_bytes()
        if not raw or len(raw) > MAX_FILE_BYTES_VALIDATE:
            raise ValueError("descriptor size is outside bounded limits")
        text = raw.decode("utf-8", errors="strict")
        binding = json.loads(text)
    except Exception as exc:
        return None, [_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_INVALID", f"binding descriptor decode failed: {type(exc).__name__}: {exc}")]
    if not isinstance(binding, dict):
        return None, [_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_TYPE", "binding descriptor must be an object")]
    missing = sorted(SOURCE_SYSTEM_BINDING_REQUIRED_FIELDS - set(binding))
    extra = sorted(set(binding) - SOURCE_SYSTEM_BINDING_REQUIRED_FIELDS)
    if missing:
        failures.append(_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_REQUIRED", f"missing descriptor fields: {missing}"))
    if extra:
        failures.append(_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_CLOSED", f"undeclared descriptor fields: {extra}"))
    if binding.get("schema_id") != SOURCE_SYSTEM_BINDING_SCHEMA_ID or binding.get("schema_version") != SOURCE_SYSTEM_BINDING_SCHEMA_VERSION:
        failures.append(_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_IDENTITY", "descriptor schema identity/version mismatch"))
    if binding.get("system_root_name") != rootp.name:
        failures.append(_binding_defect("ERR_STSF_SOURCE_ROOT_NAME", f"descriptor root {binding.get('system_root_name')!r} does not equal actual root {rootp.name!r}"))
    if binding.get("target_stsf_version") != STSF_VERSION:
        failures.append(_binding_defect("ERR_STSF_SOURCE_TARGET_VERSION", f"target_stsf_version must equal {STSF_VERSION}"))
    for field in ("runnable_entrypoint", "human_access_document", "parent_standard_path", "prg_source_path", "spl_language_path"):
        if not _source_path_safe(binding.get(field)):
            failures.append(_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_PATH", f"{field} must be a normalized relative path"))
    for field, expected in (("std_container","std"),("prg_container","prg"),("spl_container","spl")):
        if binding.get(field) != expected:
            failures.append(_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_CONTAINER", f"{field} must equal {expected}"))
    for field in ("materialized_integral_surface_paths", "allowed_top_level_entries"):
        value = binding.get(field)
        if not isinstance(value, list) or not all(isinstance(x, str) and bool(x) for x in value) or len(set(value)) != len(value):
            failures.append(_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_ARRAY", f"{field} must be a unique string array"))
    allowed = binding.get("allowed_top_level_entries")
    if isinstance(allowed, list):
        if SOURCE_SYSTEM_BINDING_NAME not in allowed:
            failures.append(_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_SELF", f"allowed_top_level_entries must include {SOURCE_SYSTEM_BINDING_NAME}"))
        if any("/" in x or x in {".",".."} for x in allowed):
            failures.append(_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_TOP_LEVEL", "allowed_top_level_entries must contain immediate child names only"))
        actual = sorted(child.name for child in rootp.iterdir()) if rootp.is_dir() else []
        expected = sorted(allowed)
        for name in sorted(set(actual) - set(expected)):
            failures.append(_binding_defect("ERR_STSF_SOURCE_ROOT_UNKNOWN_ENTRY", f"unknown top-level entry: {name}", f"/source_system/root/{name}"))
        for name in sorted(set(expected) - set(actual)):
            failures.append(_binding_defect("ERR_STSF_SOURCE_ROOT_REQUIRED_ENTRY", f"declared top-level entry is missing: {name}", f"/source_system/root/{name}"))
    materialized = binding.get("materialized_integral_surface_paths")
    if isinstance(materialized, list):
        for rel in materialized:
            if not _source_path_safe(rel):
                failures.append(_binding_defect("ERR_STSF_SOURCE_BINDING_DESCRIPTOR_PATH", f"invalid materialized path: {rel}"))
    return binding, failures

def _source_path_safe(value: _Any) -> bool:
    return isinstance(value, str) and bool(value) and _rel_path_safe(value)


def _source_text_sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def build_source_system_input(root: str | _Path, binding: _Dict[str, _Any] | None = None) -> _Dict[str, _Any]:
    """Host adapter: capture one filesystem package as a closed logical interface input."""
    rootp = _Path(root).resolve(strict=False)
    if rootp.is_symlink() or not rootp.is_dir():
        raise ValueError("source-system root must be a regular directory and not a symlink")
    if binding is None:
        binding, failures = load_source_system_binding(rootp)
        if binding is None or failures:
            raise ValueError("invalid source-system binding descriptor: " + "; ".join(f.get("message", "") for f in failures))
    inventory: _List[_Dict[str, _Any]] = []
    materialized = set(binding["materialized_integral_surface_paths"])
    for path, rel in _iter_regular_files(rootp, max_files=MAX_SCAN_FILES_VALIDATE, excluded_manifest_rel=None):
        roles: _List[str]
        if rel == binding["prg_source_path"]:
            roles = ["prg_source"]
            if rel == binding["runnable_entrypoint"]:
                roles.insert(0, "operator_entrypoint")
        elif rel == binding["runnable_entrypoint"]:
            roles = ["operator_entrypoint"]
        elif rel == binding["human_access_document"]:
            roles = ["human_access_document"]
        elif rel == binding["parent_standard_path"]:
            roles = ["std_authority"]
        elif rel == binding["spl_language_path"]:
            roles = ["spl_language"]
        elif rel in materialized:
            roles = ["materialized_integral_surface"]
        else:
            roles = ["other"]
        for role in roles:
            entry: _Dict[str, _Any] = {
                "path": rel,
                "file_role": role,
                "hash_algorithm": "SHA-256",
                "hash_value": _sha256_file(path),
            }
            if role == "materialized_integral_surface":
                entry["parent_authority"] = binding["parent_standard_path"]
            inventory.append(entry)
    def read_bound(rel: str) -> str:
        path = rootp / rel
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"bound source path is not a regular non-symlink file: {rel}")
        resolved = path.resolve(strict=True)
        if rootp not in resolved.parents:
            raise ValueError(f"bound source path escapes package root: {rel}")
        return _encode_document_bytes_base64(path.read_bytes())
    return {
        "system_root_name": rootp.name,
        "file_inventory": inventory,
        "runnable_entrypoint": binding["runnable_entrypoint"],
        "human_access_document": binding["human_access_document"],
        "std_container": binding["std_container"],
        "prg_container": binding["prg_container"],
        "spl_container": binding["spl_container"],
        "parent_standard_path": binding["parent_standard_path"],
        "prg_source_path": binding["prg_source_path"],
        "spl_language_path": binding["spl_language_path"],
        "parent_standard_document_bytes_base64": read_bound(binding["parent_standard_path"]),
        "prg_source_bytes_base64": read_bound(binding["prg_source_path"]),
        "spl_language_bytes_base64": read_bound(binding["spl_language_path"]),
        "target_stsf_version": binding["target_stsf_version"],
        "archival_mode": False,
        "materialized_integral_surface_paths": list(binding["materialized_integral_surface_paths"]),
    }

def validate_source_system_input(source_input: _Any, adapter_failures: _List[_Dict[str, _Any]] | None = None, root_label: str | None = None) -> _Dict[str, _Any]:
    """Logical IFACE_VALIDATE_SOURCE_SYSTEM implementation over a closed input object."""
    failures: _List[_Dict[str, _Any]] = list(adapter_failures or [])
    parent_result: _Dict[str, _Any] | None = None
    spl_result: _Dict[str, _Any] | None = None
    required = {
        "system_root_name", "file_inventory", "runnable_entrypoint", "human_access_document",
        "std_container", "prg_container", "spl_container", "parent_standard_path",
        "prg_source_path", "spl_language_path", "parent_standard_document_bytes_base64",
        "prg_source_bytes_base64", "spl_language_bytes_base64", "target_stsf_version", "archival_mode",
    }
    allowed = required | {"materialized_integral_surface_paths"}
    def req(cond: bool, code: str, message: str, path: str | None = None, severity: str = "CRITICAL") -> None:
        if not cond:
            failures.append(_failure(code, message, path, severity))

    if not isinstance(source_input, dict):
        req(False, "ERR_STSF_SOURCE_INPUT_TYPE", "source-system validation input must be an object", "/source_system")
        source_input = {}
    missing = sorted(required - set(source_input))
    extra = sorted(set(source_input) - allowed)
    req(not missing, "ERR_STSF_SOURCE_INPUT_REQUIRED", f"missing required source-system fields: {missing}", "/source_system")
    req(not extra, "ERR_STSF_SOURCE_INPUT_CLOSED", f"undeclared source-system fields: {extra}", "/source_system")
    req(isinstance(source_input.get("system_root_name"), str) and bool(source_input.get("system_root_name")), "ERR_STSF_SOURCE_ROOT_NAME", "system_root_name must be a non-empty string", "/source_system/system_root_name")
    req(source_input.get("std_container") == "std", "ERR_STSF_SOURCE_STD_CONTAINER", "std_container must equal std", "/source_system/std_container")
    req(source_input.get("prg_container") == "prg", "ERR_STSF_SOURCE_PRG_CONTAINER", "prg_container must equal prg", "/source_system/prg_container")
    req(source_input.get("spl_container") == "spl", "ERR_STSF_SOURCE_SPL_CONTAINER", "spl_container must equal spl", "/source_system/spl_container")
    req(source_input.get("target_stsf_version") == STSF_VERSION, "ERR_STSF_SOURCE_TARGET_VERSION", f"target_stsf_version must equal {STSF_VERSION}", "/source_system/target_stsf_version")
    req(type(source_input.get("archival_mode")) is bool, "ERR_STSF_SOURCE_ARCHIVAL_MODE", "archival_mode must be boolean", "/source_system/archival_mode")

    path_fields = ["runnable_entrypoint", "human_access_document", "parent_standard_path", "prg_source_path", "spl_language_path"]
    for field in path_fields:
        req(_source_path_safe(source_input.get(field)), "ERR_STSF_SOURCE_PATH", f"{field} must be a normalized relative path", f"/source_system/{field}")
    byte_fields = ["parent_standard_document_bytes_base64", "prg_source_bytes_base64", "spl_language_bytes_base64"]
    decoded_source_text: _Dict[str, str] = {}
    decoded_source_bytes: _Dict[str, bytes] = {}
    for field in byte_fields:
        raw_bytes, decoded_text, decode_defect = _decode_document_bytes_base64(source_input.get(field))
        req(decode_defect is None, "ERR_STSF_SOURCE_TEXT", f"{field} must be canonical Base64 for non-empty strict UTF-8 source bytes", f"/source_system/{field}")
        if raw_bytes is not None:
            decoded_source_bytes[field] = raw_bytes
        if decoded_text is not None:
            decoded_source_text[field] = decoded_text

    inventory = source_input.get("file_inventory")
    req(isinstance(inventory, list), "ERR_STSF_SOURCE_INVENTORY_TYPE", "file_inventory must be an array", "/source_system/file_inventory")
    by_path_role: _Dict[tuple[str, str], _Dict[str, _Any]] = {}
    entries_by_path: _Dict[str, _List[_Dict[str, _Any]]] = {}
    allowed_roles = {"operator_entrypoint", "human_access_document", "std_authority", "prg_source", "spl_language", "materialized_integral_surface", "other"}
    if isinstance(inventory, list):
        req(len(inventory) <= MAX_SCAN_FILES_VALIDATE, "ERR_STSF_SOURCE_INVENTORY_LIMIT", "file_inventory exceeds bounded scan limit", "/source_system/file_inventory")
        for index, entry in enumerate(inventory):
            loc = f"/source_system/file_inventory/{index}"
            if not isinstance(entry, dict):
                req(False, "ERR_STSF_SOURCE_INVENTORY_ENTRY", "inventory entry must be an object", loc); continue
            permitted = {"path", "file_role", "hash_algorithm", "hash_value", "parent_authority"}
            req(not (set(entry) - permitted), "ERR_STSF_SOURCE_INVENTORY_ENTRY_CLOSED", f"undeclared inventory fields: {sorted(set(entry)-permitted)}", loc)
            rel = entry.get("path")
            req(_source_path_safe(rel), "ERR_STSF_SOURCE_INVENTORY_PATH", "inventory path must be normalized and relative", loc + "/path")
            req(entry.get("file_role") in allowed_roles, "ERR_STSF_SOURCE_INVENTORY_ROLE", "inventory file_role is invalid", loc + "/file_role")
            if isinstance(rel, str) and _source_path_safe(rel) and entry.get("file_role") in allowed_roles:
                key = (rel, str(entry.get("file_role")))
                req(key not in by_path_role, "ERR_STSF_SOURCE_INVENTORY_DUPLICATE", f"duplicate inventory path-and-role entry: {rel} [{entry.get('file_role')}]", loc + "/path")
                if key not in by_path_role:
                    by_path_role[key] = entry
                    entries_by_path.setdefault(rel, []).append(entry)
            has_alg = "hash_algorithm" in entry
            has_hash = "hash_value" in entry
            req(has_alg == has_hash, "ERR_STSF_SOURCE_INVENTORY_HASH_PAIR", "hash_algorithm and hash_value must appear together", loc)
            if has_alg:
                req(entry.get("hash_algorithm") == "SHA-256", "ERR_STSF_SOURCE_INVENTORY_HASH_ALGORITHM", "hash_algorithm must equal SHA-256", loc + "/hash_algorithm")
                hv = entry.get("hash_value")
                req(isinstance(hv, str) and bool(re.fullmatch(r"[a-f0-9]{64}", hv)), "ERR_STSF_SOURCE_INVENTORY_HASH_VALUE", "hash_value must be lowercase SHA-256 hex", loc + "/hash_value")

    bindings = [
        ("runnable_entrypoint", "operator_entrypoint", None),
        ("human_access_document", "human_access_document", None),
        ("parent_standard_path", "std_authority", "parent_standard_document_bytes_base64"),
        ("prg_source_path", "prg_source", "prg_source_bytes_base64"),
        ("spl_language_path", "spl_language", "spl_language_bytes_base64"),
    ]
    for path_field, role, text_field in bindings:
        rel = source_input.get(path_field)
        entry = by_path_role.get((rel, role)) if isinstance(rel, str) else None
        req(entry is not None, "ERR_STSF_SOURCE_BOUND_PATH_MISSING", f"{path_field} does not resolve to exactly one inventory entry with role {role}", f"/source_system/{path_field}")
        if entry is not None:
            if text_field and text_field in decoded_source_bytes and entry.get("hash_algorithm") == "SHA-256":
                req(hashlib.sha256(decoded_source_bytes[text_field]).hexdigest() == entry.get("hash_value"), "ERR_STSF_SOURCE_CONTENT_HASH", f"{text_field} does not match the inventory SHA-256", f"/source_system/{text_field}")

    materialized = source_input.get("materialized_integral_surface_paths", [])
    req(isinstance(materialized, list) and all(_source_path_safe(x) for x in materialized), "ERR_STSF_SOURCE_MATERIALIZED_PATHS", "materialized_integral_surface_paths must be unique normalized relative paths", "/source_system/materialized_integral_surface_paths")
    if isinstance(materialized, list):
        req(len(set(materialized)) == len(materialized), "ERR_STSF_SOURCE_MATERIALIZED_DUPLICATE", "materialized_integral_surface_paths must be unique", "/source_system/materialized_integral_surface_paths")
        for rel in materialized:
            entry = by_path_role.get((rel, "materialized_integral_surface"))
            req(entry is not None, "ERR_STSF_INTEGRAL_SURFACE_AUTHORITY", f"materialized path is not bound as an integral surface: {rel}", f"/source_system/file_inventory/{rel}", "MAJOR")
            if entry is not None:
                req(entry.get("parent_authority") in {source_input.get("parent_standard_path"), source_input.get("prg_source_path")}, "ERR_STSF_INTEGRAL_SURFACE_AUTHORITY", f"materialized path lacks parent standard or PRG authority: {rel}", f"/source_system/file_inventory/{rel}", "MAJOR")

    if not any(f.get("severity") == "CRITICAL" for f in failures):
        try:
            parent_output = validate_document(source_input["parent_standard_document_bytes_base64"], target_stsf_version=source_input["target_stsf_version"], archival_mode=source_input["archival_mode"])
            parent_result = parent_output.get("validation_result") or parent_output.get("validation_summary_result") or {}
            req(parent_result.get("validity_classification") == "VALID", "ERR_STSF_PARENT_STANDARD_INVALID", "parent standard document is invalid", "/source_system/parent_standard_document_bytes_base64")
        except Exception as exc:
            req(False, "ERR_STSF_PARENT_STANDARD_VALIDATION", f"parent standard validation failed: {type(exc).__name__}: {exc}", "/source_system/parent_standard_document_bytes_base64")
        prg_text = decoded_source_text.get("prg_source_bytes_base64", "")
        if isinstance(prg_text, str):
            for field in ("parent_standard_path", "runnable_entrypoint", "spl_language_path"):
                token = source_input.get(field)
                req(isinstance(token, str) and token in prg_text, "ERR_STSF_PRG_SOURCE_BINDING", f"PRG source does not identify {field}: {token}", f"/source_system/prg_source_bytes_base64", "MAJOR")
        try:
            spl_output = validate_document(source_input["spl_language_bytes_base64"], target_stsf_version=source_input["target_stsf_version"], archival_mode=source_input["archival_mode"])
            spl_result = spl_output.get("validation_result") or spl_output.get("validation_summary_result") or {}
            req(spl_result.get("validity_classification") == "VALID", "ERR_STSF_SPL_LANGUAGE_INVALID", "SPL language document is intrinsically invalid", "/source_system/spl_language_bytes_base64")
        except Exception as exc:
            req(False, "ERR_STSF_SPL_LANGUAGE_INVALID", f"SPL language validation failed: {type(exc).__name__}: {exc}", "/source_system/spl_language_bytes_base64")
        spl_text = decoded_source_text.get("spl_language_bytes_base64", "")
        if isinstance(spl_text, str):
            for field in ("parent_standard_path", "prg_source_path"):
                token = source_input.get(field)
                req(isinstance(token, str) and token in spl_text, "ERR_STSF_SPL_SOURCE_BINDING", f"SPL language document does not identify {field}: {token}", "/source_system/spl_language_bytes_base64", "MAJOR")

    defects = sort_and_dedupe_defects(failures)
    source_valid = not any(f.get("severity") == "CRITICAL" for f in defects)
    parent_compliant = bool(parent_result and parent_result.get("compliance_classification") == "COMPLIANT")
    spl_compliant = bool(spl_result and spl_result.get("compliance_classification") == "COMPLIANT")
    source_compliant = source_valid and not defects and parent_compliant and spl_compliant and source_input.get("archival_mode") is False
    result: _Dict[str, _Any] = {
        "source_system_validity_classification": "VALID" if source_valid else "INVALID",
        "source_system_compliance_classification": "COMPLIANT" if source_compliant else "NON_COMPLIANT",
        "defects": defects,
    }
    if parent_result is not None:
        result["parent_document_validation_result"] = parent_result
    if spl_result is not None:
        result["spl_document_validation_result"] = spl_result
    return {"source_system_result": result}


def run_validate_source_system(root: str | None = None, source_system_input: _Any = None) -> _Dict[str, _Any]:
    if source_system_input is not None:
        return validate_source_system_input(source_system_input)
    rootp = _Path(root).resolve(strict=False) if root else _Path(__file__).resolve().parent.parent
    adapter_failures: _List[_Dict[str, _Any]] = []
    if rootp.is_symlink() or not rootp.exists() or not rootp.is_dir():
        adapter_failures.append(_failure("ERR_STSF_VALIDATE_ROOT_MISSING", "source-system root is missing, not a directory, or is a symlink", "/source_system/root"))
        return validate_source_system_input({}, adapter_failures=adapter_failures)
    binding, binding_failures = load_source_system_binding(rootp)
    adapter_failures.extend(binding_failures)
    if binding is not None:
        for field in ("std_container", "prg_container", "spl_container"):
            rel = binding.get(field)
            path = rootp / rel if isinstance(rel, str) else rootp / "__invalid__"
            if path.is_symlink() or not path.is_dir():
                adapter_failures.append(_failure("ERR_STSF_VALIDATE_AUTHORITY_CONTAINERS", f"{rel}/ authority container must exist as a non-symlink directory", f"/source_system/container/{rel}"))
        for field in ("runnable_entrypoint", "human_access_document", "parent_standard_path", "prg_source_path", "spl_language_path"):
            rel = binding.get(field)
            path = rootp / rel if isinstance(rel, str) else rootp / "__invalid__"
            if path.is_symlink() or not path.is_file():
                adapter_failures.append(_failure("ERR_STSF_VALIDATE_REQUIRED_FILE", f"required bound file missing or unsafe: {rel}", f"/source_system/binding/{field}"))
        residue = [p.relative_to(rootp).as_posix() for p in rootp.rglob("__pycache__")]
        residue += [p.relative_to(rootp).as_posix() for p in rootp.rglob("*.pyc")]
        if residue:
            adapter_failures.append(_failure("ERR_STSF_VALIDATE_RUNTIME_RESIDUE", f"runtime residue present: {residue[:5]}", "/source_system/root", "MAJOR"))
    try:
        source_input = build_source_system_input(rootp, binding=binding) if binding is not None else {}
    except Exception as exc:
        adapter_failures.append(_failure("ERR_STSF_SOURCE_ADAPTER", f"filesystem adapter failed before logical interface invocation: {type(exc).__name__}: {exc}", "/source_system"))
        source_input = {}
    return validate_source_system_input(source_input, adapter_failures=adapter_failures)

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


def run_self_test() -> _Dict[str, _Any]:
    rootp = _Path(__file__).resolve().parent.parent
    probes: _List[_Dict[str, _Any]] = []
    temp_roots: _List[_Path] = []
    def add(name: str, ok: bool, detail: _Any = None) -> None:
        probes.append({"probe": name, "ok": bool(ok), "detail": detail})
    try:
        add("version_0.1.5", VALIDATE_PACKAGE_VERSION == "0.1.5", VALIDATE_PACKAGE_VERSION)
        add("default_mode_standard", run_validate.__defaults__[0] == "standard", run_validate.__defaults__)
        add("program_version_0.1.25", TOOL_VERSION == "7.8.23-validate-0.1.25", TOOL_VERSION)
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
        add("canonical_json_top_level_order", canonical_json({"records": {}, "metadata": {}, "sections": []}).startswith('{"metadata":{},"sections":[],"records":{}'), canonical_json({"records": {}, "metadata": {}, "sections": []}))
        archival_exact = classify_version_status({"COMPATIBILITY": TARGET_COMPATIBILITY}, STSF_VERSION, True)
        add("archival_exact_version_preserved", archival_exact == {"exact_version_status": "EXACT_VERSION", "archival_status": "ARCHIVAL_ONLY"}, archival_exact)
        archival_legacy = classify_version_status({"COMPATIBILITY": "STSF==7.8.22"}, STSF_VERSION, True)
        add("archival_legacy_version_preserved", archival_legacy == {"exact_version_status": "LEGACY", "archival_status": "ARCHIVAL_ONLY"}, archival_legacy)
        archival_mismatch = classify_version_status({"COMPATIBILITY": "STSF==7.8.24"}, STSF_VERSION, True)
        add("archival_mismatch_version_preserved", archival_mismatch == {"exact_version_status": "MISMATCHED_VERSION", "archival_status": "ARCHIVAL_ONLY"}, archival_mismatch)
        parent_bytes = (rootp / "std/STD-STSF-004_v7.8.23_reconstructed.txt").read_bytes()
        parent_bytes_base64 = _encode_document_bytes_base64(parent_bytes)
        parent_text = parent_bytes.decode("utf-8", errors="strict")
        parent_parsed = parse_document(parent_bytes_base64)
        parent_canonical = canonicalize_document(parent_parsed, document_text=parent_text)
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
            and own_source_inner.get("spl_document_validation_result", {}).get("compliance_classification") == "COMPLIANT"
            and not own_source_inner.get("defects"),
            own_source_inner,
        )
        spl_validation_result = own_source_inner.get("spl_document_validation_result", {})
        add("source_system_spl_document_validated", spl_validation_result.get("validity_classification") == "VALID", spl_validation_result)
        noncompliant_spl_input = json.loads(json.dumps(source_input))
        noncompliant_spl_bytes = base64.b64decode(noncompliant_spl_input["spl_language_bytes_base64"], validate=True).replace(
            b'COMPATIBILITY: "STSF==7.8.23"', b'COMPATIBILITY: "STSF==7.8.22"', 1
        )
        noncompliant_spl_input["spl_language_bytes_base64"] = _encode_document_bytes_base64(noncompliant_spl_bytes)
        for entry in noncompliant_spl_input["file_inventory"]:
            if entry.get("path") == noncompliant_spl_input["spl_language_path"] and entry.get("file_role") == "spl_language":
                entry["hash_value"] = hashlib.sha256(noncompliant_spl_bytes).hexdigest()
        noncompliant_spl_result = validate_source_system_input(noncompliant_spl_input).get("source_system_result", {})
        add(
            "source_system_noncompliant_spl_propagates",
            noncompliant_spl_result.get("source_system_validity_classification") == "VALID"
            and noncompliant_spl_result.get("source_system_compliance_classification") == "NON_COMPLIANT"
            and noncompliant_spl_result.get("defects") == []
            and noncompliant_spl_result.get("parent_document_validation_result", {}).get("compliance_classification") == "COMPLIANT"
            and noncompliant_spl_result.get("spl_document_validation_result", {}).get("validity_classification") == "VALID"
            and noncompliant_spl_result.get("spl_document_validation_result", {}).get("compliance_classification") == "NON_COMPLIANT",
            noncompliant_spl_result,
        )
        malformed_spl_input = json.loads(json.dumps(source_input))
        malformed_spl_bytes = b"not an STSF document\n"
        malformed_spl_input["spl_language_bytes_base64"] = _encode_document_bytes_base64(malformed_spl_bytes)
        for entry in malformed_spl_input["file_inventory"]:
            if entry.get("path") == malformed_spl_input["spl_language_path"] and entry.get("file_role") == "spl_language":
                entry["hash_value"] = hashlib.sha256(malformed_spl_bytes).hexdigest()
        malformed_spl_result = validate_source_system_input(malformed_spl_input)
        add("source_system_invalid_spl_document_rejected", malformed_spl_result.get("source_system_result", {}).get("source_system_validity_classification") == "INVALID" and any(f.get("error_code") == "ERR_STSF_SPL_LANGUAGE_INVALID" and f.get("severity") == "CRITICAL" for f in malformed_spl_result.get("source_system_result", {}).get("defects", [])), malformed_spl_result.get("source_system_result", {}).get("defects"))
        for field, probe in (("parent_standard_path", "source_system_spl_parent_binding_required"), ("prg_source_path", "source_system_spl_prg_binding_required")):
            binding_input = json.loads(json.dumps(source_input))
            original_spl = base64.b64decode(binding_input["spl_language_bytes_base64"], validate=True)
            token = binding_input[field].encode("utf-8")
            altered_spl = original_spl.replace(token, (b"x" * len(token)))
            binding_input["spl_language_bytes_base64"] = _encode_document_bytes_base64(altered_spl)
            for entry in binding_input["file_inventory"]:
                if entry.get("path") == binding_input["spl_language_path"] and entry.get("file_role") == "spl_language":
                    entry["hash_value"] = hashlib.sha256(altered_spl).hexdigest()
            binding_result = validate_source_system_input(binding_input)
            binding_inner = binding_result.get("source_system_result", {})
            add(probe, binding_inner.get("source_system_compliance_classification") == "NON_COMPLIANT" and any(f.get("error_code") == "ERR_STSF_SPL_SOURCE_BINDING" and f.get("severity") == "MAJOR" for f in binding_inner.get("defects", [])), binding_inner.get("defects"))
        source_root_result = run_validate_source_system(str(rootp))
        add("source_system_root_adapter", source_root_result.get("source_system_result", {}).get("source_system_validity_classification") == "VALID", source_root_result.get("source_system_result", {}).get("defects"))
        missing_input = json.loads(json.dumps(source_input))
        missing_input.pop("parent_standard_document_bytes_base64", None)
        missing_result = validate_source_system_input(missing_input)
        add("source_system_missing_content_rejected", missing_result.get("source_system_result", {}).get("source_system_validity_classification") == "INVALID" and any(f.get("rule_id") == "VAL-STSF-018" for f in missing_result.get("source_system_result", {}).get("defects", [])), missing_result.get("source_system_result", {}).get("defects"))
        hash_input = json.loads(json.dumps(source_input))
        original_prg_bytes = base64.b64decode(hash_input["prg_source_bytes_base64"], validate=True)
        hash_input["prg_source_bytes_base64"] = _encode_document_bytes_base64(original_prg_bytes + b"\n")
        hash_result = validate_source_system_input(hash_input)
        add("source_system_content_hash_rejected", hash_result.get("source_system_result", {}).get("source_system_validity_classification") == "INVALID" and bool(hash_result.get("source_system_result", {}).get("defects")), hash_result.get("source_system_result", {}).get("defects"))
        invalid_source_input = json.loads(json.dumps(source_input))
        invalid_source_bytes = b"\xff"
        invalid_source_input["prg_source_bytes_base64"] = _encode_document_bytes_base64(invalid_source_bytes)
        for entry in invalid_source_input["file_inventory"]:
            if entry.get("path") == invalid_source_input["prg_source_path"] and entry.get("file_role") == "prg_source":
                entry["hash_value"] = hashlib.sha256(invalid_source_bytes).hexdigest()
        invalid_source_result = validate_source_system_input(invalid_source_input)
        add("source_system_invalid_utf8_rejected_inside_logical_interface", invalid_source_result.get("source_system_result", {}).get("source_system_validity_classification") == "INVALID" and bool(invalid_source_result.get("source_system_result", {}).get("defects")), invalid_source_result.get("source_system_result", {}).get("defects"))
        detached_tmp = _copy_root_for_probe(rootp, "detached_input")
        detached_input = build_source_system_input(detached_tmp)
        shutil.rmtree(detached_tmp.parent, ignore_errors=True)
        detached_result = validate_source_system_input(detached_input)
        add("source_system_input_independent_of_filesystem", detached_result.get("source_system_result", {}).get("source_system_validity_classification") == "VALID" and set(detached_result) == {"source_system_result"}, detached_result.get("source_system_result", {}).get("defects"))
        manifest_result = run_manifest_verify(str(rootp))
        add("manifest_default_path", manifest_result.get("ok") is True, manifest_result.get("manifest"))
        with tempfile.TemporaryDirectory() as manifest_tmp:
            manifest_root = _Path(manifest_tmp) / "package"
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
        (tmp / "validation").mkdir()
        r = run_validate_source_system(str(tmp))
        add("validation_folder_rejected", r.get("source_system_result", {}).get("source_system_compliance_classification") == "NON_COMPLIANT" and bool(r.get("source_system_result", {}).get("defects")), r.get("source_system_result", {}).get("defects"))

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
    contract_doc = run_validate(str(rootp / "fixtures/VALID_STSF_MINIMAL.txt"), mode="standard")
    add("contract_validate_closed_output", set(contract_doc) == {"validation_output_mode", "validation_result"} and set(contract_doc["validation_result"]) <= {"structural_acceptance_status","validity_classification","compliance_classification","exact_version_status","archival_status","defects","hash_computation_status","validation_output_mode","canonical_evidence_mode","canonical_hash","canonical_ast_digest","canonical_ast_path","canonical_stream_descriptor","canonical_byte_sequence_hex"}, contract_doc)
    contract_canonical = run_canonical(str(rootp / "fixtures/VALID_STSF_MINIMAL.txt"), canonical_evidence_mode="standard")
    add("contract_canonical_closed_output", set(contract_canonical) == {"canonical_ast_json","canonical_ast_digest","canonical_hash"}, sorted(contract_canonical))
    contract_canonical_audit = run_canonical(str(rootp / "fixtures/VALID_STSF_MINIMAL.txt"), canonical_evidence_mode="audit")
    add("contract_canonical_audit_closed_output", set(contract_canonical_audit) == {"canonical_ast_json","canonical_ast_digest","canonical_hash","canonical_byte_sequence_hex"}, sorted(contract_canonical_audit))
    audit_hex = contract_canonical_audit.get("canonical_byte_sequence_hex")
    add("contract_canonical_audit_hex_exact", audit_hex == canonical_json(contract_canonical_audit.get("canonical_ast_json")).encode("utf-8").hex(), audit_hex)
    add("contract_canonical_audit_hex_complete_bytes", _canonical_byte_sequence_hex_conforms(audit_hex), audit_hex)
    invalid_canonical_mode_rejected = False
    try:
        run_canonical(str(rootp / "fixtures/VALID_STSF_MINIMAL.txt"), canonical_evidence_mode="invalid")
    except ValueError:
        invalid_canonical_mode_rejected = True
    add("contract_canonical_invalid_mode_rejected", invalid_canonical_mode_rejected)
    contract_source = run_validate_source_system(str(rootp))
    source_inner = contract_source.get("source_system_result", {})
    add("contract_source_system_closed_output", set(contract_source) == {"source_system_result"} and set(source_inner) <= {"source_system_validity_classification","source_system_compliance_classification","defects","parent_document_validation_result","spl_document_validation_result"}, contract_source)
    add("contract_source_defects_schema", all(set(d) == {"defect_id","rule_id","severity","location","message","expected","observed","error_code","remediation_class","auto_fix_allowed"} for d in source_inner.get("defects", [])), source_inner.get("defects"))
    ok = all(p["ok"] for p in probes)
    return {"ok": ok, "status": "PASS" if ok else "FAIL", "action": "self-test", "package": "STD-VALIDATE-001", "package_version": VALIDATE_PACKAGE_VERSION, "tool_version": TOOL_VERSION, "stsf_version": STSF_VERSION, "surfaces": VALIDATE_SURFACES, "excluded_surfaces": sorted(OUT_OF_SCOPE_SURFACES), "probes": probes}


def out_of_scope(name: str) -> _Dict[str, _Any]:
    return {"ok": False, "status": "REJECTED", "code": "OUT_OF_SCOPE_FOR_STD_VALIDATE_001", "requested_surface": name, "allowed_surfaces": VALIDATE_SURFACES}


def _task_document_path(task: _Dict[str, _Any]) -> str:
    if "target" in task:
        return str(task["target"])
    if "document" in task:
        return str(task["document"])
    raise KeyError("target or document")


def run_task(task: _Dict[str, _Any]) -> _Dict[str, _Any]:
    action = str(task.get("action", "")).lower().replace("_", "-")
    if action in OUT_OF_SCOPE_SURFACES:
        return out_of_scope(action)
    if action == "validate":
        return run_validate(_task_document_path(task), mode=str(task.get("mode", "standard")), target_stsf_version=str(task.get("target_stsf_version", STSF_VERSION)), archival_mode=bool(task.get("archival_mode", False)))
    if action == "canonical":
        return run_canonical(_task_document_path(task), emit_ast=task.get("emit_ast"), canonical_evidence_mode=task.get("canonical_evidence_mode", "standard"))
    if action in {"manifest-build", "manifest_build"}:
        return run_manifest_build(str(task["root"]), output=task.get("output"))
    if action in {"manifest-verify", "manifest_verify"}:
        return run_manifest_verify(str(task["root"]), manifest=task.get("manifest"))
    if action in {"self-test", "self_test"}:
        return run_self_test()
    if action in {"validate-source-system", "validate_source_system"}:
        if "source_system_input" in task:
            return run_validate_source_system(source_system_input=task["source_system_input"])
        return run_validate_source_system(str(task.get("root", "")) or None)
    return {"ok": False, "status": "REJECTED", "code": "UNKNOWN_OR_OUT_OF_SCOPE_ACTION", "action": action, "allowed_surfaces": VALIDATE_SURFACES}



def _validation_output_succeeded(result: _Any) -> bool:
    if not isinstance(result, dict):
        return False
    inner = result.get("validation_result") or result.get("validation_summary_result") or {}
    return inner.get("validity_classification") == "VALID"


def _source_system_output_succeeded(result: _Any) -> bool:
    return isinstance(result, dict) and result.get("source_system_result", {}).get("source_system_validity_classification") == "VALID"


def _task_result_succeeded(result: _Any) -> bool:
    if _validation_output_succeeded(result) or _source_system_output_succeeded(result):
        return True
    if isinstance(result, dict) and "canonical_hash" in result:
        return True
    return isinstance(result, dict) and result.get("ok") is True

def run_task_files(task_json: str, result_json: str) -> int:
    try:
        task = json.loads(_Path(task_json).read_text(encoding="utf-8"))
        result = run_task(task)
    except Exception as exc:
        result = {"status": "REJECTED", "error": type(exc).__name__, "message": str(exc)[:500], "action": "task-json"}
    _Path(result_json).parent.mkdir(parents=True, exist_ok=True)
    _Path(result_json).write_text(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return 0 if _task_result_succeeded(result) else EXIT_CODES["TASK_JSON_FAILURE"]


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] in OUT_OF_SCOPE_SURFACES:
        raise SystemExit(_json_emit(out_of_scope(sys.argv[1]), EXIT_CODES["EXCLUDED_SURFACE"]))
    parser = argparse.ArgumentParser(description="STD-VALIDATE-001 v0.1.5 STSF-aligned validation-core runtime: validate, canonical, manifest, validate-source-system.")
    parser.add_argument("--version", action="version", version=f"STD-VALIDATE-001 {VALIDATE_PACKAGE_VERSION}; STD-VALID tool {TOOL_VERSION}; STSF {STSF_VERSION}")
    parser.add_argument("--task-json", help="Machine task JSON input path.")
    parser.add_argument("--result-json", help="Machine result JSON output path.")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("self-test", help="Run bounded runtime self-test.")
    p.add_argument("--json", action="store_true", help="Emit JSON output. Accepted for interface consistency; JSON is already default.")

    p = sub.add_parser("validate", help="Validate an STSF document.")
    p.add_argument("document")
    p.add_argument("--mode", choices=["summary", "standard", "audit"], default="standard")
    p.add_argument("--target-stsf-version", default=STSF_VERSION)
    p.add_argument("--archival-mode", action="store_true")

    p = sub.add_parser("canonical", help="Emit canonical hash / AST digest for an STSF document.")
    p.add_argument("document")
    p.add_argument("--emit-ast")
    p.add_argument("--mode", choices=["standard", "audit"], default="standard", help="Select ordinary canonical evidence or complete canonical-byte audit evidence.")

    p = sub.add_parser("validate-source-system", help="Validate a closed source-system input object or adapt one package root into that object.")
    p.add_argument("root", nargs="?", default=None)
    p.add_argument("--input-json", help="Path to a JSON object conforming to SCHEMA_VALIDATE_SOURCE_SYSTEM_INPUT.")
    p.add_argument("--json", action="store_true", help="Emit JSON output. Accepted for interface consistency; JSON is already default.")

    p = sub.add_parser("manifest", help="Build or verify MANIFEST.sha256 evidence.")
    msub = p.add_subparsers(dest="manifest_action")
    b = msub.add_parser("build", help="Build manifest evidence for a root directory.")
    b.add_argument("root")
    b.add_argument("--output")
    b.add_argument("--max-files", type=int, default=MAX_SCAN_FILES_VALIDATE)
    v = msub.add_parser("verify", help="Verify manifest evidence for a root directory.")
    v.add_argument("root")
    v.add_argument("--manifest")
    v.add_argument("--json", action="store_true", help="Emit JSON output. Accepted for interface consistency; JSON is already default.")


    args = parser.parse_args()
    if args.task_json or args.result_json:
        if not args.task_json or not args.result_json:
            raise SystemExit("--task-json and --result-json must be supplied together")
        raise SystemExit(run_task_files(args.task_json, args.result_json))
    try:
        if args.command in OUT_OF_SCOPE_SURFACES:
            raise SystemExit(_json_emit(out_of_scope(args.command), EXIT_CODES["EXCLUDED_SURFACE"]))
        if args.command == "self-test":
            result = run_self_test()
            raise SystemExit(_json_emit(result, 0 if result.get("ok") else EXIT_CODES["RUNTIME_SELF_TEST_FAILURE"]))
        if args.command == "validate":
            result = run_validate(args.document, mode=args.mode, target_stsf_version=args.target_stsf_version, archival_mode=args.archival_mode)
            raise SystemExit(_json_emit(result, 0 if _validation_output_succeeded(result) else EXIT_CODES["DOCUMENT_VALIDATION_FAILURE"]))
        if args.command == "canonical":
            raise SystemExit(_json_emit(run_canonical(args.document, emit_ast=args.emit_ast, canonical_evidence_mode=args.mode)))
        if args.command == "validate-source-system":
            if args.input_json and args.root:
                raise SystemExit(_json_emit({"ok": False, "error": "root and --input-json are mutually exclusive"}, EXIT_CODES["ARGUMENT_ERROR"]))
            if args.input_json:
                payload = json.loads(_Path(args.input_json).read_text(encoding="utf-8"))
                result = run_validate_source_system(source_system_input=payload)
            else:
                result = run_validate_source_system(args.root)
            raise SystemExit(_json_emit(result, 0 if _source_system_output_succeeded(result) else EXIT_CODES["SOURCE_SYSTEM_VALIDATION_FAILURE"]))
        if args.command == "manifest":
            if args.manifest_action == "build":
                raise SystemExit(_json_emit(run_manifest_build(args.root, output=args.output, max_files=args.max_files)))
            if args.manifest_action == "verify":
                result = run_manifest_verify(args.root, manifest=args.manifest)
                raise SystemExit(_json_emit(result, 0 if result.get("ok") else EXIT_CODES["MANIFEST_FAILURE"]))
            raise SystemExit(_json_emit({"ok": False, "error": "missing manifest action"}, EXIT_CODES["ARGUMENT_ERROR"]))
        parser.print_help()
        raise SystemExit(0)
    except Exception as exc:
        raise SystemExit(_json_emit({"ok": False, "error": type(exc).__name__, "message": str(exc)[:500]}))


if __name__ == "__main__":
    main()
