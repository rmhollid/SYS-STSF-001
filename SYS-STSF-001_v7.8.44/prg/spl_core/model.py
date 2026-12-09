"""Small helpers for canonical SPL AST nodes."""
from __future__ import annotations

from typing import Any


def node(kind: str, line: int, column: int, **fields: Any) -> dict[str, Any]:
    return {"kind": kind, "location": {"line": line, "column": column}, **fields}


def location_of(value: dict[str, Any]) -> tuple[int, int]:
    loc = value.get("location", {})
    return int(loc.get("line", 1)), int(loc.get("column", 1))


def type_to_string(value: dict[str, Any] | str) -> str:
    if isinstance(value, str):
        return value
    kind = value["kind"]
    if kind == "named_type":
        return value["name"]
    if kind == "list_type":
        return f"List[{type_to_string(value['item'])}]"
    if kind == "option_type":
        return f"Option[{type_to_string(value['item'])}]"
    raise ValueError(f"unknown type node: {kind}")
