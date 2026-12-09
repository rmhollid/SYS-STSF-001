"""Canonical common-function catalog and deterministic host implementations."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class FunctionSpec:
    module: str
    name: str
    parameters: tuple[str, ...]
    return_type: str
    effect: str
    description: str
    implementation: Callable[..., Any]

    @property
    def qualified_name(self) -> str:
        return f"{self.module}.{self.name}"


def _abs(value: int) -> int:
    return abs(value)


def _min(a: int, b: int) -> int:
    return min(a, b)


def _max(a: int, b: int) -> int:
    return max(a, b)


def _clamp(value: int, lower: int, upper: int) -> int:
    return min(max(value, lower), upper)


def _string_length(value: str) -> int:
    return len(value)


def _concat(a: str, b: str) -> str:
    return a + b


def _contains(value: str, needle: str) -> bool:
    return needle in value


def _starts_with(value: str, prefix: str) -> bool:
    return value.startswith(prefix)


def _list_length(value: list[Any]) -> int:
    return len(value)


def _is_empty(value: list[Any]) -> bool:
    return len(value) == 0


def _first(value: list[Any]) -> dict[str, Any]:
    return {"tag": "Some", "value": value[0]} if value else {"tag": "None"}


def _append(value: list[Any], item: Any) -> list[Any]:
    return [*value, item]


def _is_some(value: dict[str, Any]) -> bool:
    return value.get("tag") == "Some"


def _unwrap_or(value: dict[str, Any], fallback: Any) -> Any:
    return value.get("value") if value.get("tag") == "Some" else fallback


def _all(values: list[bool]) -> bool:
    return all(values)


def _any(values: list[bool]) -> bool:
    return any(values)


def _print_text(value: str) -> None:
    return None


def _print_int(value: int) -> None:
    return None


FUNCTIONS: tuple[FunctionSpec, ...] = (
    FunctionSpec("spl.core.math", "abs", ("Int",), "Int", "pure", "Absolute integer value.", _abs),
    FunctionSpec("spl.core.math", "min", ("Int", "Int"), "Int", "pure", "Smaller integer.", _min),
    FunctionSpec("spl.core.math", "max", ("Int", "Int"), "Int", "pure", "Larger integer.", _max),
    FunctionSpec("spl.core.math", "clamp", ("Int", "Int", "Int"), "Int", "pure", "Clamp an integer to inclusive bounds.", _clamp),
    FunctionSpec("spl.core.string", "length", ("String",), "Int", "pure", "Unicode scalar sequence length.", _string_length),
    FunctionSpec("spl.core.string", "concat", ("String", "String"), "String", "pure", "Concatenate two strings.", _concat),
    FunctionSpec("spl.core.string", "contains", ("String", "String"), "Bool", "pure", "Test substring presence.", _contains),
    FunctionSpec("spl.core.string", "starts_with", ("String", "String"), "Bool", "pure", "Test prefix presence.", _starts_with),
    FunctionSpec("spl.core.list", "length", ("List[T]",), "Int", "pure", "List element count.", _list_length),
    FunctionSpec("spl.core.list", "is_empty", ("List[T]",), "Bool", "pure", "Test whether a list is empty.", _is_empty),
    FunctionSpec("spl.core.list", "first", ("List[T]",), "Option[T]", "pure", "First element as Option.", _first),
    FunctionSpec("spl.core.list", "append", ("List[T]", "T"), "List[T]", "pure", "Return a new list with one appended item.", _append),
    FunctionSpec("spl.core.option", "is_some", ("Option[T]",), "Bool", "pure", "Test whether an option is Some.", _is_some),
    FunctionSpec("spl.core.option", "unwrap_or", ("Option[T]", "T"), "T", "pure", "Return contained value or fallback.", _unwrap_or),
    FunctionSpec("spl.core.validation", "all", ("List[Bool]",), "Bool", "pure", "True when every Boolean is true.", _all),
    FunctionSpec("spl.core.validation", "any", ("List[Bool]",), "Bool", "pure", "True when any Boolean is true.", _any),
    FunctionSpec("spl.core.io", "print", ("String",), "Unit", "effect", "Write one text line to standard output.", _print_text),
    FunctionSpec("spl.core.io", "print_int", ("Int",), "Unit", "effect", "Write one integer line to standard output.", _print_int),
)

MODULES: dict[str, dict[str, FunctionSpec]] = {}
for item in FUNCTIONS:
    MODULES.setdefault(item.module, {})[item.name] = item


def catalog_json() -> dict[str, object]:
    return {
        "schema": "SPL_COMMON_FUNCTION_CATALOG/v1",
        "modules": [
            {
                "module": module,
                "functions": [
                    {
                        "name": spec.name,
                        "parameters": list(spec.parameters),
                        "return_type": spec.return_type,
                        "effect": spec.effect,
                        "description": spec.description,
                    }
                    for spec in sorted(functions.values(), key=lambda value: value.name)
                ],
            }
            for module, functions in sorted(MODULES.items())
        ],
    }


def substitute_type(pattern: str, bindings: dict[str, str]) -> str:
    if pattern == "T":
        return bindings["T"]
    if pattern.startswith("List[") and pattern.endswith("]"):
        inner = pattern[5:-1]
        return f"List[{substitute_type(inner, bindings)}]"
    if pattern.startswith("Option[") and pattern.endswith("]"):
        inner = pattern[7:-1]
        return f"Option[{substitute_type(inner, bindings)}]"
    return pattern


def match_type(pattern: str, actual: str, bindings: dict[str, str]) -> bool:
    if pattern == "T":
        existing = bindings.get("T")
        if existing is None:
            bindings["T"] = actual
            return True
        return existing == actual
    for prefix in ("List", "Option"):
        marker = prefix + "["
        if pattern.startswith(marker) and pattern.endswith("]"):
            if not actual.startswith(marker) or not actual.endswith("]"):
                return False
            return match_type(pattern[len(marker):-1], actual[len(marker):-1], bindings)
    return pattern == actual


def resolve_import(module: str, names: list[str]) -> dict[str, FunctionSpec]:
    available = MODULES.get(module)
    if available is None:
        raise KeyError(module)
    missing = [name for name in names if name not in available]
    if missing:
        raise KeyError(f"{module}: {', '.join(missing)}")
    return {name: available[name] for name in names}
