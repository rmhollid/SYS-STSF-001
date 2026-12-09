"""Static semantic and type validation for reconstructed SPL core."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .errors import (
    SPLBoundedLoopError,
    SPLCallError,
    SPLDeclarationError,
    SPLEffectError,
    SPLFunctionError,
    SPLTypeError,
    SPLValidationError,
    SourceLocation,
)
from .model import location_of
from .stdlib import FunctionSpec, match_type, resolve_import, substitute_type


@dataclass
class ValueSymbol:
    name: str
    kind: str
    type_name: str
    effect: str | None = None
    parameters: tuple[str, ...] = ()
    return_type: str | None = None
    constant_value: Any = None
    external_spec: FunctionSpec | None = None


@dataclass
class Analysis:
    module: str
    exports: list[str]
    values: dict[str, ValueSymbol] = field(default_factory=dict)
    types: set[str] = field(default_factory=lambda: {"Int", "Bool", "String", "Unit"})
    aliases: dict[str, str] = field(default_factory=dict)
    records: dict[str, dict[str, str]] = field(default_factory=dict)
    enums: dict[str, list[str]] = field(default_factory=dict)
    variants: dict[str, str] = field(default_factory=dict)
    validations: set[str] = field(default_factory=set)
    imported_modules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "exports": self.exports,
            "types": sorted(self.types),
            "aliases": dict(sorted(self.aliases.items())),
            "records": {k: self.records[k] for k in sorted(self.records)},
            "enums": {k: self.enums[k] for k in sorted(self.enums)},
            "values": {
                name: {
                    "kind": symbol.kind,
                    "type": symbol.type_name,
                    "effect": symbol.effect,
                    "parameters": list(symbol.parameters),
                    "return_type": symbol.return_type,
                }
                for name, symbol in sorted(self.values.items())
            },
            "validations": sorted(self.validations),
            "imports": self.imported_modules,
        }


class SemanticAnalyzer:
    def __init__(self, ast: dict[str, Any]):
        self.ast = ast
        self.analysis = Analysis(module=ast["module"], exports=list(ast["exports"]))
        self.current_effect: str | None = None
        self.current_return: str | None = None
        self.locals: list[dict[str, ValueSymbol]] = []
        self.return_seen = False

    @staticmethod
    def _loc(node: dict[str, Any]) -> SourceLocation:
        line, column = location_of(node)
        return SourceLocation(line, column)

    def _resolve_alias(self, type_name: str) -> str:
        seen: set[str] = set()
        current = type_name
        while current in self.analysis.aliases:
            if current in seen:
                raise SPLTypeError("cyclic type alias")
            seen.add(current)
            current = self.analysis.aliases[current]
        if current.startswith("List["):
            return f"List[{self._resolve_alias(current[5:-1])}]"
        if current.startswith("Option["):
            return f"Option[{self._resolve_alias(current[7:-1])}]"
        return current

    def _type_exists(self, type_name: str) -> bool:
        if type_name.startswith("List[") and type_name.endswith("]"):
            return self._type_exists(type_name[5:-1])
        if type_name.startswith("Option[") and type_name.endswith("]"):
            return self._type_exists(type_name[7:-1])
        return type_name in self.analysis.types

    def _ensure_type(self, type_name: str, node: dict[str, Any]) -> None:
        if not self._type_exists(type_name):
            raise SPLTypeError(f"unknown type {type_name}", self._loc(node))

    def _declare_type(self, name: str, node: dict[str, Any]) -> None:
        if name in self.analysis.types:
            raise SPLDeclarationError(f"duplicate type name {name}", self._loc(node))
        self.analysis.types.add(name)

    def _declare_value(self, symbol: ValueSymbol, node: dict[str, Any]) -> None:
        if symbol.name in self.analysis.values:
            raise SPLDeclarationError(f"duplicate or shadowed value name {symbol.name}", self._loc(node))
        self.analysis.values[symbol.name] = symbol

    def _lookup(self, name: str, node: dict[str, Any]) -> ValueSymbol:
        for scope in reversed(self.locals):
            if name in scope:
                return scope[name]
        if name in self.analysis.values:
            symbol = self.analysis.values[name]
            if symbol.kind == "state" and self.current_effect == "pure":
                raise SPLEffectError(f"pure function may not read state {name}", self._loc(node))
            return symbol
        if name in self.analysis.variants:
            enum_type = self.analysis.variants[name]
            return ValueSymbol(name, "enum_variant", enum_type)
        raise SPLDeclarationError(f"unknown or forward-referenced symbol {name}", self._loc(node))

    def _declare_local(self, symbol: ValueSymbol, node: dict[str, Any]) -> None:
        if symbol.name in self.analysis.values:
            raise SPLDeclarationError(f"local name shadows module value {symbol.name}", self._loc(node))
        if any(symbol.name in scope for scope in self.locals):
            raise SPLDeclarationError(f"local name shadows visible local {symbol.name}", self._loc(node))
        self.locals[-1][symbol.name] = symbol

    def analyze(self) -> Analysis:
        for imp in self.ast["imports"]:
            try:
                imported = resolve_import(imp["module"], imp["symbols"])
            except KeyError as exc:
                raise SPLDeclarationError(f"unresolved import {exc}", self._loc(imp)) from exc
            self.analysis.imported_modules.append(imp["module"])
            for name, spec in imported.items():
                self._declare_value(
                    ValueSymbol(
                        name=name,
                        kind="function",
                        type_name="Function",
                        effect=spec.effect,
                        parameters=spec.parameters,
                        return_type=spec.return_type,
                        external_spec=spec,
                    ),
                    imp,
                )

        for decl in self.ast["declarations"]:
            self._declaration(decl)

        for name in self.analysis.exports:
            if name not in self.analysis.values and name not in self.analysis.types and name not in self.analysis.validations:
                raise SPLDeclarationError(f"exported symbol is not locally declared: {name}")
        return self.analysis

    def _declaration(self, decl: dict[str, Any]) -> None:
        kind = decl["kind"]
        if kind == "type_alias_decl":
            target = decl["target"]
            self._ensure_type(target, decl)
            self._declare_type(decl["name"], decl)
            self.analysis.aliases[decl["name"]] = target
            return
        if kind == "record_decl":
            self._declare_type(decl["name"], decl)
            fields: dict[str, str] = {}
            for item in decl["fields"]:
                self._ensure_type(item["type"], decl)
                fields[item["name"]] = item["type"]
            self.analysis.records[decl["name"]] = fields
            return
        if kind == "enum_decl":
            self._declare_type(decl["name"], decl)
            for variant in decl["variants"]:
                if variant in self.analysis.values or variant in self.analysis.variants:
                    raise SPLDeclarationError(f"enum variant collides with visible value {variant}", self._loc(decl))
                self.analysis.variants[variant] = decl["name"]
            self.analysis.enums[decl["name"]] = list(decl["variants"])
            return
        if kind in {"state_decl", "const_decl"}:
            declared_type = decl["declared_type"]
            self._ensure_type(declared_type, decl)
            actual = self._expr_type(decl["value"], expected=declared_type, force_pure=True)
            self._require_same(declared_type, actual, decl)
            const_value = self._const_value(decl["value"]) if kind == "const_decl" else None
            self._declare_value(ValueSymbol(decl["name"], "state" if kind == "state_decl" else "const", declared_type, constant_value=const_value), decl)
            return
        if kind == "function_decl":
            self._function(decl)
            return
        if kind == "validation_decl":
            if decl["name"] in self.analysis.validations:
                raise SPLDeclarationError(f"duplicate validation {decl['name']}", self._loc(decl))
            prior_effect = self.current_effect
            self.current_effect = "pure"
            self._validate_clauses(decl["clauses"])
            self.current_effect = prior_effect
            self.analysis.validations.add(decl["name"])
            return
        raise SPLDeclarationError(f"unsupported declaration {kind}", self._loc(decl))

    def _function(self, decl: dict[str, Any]) -> None:
        for param in decl["parameters"]:
            self._ensure_type(param["type"], decl)
            if param["name"] in self.analysis.values:
                raise SPLFunctionError(f"parameter shadows module value {param['name']}", self._loc(decl))
        self._ensure_type(decl["return_type"], decl)
        if decl["external"] and decl["effect"] != "effect":
            raise SPLEffectError("external verified function must be effect", self._loc(decl))
        if not decl["external"]:
            prior_effect, prior_return, prior_seen = self.current_effect, self.current_return, self.return_seen
            self.current_effect = decl["effect"]
            self.current_return = decl["return_type"]
            self.return_seen = False
            scope = {p["name"]: ValueSymbol(p["name"], "parameter", p["type"]) for p in decl["parameters"]}
            self.locals.append(scope)
            self._block(decl["body"], create_scope=False)
            if decl["return_type"] != "Unit" and not self.return_seen:
                raise SPLFunctionError(f"function {decl['name']} lacks a return", self._loc(decl))
            self.locals.pop()
            self.current_effect, self.current_return, self.return_seen = prior_effect, prior_return, prior_seen
        self._declare_value(
            ValueSymbol(
                name=decl["name"], kind="function", type_name="Function", effect=decl["effect"],
                parameters=tuple(p["type"] for p in decl["parameters"]), return_type=decl["return_type"],
            ),
            decl,
        )

    def _block(self, block: dict[str, Any], create_scope: bool = True) -> None:
        if create_scope:
            self.locals.append({})
        for item in block["items"]:
            self._statement(item)
        if create_scope:
            self.locals.pop()

    def _statement(self, stmt: dict[str, Any]) -> None:
        kind = stmt["kind"]
        if kind in {"let_stmt", "const_decl"}:
            expected = stmt.get("declared_type")
            if expected:
                self._ensure_type(expected, stmt)
            actual = self._expr_type(stmt["value"], expected=expected)
            declared = expected or actual
            self._declare_local(ValueSymbol(stmt["name"], "local_const" if kind == "const_decl" else "local", declared, constant_value=self._const_value(stmt["value"])), stmt)
            return
        if kind == "assign_stmt":
            if self.current_effect != "effect":
                raise SPLEffectError("state assignment requires an effect function", self._loc(stmt))
            symbol = self.analysis.values.get(stmt["name"])
            if symbol is None or symbol.kind != "state":
                raise SPLEffectError(f"assignment target is not module state: {stmt['name']}", self._loc(stmt))
            actual = self._expr_type(stmt["value"], expected=symbol.type_name)
            self._require_same(symbol.type_name, actual, stmt)
            return
        if kind == "return_stmt":
            actual = self._expr_type(stmt["value"], expected=self.current_return)
            self._require_same(self.current_return or "Unit", actual, stmt)
            self.return_seen = True
            return
        if kind == "reject_stmt":
            self._expr_type(stmt["value"])
            self.return_seen = True
            return
        if kind == "if_stmt":
            self._require_same("Bool", self._expr_type(stmt["condition"], expected="Bool"), stmt)
            self._block(stmt["then_block"])
            if stmt["else_block"] is not None:
                self._block(stmt["else_block"])
            return
        if kind == "bounded_for_stmt":
            bound_type = self._expr_type(stmt["bound"], expected="Int", force_pure=True)
            self._require_same("Int", bound_type, stmt)
            bound = self._const_value(stmt["bound"])
            if not isinstance(bound, int) or bound < 0:
                raise SPLBoundedLoopError("bounded loop bound must be a non-negative compile-time integer", self._loc(stmt))
            collection_type = self._expr_type(stmt["collection"])
            if not collection_type.startswith("List["):
                raise SPLBoundedLoopError("bounded loop collection must have List[T] type", self._loc(stmt))
            proven_length = self._bounded_length(stmt["collection"])
            if proven_length is None or proven_length > bound:
                raise SPLBoundedLoopError("bounded loop proof obligation cannot be discharged", self._loc(stmt))
            item_type = collection_type[5:-1]
            self.locals.append({})
            self._declare_local(ValueSymbol(stmt["name"], "loop", item_type), stmt)
            self._block(stmt["body"], create_scope=False)
            self.locals.pop()
            return
        if kind == "validation_stmt":
            self._validate_clauses(stmt["clauses"])
            return
        if kind == "expr_stmt":
            self._require_same("Unit", self._expr_type(stmt["value"]), stmt)
            return
        if kind == "block":
            self._block(stmt)
            return
        raise SPLDeclarationError(f"unsupported statement {kind}", self._loc(stmt))

    def _validate_clauses(self, clauses: list[dict[str, Any]]) -> None:
        if not clauses:
            raise SPLValidationError("empty validation block")
        for clause in clauses:
            actual = self._expr_type(clause["value"], expected="Bool", force_pure=True)
            self._require_same("Bool", actual, clause)

    def _expr_type(self, expr: dict[str, Any], expected: str | None = None, force_pure: bool = False) -> str:
        kind = expr["kind"]
        if kind == "int_literal": return "Int"
        if kind == "string_literal": return "String"
        if kind == "bool_literal": return "Bool"
        if kind == "unit_literal": return "Unit"
        if kind == "group_expr": return self._expr_type(expr["value"], expected, force_pure)
        if kind == "identifier_expr":
            return self._lookup(expr["name"], expr).type_name
        if kind == "list_literal":
            items = expr["items"]
            if not items:
                if expected and expected.startswith("List["):
                    return expected
                raise SPLTypeError("empty list literal requires List[T] context", self._loc(expr))
            item_expected = expected[5:-1] if expected and expected.startswith("List[") else None
            types = [self._expr_type(item, item_expected, force_pure) for item in items]
            first = types[0]
            for value in types[1:]: self._require_same(first, value, expr)
            return f"List[{first}]"
        if kind == "none_expr":
            if expected and expected.startswith("Option["):
                return expected
            raise SPLTypeError("None requires Option[T] context", self._loc(expr))
        if kind == "some_expr":
            item_expected = expected[7:-1] if expected and expected.startswith("Option[") else None
            item_type = self._expr_type(expr["value"], item_expected, force_pure)
            return f"Option[{item_type}]"
        if kind == "record_init_expr":
            name = expr["type_name"]
            if name not in self.analysis.records:
                raise SPLTypeError(f"record initializer names unknown record {name}", self._loc(expr))
            expected_fields = self.analysis.records[name]
            supplied = {item["name"]: item["value"] for item in expr["fields"]}
            if set(supplied) != set(expected_fields):
                raise SPLTypeError(f"record initializer fields mismatch for {name}", self._loc(expr))
            for field, field_type in expected_fields.items():
                self._require_same(field_type, self._expr_type(supplied[field], field_type, force_pure), expr)
            return name
        if kind == "unary_expr":
            operand = self._expr_type(expr["value"], force_pure=force_pure)
            if expr["operator"] == "-":
                self._require_same("Int", operand, expr); return "Int"
            self._require_same("Bool", operand, expr); return "Bool"
        if kind == "binary_expr":
            op = expr["operator"]
            left = self._expr_type(expr["left"], force_pure=force_pure)
            right = self._expr_type(expr["right"], expected=left, force_pure=force_pure)
            if op in {"+", "-", "*", "/"}:
                self._require_same("Int", left, expr); self._require_same("Int", right, expr); return "Int"
            if op in {"<", "<=", ">", ">="}:
                self._require_same("Int", left, expr); self._require_same("Int", right, expr); return "Bool"
            if op in {"&&", "||"}:
                self._require_same("Bool", left, expr); self._require_same("Bool", right, expr); return "Bool"
            if op in {"==", "!="}:
                self._require_same(left, right, expr)
                if not self._comparable(left):
                    raise SPLTypeError(f"type {left} is not comparable", self._loc(expr))
                return "Bool"
        if kind == "call_expr":
            callee = expr["callee"]
            if callee["kind"] != "identifier_expr":
                raise SPLCallError("call target must be a named function", self._loc(expr))
            symbol = self._lookup(callee["name"], callee)
            if symbol.kind != "function":
                raise SPLCallError(f"call target is not a function: {symbol.name}", self._loc(expr))
            if len(symbol.parameters) != len(expr["arguments"]):
                raise SPLCallError(f"arity mismatch for {symbol.name}", self._loc(expr))
            if (force_pure or self.current_effect == "pure") and symbol.effect == "effect":
                raise SPLEffectError(f"pure context may not call effect function {symbol.name}", self._loc(expr))
            bindings: dict[str, str] = {}
            for pattern, arg in zip(symbol.parameters, expr["arguments"]):
                actual = self._expr_type(arg, force_pure=force_pure)
                if not match_type(pattern, actual, bindings):
                    raise SPLCallError(f"argument type mismatch for {symbol.name}: expected {pattern}, got {actual}", self._loc(arg))
            return substitute_type(symbol.return_type or "Unit", bindings)
        if kind == "field_expr":
            receiver_type = self._expr_type(expr["receiver"], force_pure=force_pure)
            fields = self.analysis.records.get(receiver_type)
            if fields is None or expr["field"] not in fields:
                raise SPLTypeError(f"invalid field {expr['field']} on {receiver_type}", self._loc(expr))
            return fields[expr["field"]]
        if kind == "index_expr":
            receiver_type = self._expr_type(expr["receiver"], force_pure=force_pure)
            if not receiver_type.startswith("List["):
                raise SPLTypeError("index receiver must be List[T]", self._loc(expr))
            self._require_same("Int", self._expr_type(expr["index"], expected="Int", force_pure=force_pure), expr)
            return receiver_type[5:-1]
        if kind == "if_expr":
            self._require_same("Bool", self._expr_type(expr["condition"], expected="Bool", force_pure=force_pure), expr)
            left = self._expr_type(expr["then_value"], expected=expected, force_pure=force_pure)
            right = self._expr_type(expr["else_value"], expected=left, force_pure=force_pure)
            self._require_same(left, right, expr)
            return left
        if kind == "match_expr":
            return self._match_type(expr, expected, force_pure)
        raise SPLTypeError(f"unsupported expression {kind}", self._loc(expr))

    def _match_type(self, expr: dict[str, Any], expected: str | None, force_pure: bool) -> str:
        scrutinee_type = self._expr_type(expr["scrutinee"], force_pure=force_pure)
        patterns = [case["pattern"] for case in expr["cases"]]
        result_type: str | None = None
        if scrutinee_type.startswith("Option["):
            kinds = [p["kind"] for p in patterns]
            if sorted(kinds) != ["none_pattern", "some_pattern"]:
                raise SPLTypeError("Option match must contain exactly None and Some cases", self._loc(expr))
            item_type = scrutinee_type[7:-1]
            for case in expr["cases"]:
                self.locals.append({})
                if case["pattern"]["kind"] == "some_pattern":
                    self._declare_local(ValueSymbol(case["pattern"]["binding"], "match", item_type), case)
                value_type = self._expr_type(case["value"], expected=result_type or expected, force_pure=force_pure)
                self.locals.pop()
                if result_type is None: result_type = value_type
                else: self._require_same(result_type, value_type, case)
        elif scrutinee_type in self.analysis.enums:
            variants = [p.get("variant") for p in patterns]
            if len(variants) != len(set(variants)) or set(variants) != set(self.analysis.enums[scrutinee_type]):
                raise SPLTypeError(f"enum match must exhaust {scrutinee_type}", self._loc(expr))
            for case in expr["cases"]:
                value_type = self._expr_type(case["value"], expected=result_type or expected, force_pure=force_pure)
                if result_type is None: result_type = value_type
                else: self._require_same(result_type, value_type, case)
        else:
            raise SPLTypeError("match scrutinee must be Option[T] or enum", self._loc(expr))
        return result_type or "Unit"

    def _require_same(self, expected: str, actual: str, node: dict[str, Any]) -> None:
        if self._resolve_alias(expected) != self._resolve_alias(actual):
            raise SPLTypeError(f"type mismatch: expected {expected}, got {actual}", self._loc(node))

    def _comparable(self, type_name: str) -> bool:
        resolved = self._resolve_alias(type_name)
        if resolved in {"Int", "Bool", "String", "Unit"} or resolved in self.analysis.enums:
            return True
        if resolved.startswith("Option["):
            return self._comparable(resolved[7:-1])
        return False

    def _const_value(self, expr: dict[str, Any]) -> Any:
        kind = expr["kind"]
        if kind == "list_literal":
            values = [self._const_value(item) for item in expr["items"]]
            return values if all(value is not None for value in values) else None
        if kind in {"int_literal", "string_literal", "bool_literal"}:
            return expr.get("value")
        if kind == "unit_literal": return ()
        if kind == "group_expr": return self._const_value(expr["value"])
        if kind == "identifier_expr":
            symbol = self._lookup(expr["name"], expr)
            return symbol.constant_value
        if kind == "some_expr":
            value = self._const_value(expr["value"])
            return {"tag": "Some", "value": value} if value is not None else None
        if kind == "none_expr": return {"tag": "None"}
        if kind == "unary_expr":
            value = self._const_value(expr["value"])
            if value is None: return None
            return -value if expr["operator"] == "-" else not value
        if kind == "binary_expr":
            left, right = self._const_value(expr["left"]), self._const_value(expr["right"])
            if left is None or right is None: return None
            op = expr["operator"]
            try:
                return {"+": lambda: left + right, "-": lambda: left - right, "*": lambda: left * right,
                        "/": lambda: left // right, "==": lambda: left == right, "!=": lambda: left != right,
                        "<": lambda: left < right, "<=": lambda: left <= right, ">": lambda: left > right,
                        ">=": lambda: left >= right, "&&": lambda: left and right, "||": lambda: left or right}[op]()
            except (ZeroDivisionError, KeyError): return None
        return None

    def _bounded_length(self, expr: dict[str, Any]) -> int | None:
        if expr["kind"] == "list_literal":
            return len(expr["items"])
        value = self._const_value(expr)
        return len(value) if isinstance(value, list) else None


def analyze(ast: dict[str, Any]) -> Analysis:
    return SemanticAnalyzer(ast).analyze()
