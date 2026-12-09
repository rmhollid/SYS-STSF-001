"""Deterministic tree-walking reference runtime for reconstructed SPL IR."""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Callable

from .compiler import compile_source
from .errors import (
    SPLDivisionByZero,
    SPLExternalCallFailure,
    SPLIndexOutOfRange,
    SPLReject,
    SPLRuntimeError,
    SPLValidationFailure,
)
from .stdlib import FunctionSpec, resolve_import


@dataclass
class ModuleState:
    state_bindings: dict[str, Any] = field(default_factory=dict)


@dataclass
class HostBinding:
    name: str
    function: Callable[..., Any]


class HostRegistry:
    def __init__(self) -> None:
        self._bindings: dict[str, HostBinding] = {}

    def register(self, name: str, function: Callable[..., Any]) -> None:
        if not name or name in self._bindings:
            raise ValueError(f"duplicate or invalid host binding: {name}")
        self._bindings[name] = HostBinding(name, function)

    def call(self, name: str, arguments: list[Any]) -> Any:
        binding = self._bindings.get(name)
        if binding is None:
            raise SPLExternalCallFailure(f"external verified function is not bound: {name}")
        try:
            return binding.function(*arguments)
        except SPLRuntimeError:
            raise
        except Exception as exc:
            raise SPLExternalCallFailure(f"host function {name} failed: {exc}") from exc


@dataclass
class RuntimeResult:
    module: str
    entry: str
    result: Any
    state: dict[str, Any]
    output: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": "PASS",
            "module": self.module,
            "entry": self.entry,
            "result": normalize_value(self.result),
            "state": normalize_value(self.state),
            "output": self.output,
        }


class _ReturnSignal(Exception):
    def __init__(self, value: Any):
        self.value = value


class Evaluator:
    def __init__(self, ir: dict[str, Any], host_registry: HostRegistry | None = None):
        self.ir = ir
        self.ast = ir["ast"]
        self.host_registry = host_registry or HostRegistry()
        self.module_state = ModuleState()
        self.constants: dict[str, Any] = {}
        self.functions: dict[str, dict[str, Any]] = {}
        self.imported: dict[str, FunctionSpec] = {}
        self.records: dict[str, list[str]] = {}
        self.enum_variants: dict[str, str] = {}
        self.output: list[str] = []

    def initialize(self) -> None:
        for imp in self.ast["imports"]:
            for name, spec in resolve_import(imp["module"], imp["symbols"]).items():
                self.imported[name] = spec
        for decl in self.ast["declarations"]:
            kind = decl["kind"]
            if kind == "record_decl":
                self.records[decl["name"]] = [field["name"] for field in decl["fields"]]
            elif kind == "enum_decl":
                for variant in decl["variants"]:
                    self.enum_variants[variant] = decl["name"]
            elif kind == "const_decl":
                self.constants[decl["name"]] = self.eval_expr(decl["value"], {})
            elif kind == "state_decl":
                self.module_state.state_bindings[decl["name"]] = self.eval_expr(decl["value"], {})
            elif kind == "function_decl":
                self.functions[decl["name"]] = decl

    def run(self, entry: str, arguments: list[Any]) -> RuntimeResult:
        self.initialize()
        if entry not in self.functions and entry not in self.imported:
            raise SPLRuntimeError(f"entry function not found: {entry}")
        parameters = (
            self.imported[entry].parameters if entry in self.imported
            else [parameter["type"] for parameter in self.functions[entry]["parameters"]]
        )
        if len(arguments) != len(parameters):
            raise SPLRuntimeError(f"arity mismatch for {entry}")
        for index, (argument, expected) in enumerate(zip(arguments, parameters), start=1):
            if not self.argument_matches_type(argument, expected):
                raise SPLRuntimeError(f"argument {index} for {entry} must be {expected}")
        result = self.call(entry, arguments)
        return RuntimeResult(self.ast["module"], entry, result, copy.deepcopy(self.module_state.state_bindings), list(self.output))

    def argument_matches_type(self, value: Any, expected: str) -> bool:
        analysis = self.ir["analysis"]
        if expected in analysis["aliases"]:
            return self.argument_matches_type(value, analysis["aliases"][expected])
        if expected == "T" and expected not in analysis["types"]:
            # Common functions use T as a generic type parameter.
            return True
        primitive = {"Int": int, "Bool": bool, "String": str, "Unit": type(None)}
        if expected in primitive:
            return type(value) is primitive[expected]
        if expected.startswith("List["):
            return isinstance(value, list) and all(
                self.argument_matches_type(item, expected[5:-1]) for item in value
            )
        if not isinstance(value, dict):
            return False
        if expected.startswith("Option["):
            return value == {"tag": "None"} or (
                value.keys() == {"tag", "value"} and value["tag"] == "Some"
                and self.argument_matches_type(value["value"], expected[7:-1])
            )
        if expected in analysis["enums"]:
            return (value.keys() == {"tag", "type", "variant"} and value["tag"] == "Enum"
                    and value["type"] == expected and value["variant"] in analysis["enums"][expected])
        fields = analysis["records"].get(expected)
        return (fields is not None and value.keys() == fields.keys() | {"tag", "type"}
                and value["tag"] == "Record" and value["type"] == expected
                and all(self.argument_matches_type(value[name], kind) for name, kind in fields.items()))

    def call(self, name: str, arguments: list[Any]) -> Any:
        if name in self.imported:
            spec = self.imported[name]
            if spec.module == "spl.core.io":
                self.output.append(str(arguments[0]))
                return None
            try:
                return spec.implementation(*arguments)
            except ZeroDivisionError as exc:
                raise SPLDivisionByZero("division by zero in common function") from exc
            except Exception as exc:
                raise SPLExternalCallFailure(f"common function {spec.qualified_name} failed: {exc}") from exc
        decl = self.functions.get(name)
        if decl is None:
            raise SPLRuntimeError(f"unknown function {name}")
        if len(arguments) != len(decl["parameters"]):
            raise SPLRuntimeError(f"arity mismatch for {name}")
        if decl["external"]:
            return self.host_registry.call(name, arguments)
        local = {parameter["name"]: value for parameter, value in zip(decl["parameters"], arguments)}
        before = copy.deepcopy(self.module_state.state_bindings)
        try:
            self.exec_block(decl["body"], local)
            result = None
        except _ReturnSignal as signal:
            result = signal.value
        if decl["effect"] == "pure" and before != self.module_state.state_bindings:
            raise SPLRuntimeError(f"pure function mutated ModuleState: {name}")
        return result

    def exec_block(self, block: dict[str, Any], local: dict[str, Any]) -> None:
        scope = dict(local)
        for item in block["items"]:
            self.exec_stmt(item, scope)
        local.clear(); local.update(scope)

    def exec_stmt(self, stmt: dict[str, Any], local: dict[str, Any]) -> None:
        kind = stmt["kind"]
        if kind in {"let_stmt", "const_decl"}:
            local[stmt["name"]] = self.eval_expr(stmt["value"], local)
            return
        if kind == "assign_stmt":
            if stmt["name"] not in self.module_state.state_bindings:
                raise SPLRuntimeError(f"assignment target is not state: {stmt['name']}")
            self.module_state.state_bindings[stmt["name"]] = self.eval_expr(stmt["value"], local)
            return
        if kind == "return_stmt":
            raise _ReturnSignal(self.eval_expr(stmt["value"], local))
        if kind == "reject_stmt":
            raise SPLReject(str(self.eval_expr(stmt["value"], local)))
        if kind == "if_stmt":
            branch = stmt["then_block"] if self.eval_expr(stmt["condition"], local) else stmt["else_block"]
            if branch is not None:
                self.exec_block(branch, local)
            return
        if kind == "bounded_for_stmt":
            bound = self.eval_expr(stmt["bound"], local)
            values = self.eval_expr(stmt["collection"], local)
            if not isinstance(bound, int) or bound < 0 or len(values) > bound:
                raise SPLRuntimeError("bounded loop runtime bound failure")
            for item in values:
                child = dict(local)
                child[stmt["name"]] = item
                self.exec_block(stmt["body"], child)
            return
        if kind == "validation_stmt":
            self.exec_validation(stmt["clauses"], local)
            return
        if kind == "expr_stmt":
            self.eval_expr(stmt["value"], local)
            return
        if kind == "block":
            self.exec_block(stmt, local)
            return
        raise SPLRuntimeError(f"unsupported statement {kind}")

    def exec_validation(self, clauses: list[dict[str, Any]], local: dict[str, Any]) -> None:
        for clause in clauses:
            if not self.eval_expr(clause["value"], local):
                raise SPLValidationFailure(f"{clause['kind']} evaluated false")

    def eval_expr(self, expr: dict[str, Any], local: dict[str, Any]) -> Any:
        kind = expr["kind"]
        if kind in {"int_literal", "string_literal", "bool_literal"}: return expr["value"]
        if kind == "unit_literal": return None
        if kind == "group_expr": return self.eval_expr(expr["value"], local)
        if kind == "identifier_expr":
            name = expr["name"]
            if name in local: return local[name]
            if name in self.constants: return self.constants[name]
            if name in self.module_state.state_bindings: return self.module_state.state_bindings[name]
            if name in self.enum_variants: return {"tag": "Enum", "type": self.enum_variants[name], "variant": name}
            if name in self.functions or name in self.imported: return {"tag": "Function", "name": name}
            raise SPLRuntimeError(f"unknown value {name}")
        if kind == "list_literal": return [self.eval_expr(item, local) for item in expr["items"]]
        if kind == "none_expr": return {"tag": "None"}
        if kind == "some_expr": return {"tag": "Some", "value": self.eval_expr(expr["value"], local)}
        if kind == "record_init_expr":
            value = {"tag": "Record", "type": expr["type_name"]}
            value.update({item["name"]: self.eval_expr(item["value"], local) for item in expr["fields"]})
            return value
        if kind == "unary_expr":
            value = self.eval_expr(expr["value"], local)
            return -value if expr["operator"] == "-" else not value
        if kind == "binary_expr":
            op = expr["operator"]
            left = self.eval_expr(expr["left"], local)
            if op == "&&": return bool(left) and bool(self.eval_expr(expr["right"], local))
            if op == "||": return bool(left) or bool(self.eval_expr(expr["right"], local))
            right = self.eval_expr(expr["right"], local)
            if op == "/":
                if right == 0: raise SPLDivisionByZero("integer division by zero")
                return left // right
            return {
                "+": lambda: left + right, "-": lambda: left - right, "*": lambda: left * right,
                "==": lambda: left == right, "!=": lambda: left != right,
                "<": lambda: left < right, "<=": lambda: left <= right,
                ">": lambda: left > right, ">=": lambda: left >= right,
            }[op]()
        if kind == "call_expr":
            callee = expr["callee"]
            if callee["kind"] != "identifier_expr": raise SPLRuntimeError("runtime call target must be named")
            return self.call(callee["name"], [self.eval_expr(arg, local) for arg in expr["arguments"]])
        if kind == "field_expr":
            receiver = self.eval_expr(expr["receiver"], local)
            if expr["field"] not in receiver: raise SPLRuntimeError(f"missing record field {expr['field']}")
            return receiver[expr["field"]]
        if kind == "index_expr":
            receiver, index = self.eval_expr(expr["receiver"], local), self.eval_expr(expr["index"], local)
            if index < 0 or index >= len(receiver): raise SPLIndexOutOfRange(f"index {index} out of range")
            return receiver[index]
        if kind == "if_expr":
            return self.eval_expr(expr["then_value"] if self.eval_expr(expr["condition"], local) else expr["else_value"], local)
        if kind == "match_expr":
            value = self.eval_expr(expr["scrutinee"], local)
            for case in expr["cases"]:
                pattern = case["pattern"]
                child = dict(local)
                matched = False
                if pattern["kind"] == "none_pattern": matched = value.get("tag") == "None"
                elif pattern["kind"] == "some_pattern" and value.get("tag") == "Some":
                    matched = True; child[pattern["binding"]] = value["value"]
                elif pattern["kind"] == "enum_pattern": matched = value.get("variant") == pattern["variant"]
                if matched: return self.eval_expr(case["value"], child)
            raise SPLRuntimeError("non-exhaustive match reached runtime")
        raise SPLRuntimeError(f"unsupported expression {kind}")


def normalize_value(value: Any) -> Any:
    if isinstance(value, tuple): return [normalize_value(item) for item in value]
    if isinstance(value, list): return [normalize_value(item) for item in value]
    if isinstance(value, dict): return {key: normalize_value(item) for key, item in sorted(value.items())}
    return value


def run_ir(ir: dict[str, Any], entry: str = "main", arguments: list[Any] | None = None, host_registry: HostRegistry | None = None) -> dict[str, Any]:
    return Evaluator(ir, host_registry).run(entry, arguments or []).to_dict()


def run_source(source: str, entry: str = "main", arguments: list[Any] | None = None, host_registry: HostRegistry | None = None, source_name: str = "<memory>") -> dict[str, Any]:
    return run_ir(compile_source(source, source_name), entry, arguments, host_registry)
