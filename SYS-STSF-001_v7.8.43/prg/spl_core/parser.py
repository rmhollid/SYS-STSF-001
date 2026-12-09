"""Deterministic recursive-descent parser for reconstructed SPL core."""
from __future__ import annotations

from typing import Any

from .errors import SPLParseError, SourceLocation
from .lexer import Token, lex
from .model import node, type_to_string


class Parser:
    def __init__(self, source: str):
        self.tokens = lex(source)
        self.index = 0
        self.allow_record_init = True

    def current(self) -> Token:
        return self.tokens[self.index]

    def peek(self, offset: int = 1) -> Token:
        pos = min(self.index + offset, len(self.tokens) - 1)
        return self.tokens[pos]

    def check(self, kind: str) -> bool:
        return self.current().kind == kind

    def match(self, *kinds: str) -> Token | None:
        if self.current().kind in kinds:
            token = self.current()
            self.index += 1
            return token
        return None

    def expect(self, kind: str, message: str | None = None) -> Token:
        token = self.current()
        if token.kind != kind:
            raise SPLParseError(message or f"expected {kind}, found {token.kind}", token.location)
        self.index += 1
        return token

    def qualified_ident(self) -> str:
        first = self.expect("IDENT", "expected identifier")
        parts = [str(first.value)]
        while self.match("."):
            parts.append(str(self.expect("IDENT", "expected identifier after '.'").value))
        return ".".join(parts)

    def ident_list(self) -> list[str]:
        result = [str(self.expect("IDENT").value)]
        while self.match(","):
            result.append(str(self.expect("IDENT").value))
        return result

    def parse(self) -> dict[str, Any]:
        module_token = self.expect("module", "source must begin with module declaration")
        module_name = self.qualified_ident()
        self.expect(";")
        imports: list[dict[str, Any]] = []
        exports: list[str] = []
        while self.check("import"):
            imports.append(self.import_decl())
        while self.check("export"):
            self.expect("export")
            self.expect("{")
            exports.extend(self.ident_list())
            self.expect("}")
            self.expect(";")
        declarations: list[dict[str, Any]] = []
        while not self.check("EOF"):
            declarations.append(self.declaration(module_scope=True))
        self.expect("EOF")
        if len(exports) != len(set(exports)):
            raise SPLParseError("duplicate export symbol", module_token.location)
        return node(
            "source_unit", module_token.line, module_token.column,
            module=module_name,
            imports=imports,
            exports=exports,
            declarations=declarations,
        )

    def import_decl(self) -> dict[str, Any]:
        token = self.expect("import")
        module_name = self.qualified_ident()
        self.expect("{")
        symbols = self.ident_list()
        self.expect("}")
        self.expect(";")
        if len(symbols) != len(set(symbols)):
            raise SPLParseError("duplicate imported symbol", token.location)
        return node("import_decl", token.line, token.column, module=module_name, symbols=symbols)

    def declaration(self, module_scope: bool) -> dict[str, Any]:
        token = self.current()
        if self.match("type"):
            if not module_scope:
                raise SPLParseError("type declarations are module-level only", token.location)
            name = str(self.expect("IDENT").value)
            self.expect("=")
            target = self.type_ref()
            self.expect(";")
            return node("type_alias_decl", token.line, token.column, name=name, target=target)
        if self.match("record"):
            if not module_scope:
                raise SPLParseError("record declarations are module-level only", token.location)
            name = str(self.expect("IDENT").value)
            self.expect("{")
            fields: list[dict[str, str]] = []
            if not self.check("}"):
                while True:
                    field_name = str(self.expect("IDENT").value)
                    self.expect(":")
                    field_type = self.type_ref()
                    fields.append({"name": field_name, "type": field_type})
                    if not self.match(","):
                        break
            self.expect("}")
            if len({f["name"] for f in fields}) != len(fields):
                raise SPLParseError("duplicate record field", token.location)
            return node("record_decl", token.line, token.column, name=name, fields=fields)
        if self.match("enum"):
            if not module_scope:
                raise SPLParseError("enum declarations are module-level only", token.location)
            name = str(self.expect("IDENT").value)
            self.expect("{")
            variants = self.ident_list()
            self.expect("}")
            if len(set(variants)) != len(variants):
                raise SPLParseError("duplicate enum variant", token.location)
            return node("enum_decl", token.line, token.column, name=name, variants=variants)
        if self.match("state"):
            if not module_scope:
                raise SPLParseError("state declarations are module-level only", token.location)
            name = str(self.expect("IDENT").value)
            self.expect(":")
            declared_type = self.type_ref()
            self.expect("=")
            value = self.expression()
            self.expect(";")
            return node("state_decl", token.line, token.column, name=name, declared_type=declared_type, value=value)
        if self.match("const"):
            name = str(self.expect("IDENT").value)
            self.expect(":")
            declared_type = self.type_ref()
            self.expect("=")
            value = self.expression()
            self.expect(";")
            return node("const_decl", token.line, token.column, name=name, declared_type=declared_type, value=value, module_scope=module_scope)
        if self.check("pure") or self.check("effect"):
            if not module_scope:
                raise SPLParseError("nested function declarations are forbidden", token.location)
            return self.function_decl()
        if self.match("validate"):
            if not module_scope:
                raise SPLParseError("named validation declarations are module-level only", token.location)
            name = str(self.expect("IDENT", "module validation requires a name").value)
            clauses = self.validation_body()
            return node("validation_decl", token.line, token.column, name=name, clauses=clauses)
        raise SPLParseError(f"expected declaration, found {token.kind}", token.location)

    def function_decl(self) -> dict[str, Any]:
        kind_token = self.current()
        effect = str(self.match("pure", "effect").value)
        self.expect("fn")
        name = str(self.expect("IDENT").value)
        self.expect("(")
        parameters: list[dict[str, str]] = []
        if not self.check(")"):
            while True:
                pname = str(self.expect("IDENT").value)
                self.expect(":")
                ptype = self.type_ref()
                parameters.append({"name": pname, "type": ptype})
                if not self.match(","):
                    break
        self.expect(")")
        if len({p["name"] for p in parameters}) != len(parameters):
            raise SPLParseError("duplicate function parameter", kind_token.location)
        self.expect("->")
        return_type = self.type_ref()
        if self.match("external"):
            self.expect("verified")
            return node(
                "function_decl", kind_token.line, kind_token.column,
                effect=effect, name=name, parameters=parameters,
                return_type=return_type, external=True, body=None,
            )
        body = self.block()
        return node(
            "function_decl", kind_token.line, kind_token.column,
            effect=effect, name=name, parameters=parameters,
            return_type=return_type, external=False, body=body,
        )

    def type_ref(self) -> str:
        token = self.current()
        if self.match("Int", "Bool", "String", "Unit"):
            return str(token.kind)
        if self.match("List"):
            self.expect("[")
            item = self.type_ref()
            self.expect("]")
            return f"List[{item}]"
        if self.match("Option"):
            self.expect("[")
            item = self.type_ref()
            self.expect("]")
            return f"Option[{item}]"
        if self.match("IDENT"):
            return str(token.value)
        raise SPLParseError("expected type reference", token.location)

    def block(self) -> dict[str, Any]:
        token = self.expect("{")
        items: list[dict[str, Any]] = []
        terminal_seen = False
        while not self.check("}"):
            if self.check("EOF"):
                raise SPLParseError("unterminated block", token.location)
            if terminal_seen:
                raise SPLParseError("block item follows unconditional terminal statement", self.current().location)
            item = self.block_item()
            items.append(item)
            if item["kind"] in {"return_stmt", "reject_stmt"}:
                terminal_seen = True
        self.expect("}")
        return node("block", token.line, token.column, items=items)

    def block_item(self) -> dict[str, Any]:
        token = self.current()
        if self.check("const"):
            return self.declaration(module_scope=False)
        if self.match("let"):
            name = str(self.expect("IDENT").value)
            declared_type: str | None = None
            if self.match(":"):
                declared_type = self.type_ref()
            self.expect("=")
            value = self.expression()
            self.expect(";")
            return node("let_stmt", token.line, token.column, name=name, declared_type=declared_type, value=value)
        if self.match("return"):
            value = self.expression()
            self.expect(";")
            return node("return_stmt", token.line, token.column, value=value)
        if self.match("reject"):
            value = self.expression()
            self.expect(";")
            return node("reject_stmt", token.line, token.column, value=value)
        if self.match("if"):
            condition = self.expression_before_block()
            then_block = self.block()
            else_block = None
            if self.match("else"):
                else_block = self.block()
            return node("if_stmt", token.line, token.column, condition=condition, then_block=then_block, else_block=else_block)
        if self.match("bounded"):
            self.expect("[")
            bound = self.expression()
            self.expect("]")
            self.expect("for")
            name = str(self.expect("IDENT").value)
            self.expect("in")
            collection = self.expression_before_block()
            body = self.block()
            return node("bounded_for_stmt", token.line, token.column, bound=bound, name=name, collection=collection, body=body)
        if self.match("validate"):
            clauses = self.validation_body()
            return node("validation_stmt", token.line, token.column, clauses=clauses)
        if self.check("{"):
            return self.block()
        if self.check("IDENT") and self.peek().kind == "=":
            name = str(self.expect("IDENT").value)
            self.expect("=")
            value = self.expression()
            self.expect(";")
            return node("assign_stmt", token.line, token.column, name=name, value=value)
        expr = self.expression()
        self.expect(";")
        return node("expr_stmt", token.line, token.column, value=expr)

    def validation_body(self) -> list[dict[str, Any]]:
        self.expect("{")
        clauses: list[dict[str, Any]] = []
        ensure_seen = False
        while not self.check("}"):
            token = self.current()
            if self.match("require"):
                if ensure_seen:
                    raise SPLParseError("require clause may not follow ensure clause", token.location)
                value = self.expression()
                self.expect(";")
                clauses.append(node("require_clause", token.line, token.column, value=value))
            elif self.match("ensure"):
                ensure_seen = True
                value = self.expression()
                self.expect(";")
                clauses.append(node("ensure_clause", token.line, token.column, value=value))
            else:
                raise SPLParseError("validation block permits only require and ensure", token.location)
        self.expect("}")
        if not clauses:
            raise SPLParseError("validation block must contain at least one clause")
        return clauses

    def expression_before_block(self) -> dict[str, Any]:
        prior = self.allow_record_init
        self.allow_record_init = False
        try:
            return self.expression()
        finally:
            self.allow_record_init = prior

    def expression(self) -> dict[str, Any]:
        if self.check("if"):
            token = self.expect("if")
            condition = self.expression()
            self.expect("then")
            then_value = self.expression()
            self.expect("else")
            else_value = self.expression()
            return node("if_expr", token.line, token.column, condition=condition, then_value=then_value, else_value=else_value)
        if self.check("match"):
            return self.match_expression()
        return self.binary(1)

    PRECEDENCE = {
        "||": 1,
        "&&": 2,
        "==": 3, "!=": 3,
        "<": 4, "<=": 4, ">": 4, ">=": 4,
        "+": 5, "-": 5,
        "*": 6, "/": 6,
    }

    def binary(self, min_precedence: int) -> dict[str, Any]:
        left = self.unary()
        while self.current().kind in self.PRECEDENCE and self.PRECEDENCE[self.current().kind] >= min_precedence:
            token = self.current()
            self.index += 1
            precedence = self.PRECEDENCE[token.kind]
            right = self.binary(precedence + 1)
            left = node("binary_expr", token.line, token.column, operator=token.kind, left=left, right=right)
        return left

    def unary(self) -> dict[str, Any]:
        token = self.current()
        if self.match("-", "!"):
            return node("unary_expr", token.line, token.column, operator=token.kind, value=self.unary())
        return self.postfix()

    def postfix(self) -> dict[str, Any]:
        value = self.primary()
        while True:
            token = self.current()
            if self.match("("):
                args: list[dict[str, Any]] = []
                if not self.check(")"):
                    args.append(self.expression())
                    while self.match(","):
                        args.append(self.expression())
                self.expect(")")
                value = node("call_expr", token.line, token.column, callee=value, arguments=args)
            elif self.match("."):
                name = str(self.expect("IDENT").value)
                value = node("field_expr", token.line, token.column, receiver=value, field=name)
            elif self.match("["):
                index = self.expression()
                self.expect("]")
                value = node("index_expr", token.line, token.column, receiver=value, index=index)
            else:
                break
        return value

    def primary(self) -> dict[str, Any]:
        token = self.current()
        if self.match("INT"):
            return node("int_literal", token.line, token.column, value=token.value)
        if self.match("STRING"):
            return node("string_literal", token.line, token.column, value=token.value)
        if self.match("true", "false"):
            return node("bool_literal", token.line, token.column, value=token.kind == "true")
        if self.match("None"):
            return node("none_expr", token.line, token.column)
        if self.match("Some"):
            self.expect("(")
            value = self.expression()
            self.expect(")")
            return node("some_expr", token.line, token.column, value=value)
        if self.match("("):
            if self.match(")"):
                return node("unit_literal", token.line, token.column)
            value = self.expression()
            self.expect(")")
            return node("group_expr", token.line, token.column, value=value)
        if self.match("["):
            items: list[dict[str, Any]] = []
            if not self.check("]"):
                items.append(self.expression())
                while self.match(","):
                    items.append(self.expression())
            self.expect("]")
            return node("list_literal", token.line, token.column, items=items)
        if self.match("IDENT"):
            name = str(token.value)
            if self.allow_record_init and self.match("{"):
                fields: list[dict[str, Any]] = []
                if not self.check("}"):
                    while True:
                        field = str(self.expect("IDENT").value)
                        self.expect(":")
                        value = self.expression()
                        fields.append({"name": field, "value": value})
                        if not self.match(","):
                            break
                self.expect("}")
                if len({f["name"] for f in fields}) != len(fields):
                    raise SPLParseError("duplicate record initializer field", token.location)
                return node("record_init_expr", token.line, token.column, type_name=name, fields=fields)
            return node("identifier_expr", token.line, token.column, name=name)
        raise SPLParseError(f"expected expression, found {token.kind}", token.location)

    def match_expression(self) -> dict[str, Any]:
        token = self.expect("match")
        scrutinee = self.expression_before_block()
        self.expect("{")
        cases: list[dict[str, Any]] = []
        while self.match("case"):
            ptoken = self.current()
            if self.match("None"):
                pattern = {"kind": "none_pattern"}
            elif self.match("Some"):
                self.expect("(")
                binding = str(self.expect("IDENT").value)
                self.expect(")")
                pattern = {"kind": "some_pattern", "binding": binding}
            else:
                variant = str(self.expect("IDENT", "expected match pattern").value)
                pattern = {"kind": "enum_pattern", "variant": variant}
            self.expect("=>")
            value = self.expression()
            self.expect(";")
            cases.append(node("match_case", ptoken.line, ptoken.column, pattern=pattern, value=value))
        self.expect("}")
        if not cases:
            raise SPLParseError("match expression requires at least one case", token.location)
        return node("match_expr", token.line, token.column, scrutinee=scrutinee, cases=cases)


def parse(source: str) -> dict[str, Any]:
    return Parser(source).parse()
