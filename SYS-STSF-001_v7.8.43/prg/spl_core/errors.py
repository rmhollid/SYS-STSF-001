"""Deterministic SPL compiler and runtime errors."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SourceLocation:
    line: int
    column: int

    def render(self) -> str:
        return f"{self.line}:{self.column}"


class SPLError(Exception):
    code = "ERR-PRG-SPL-010"

    def __init__(self, message: str, location: SourceLocation | None = None):
        self.message = message
        self.location = location
        rendered = f"{self.code}: {message}"
        if location is not None:
            rendered += f" at {location.render()}"
        super().__init__(rendered)

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {"code": self.code, "message": self.message}
        if self.location is not None:
            result["line"] = self.location.line
            result["column"] = self.location.column
        return result


class SPLLexError(SPLError):
    code = "ERR-PRG-SPL-001"


class SPLParseError(SPLError):
    code = "ERR-PRG-SPL-002"


class SPLDeclarationError(SPLError):
    code = "ERR-PRG-SPL-003"


class SPLFunctionError(SPLError):
    code = "ERR-PRG-SPL-004"


class SPLValidationError(SPLError):
    code = "ERR-PRG-SPL-005"


class SPLBoundedLoopError(SPLError):
    code = "ERR-PRG-SPL-006"


class SPLTypeError(SPLError):
    code = "ERR-PRG-SPL-007"


class SPLCallError(SPLError):
    code = "ERR-PRG-SPL-008"


class SPLEffectError(SPLError):
    code = "ERR-PRG-SPL-009"


class SPLAmbiguousParseError(SPLError):
    code = "ERR-PRG-SPL-011"


class SPLRuntimeError(SPLError):
    code = "ERR-PRG-SPL-012"


class SPLDivisionByZero(SPLRuntimeError):
    code = "ERR-PRG-SPL-012-001"


class SPLIndexOutOfRange(SPLRuntimeError):
    code = "ERR-PRG-SPL-012-002"


class SPLExternalCallFailure(SPLRuntimeError):
    code = "ERR-PRG-SPL-012-003"


class SPLReject(SPLRuntimeError):
    code = "ERR-PRG-SPL-012-004"


class SPLValidationFailure(SPLRuntimeError):
    code = "ERR-PRG-SPL-012-005"
