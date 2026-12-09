#!/usr/bin/env python3
"""PRG-CMP-001_v0.1.2: CMP layer callable map for STSF core."""
from pathlib import Path

PROGRAM_ID = "PRG-CMP-001"
PROGRAM_VERSION = "0.1.2"
IMPLEMENTS_STD = "STD-CMP-001_v0.1.2"
USES_SPL = "SPL-CMP-001_v0.1.2"

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_BINDINGS = [
    "std/STD-CMP-001_v0.1.2.txt",
    "prg/PRG-CMP-001_v0.1.2.py",
    "spl/SPL-CMP-001_v0.1.2.txt",
    "cmp.py",
]

def component_status(root: Path | None = None) -> tuple[bool, list[str]]:
    root = root or ROOT
    missing = [p for p in REQUIRED_BINDINGS if not (root / p).exists()]
    return (not missing, missing)

def describe() -> str:
    ok, missing = component_status()
    lines = [
        "CMP layer: callable component surface below STD, PRG, and SPL authority.",
        f"implements={IMPLEMENTS_STD}",
        f"uses={USES_SPL}",
        "status=PASS" if ok else "status=FAIL",
    ]
    for item in missing:
        lines.append(f"missing={item}")
    return "\n".join(lines)

if __name__ == "__main__":
    print(describe())
