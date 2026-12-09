"""PRG-CMP-001 v1.1.0 source binding.

Parent authority: std/STD-CMP-001_v1.1.1.txt
Runnable entrypoint: cmp.py
Runtime assembly: prg/cmp_runtime.py
Active host adapter: cmp/cmp
"""

IDENTIFIER = "PRG-CMP-001"
VERSION = "1.1.1"
STATUS = "DRAFT"
IMPLEMENTS_STD = "STD-CMP-001_v1.1.1"
USES_SPL = "SPL-CMP-001_v1.1.1"
ENTRYPOINT = "cmp.py"
ADAPTER = "cmp/cmp"
REQUIRED_OPERATIONS = ("cmp",)

from prg.cmp_runtime import cmp

__all__ = ["cmp"]

SPL_LANGUAGE_PATH = 'spl/SPL-CMP-001_v1.1.1.txt'
