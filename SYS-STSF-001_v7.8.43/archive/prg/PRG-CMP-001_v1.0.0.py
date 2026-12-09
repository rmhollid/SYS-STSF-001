"""PRG-CMP-001 v1.0.0 source binding.

Parent authority: std/STD-CMP-001_v1.0.0.txt
Runnable entrypoint: cmp.py
Runtime assembly: prg/cmp_runtime.py
Active host adapter: cmp/cmp
"""

IDENTIFIER = "PRG-CMP-001"
VERSION = "1.0.0"
STATUS = "DRAFT"
IMPLEMENTS_STD = "STD-CMP-001_v1.0.0"
USES_SPL = "SPL-CMP-001_v1.0.0"
ENTRYPOINT = "cmp.py"
ADAPTER = "cmp/cmp"

from prg.cmp_runtime import (
    CMPError, atomic_write, cmp, hash_bytes, invoke_host_adapter, main,
    read_payload, resolve_host_adapter, validate_job_id, validate_sha256,
)

__all__ = [
    "CMPError", "atomic_write", "cmp", "hash_bytes",
    "invoke_host_adapter", "main", "read_payload",
    "resolve_host_adapter", "validate_job_id", "validate_sha256",
]
