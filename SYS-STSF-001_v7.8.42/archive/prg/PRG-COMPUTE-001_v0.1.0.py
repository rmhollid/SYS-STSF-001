"""PRG-COMPUTE-001 v0.1.0 source binding.

Parent authority: std/STD-COMPUTE-001_v1.0.0.txt
Runnable entrypoint: cmp.py
Runtime assembly: prg/compute_runtime.py
"""

IDENTIFIER = "PRG-COMPUTE-001"
VERSION = "0.1.0"
STATUS = "DRAFT"
IMPLEMENTS_STD = "STD-COMPUTE-001_v1.0.0"
USES_SPL = "SPL-COMPUTE-PYTHON-001_v0.1.0"

from prg.compute_runtime import (
    ComputeError,
    atomic_write,
    compute,
    hash_bytes,
    invoke_host_adapter,
    main,
    read_payload,
    resolve_host_adapter,
    validate_job_id,
    validate_sha256,
)

__all__ = [
    "ComputeError",
    "atomic_write",
    "compute",
    "hash_bytes",
    "invoke_host_adapter",
    "main",
    "read_payload",
    "resolve_host_adapter",
    "validate_job_id",
    "validate_sha256",
]
