from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path


def submit_chunk(cmp_entrypoint: Path, job_id: str, payload_path: Path, output_path: Path) -> dict[str, str]:
    """Submit one already context-minimized program payload chunk."""
    digest = hashlib.sha256(payload_path.read_bytes()).hexdigest()
    completed = subprocess.run(
        [
            str(cmp_entrypoint),
            "cmp",
            "--job-id",
            job_id,
            "--payload",
            str(payload_path),
            "--sha256",
            digest,
            "--output",
            str(output_path),
        ],
        cwd=cmp_entrypoint.resolve().parent,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=35,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.strip())
    receipt = json.loads(completed.stdout)
    if set(receipt) != {"job_id", "payload", "sha256"}:
        raise RuntimeError("invalid CMP receipt")
    if receipt["job_id"] != job_id:
        raise RuntimeError("CMP job_id mismatch")
    if receipt["payload"] != str(output_path):
        raise RuntimeError("CMP payload path mismatch")
    actual = hashlib.sha256(output_path.read_bytes()).hexdigest()
    if receipt["sha256"] != actual:
        raise RuntimeError("output hash mismatch")
    return receipt
