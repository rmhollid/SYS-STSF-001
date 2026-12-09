#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations
import sys
if not sys.flags.isolated:
    sys.stderr.write("ERR_STSF_PYTHON_ISOLATION: execute this package entrypoint directly; do not invoke it through python3.\n")
    raise SystemExit(78)
import hashlib
import json
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
PACKAGE = "SYS-STSF-001_v7.8.44"
VERSION = "7.8.44"

def _verify_manifest(root: Path) -> list[str]:
    """Pin the local kernel bytes, then use its single admission implementation."""
    kernel = ROOT / "stsf.py"
    checksum = ROOT / "MANIFEST.sha256"
    if kernel.is_symlink() or not kernel.is_file() or checksum.is_symlink() or not checksum.is_file():
        return ["MANIFEST_KERNEL_UNSAFE"]
    try:
        rows = checksum.read_text(encoding="utf-8").splitlines()
        matches = [line.split("  ", 1)[0] for line in rows
                   if "  " in line and line.split("  ", 1)[1] == "stsf.py"]
        source = kernel.read_bytes()
        if len(matches) != 1 or len(matches[0]) != 64 or any(c not in "0123456789abcdef" for c in matches[0]) or hashlib.sha256(source).hexdigest() != matches[0]:
            return ["MANIFEST_HASH_FAILURE:stsf.py"]
        namespace = {"__name__": "stsf_admission", "__file__": str(kernel)}
        exec(compile(source, str(kernel), "exec"), namespace)
        return namespace["_verify_manifest"](root)
    except (OSError, UnicodeError, ValueError, SyntaxError, KeyError) as error:
        return ["MANIFEST_KERNEL_LOAD_FAILURE:" + type(error).__name__]



def main() -> int:
    errors = _verify_manifest(ROOT)
    if errors:
        sys.stderr.write(json.dumps({"layer":"CMP","status":"FAIL","gate":"MANIFEST_FIRST","errors":errors}, sort_keys=True) + "\n")
        return 1
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from prg.cmp_runtime import main as cmp_main
    return cmp_main(installation_root=ROOT)

if __name__ == "__main__":
    raise SystemExit(main())
