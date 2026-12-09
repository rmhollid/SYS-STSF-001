#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
if not sys.flags.isolated:
    raise SystemExit(78)
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
NESTED_REL = "tools/STD-VALIDATE-001_v0.1.5/manifest/MANIFEST.sha256"

def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def rebuild_root(root: Path) -> None:
    manifest = root / "MANIFEST.sha256"
    files = sorted(
        p.relative_to(root).as_posix() for p in root.rglob("*")
        if p.is_file() and not p.is_symlink() and p != manifest and "__pycache__" not in p.parts and p.suffix != ".pyc"
    )
    listing = [p for p in files if p != "MANIFEST.json"]
    metadata = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    metadata["files"] = listing
    (root / "MANIFEST.json").write_text(json.dumps(metadata,indent=2)+"\n",encoding="utf-8")
    files = sorted(
        p.relative_to(root).as_posix() for p in root.rglob("*")
        if p.is_file() and not p.is_symlink() and p != manifest and "__pycache__" not in p.parts and p.suffix != ".pyc"
    )
    manifest.write_text("".join(f"{sha(root / rel)}  {rel}\n" for rel in files),encoding="utf-8")

def run(root: Path) -> tuple[int,str]:
    p=subprocess.run([str(root/"stsf.py"),"validate"],cwd=root,capture_output=True,text=True,timeout=120,check=False)
    return p.returncode,p.stdout+p.stderr

def main() -> None:
    root_manifest=(ROOT/"MANIFEST.sha256").read_text(encoding="utf-8")
    root_json=json.loads((ROOT/"MANIFEST.json").read_text(encoding="utf-8"))
    assert NESTED_REL in root_manifest
    assert NESTED_REL in root_json["files"]
    with tempfile.TemporaryDirectory() as td:
        copied=Path(td)/ROOT.name; shutil.copytree(ROOT,copied)
        nested=copied/NESTED_REL
        nested.write_text(nested.read_text(encoding="utf-8")+"\n",encoding="utf-8")
        code,out=run(copied)
        assert code != 0 and f"MANIFEST_HASH_FAILURE:{NESTED_REL}" in out, out
    with tempfile.TemporaryDirectory() as td:
        copied=Path(td)/ROOT.name; shutil.copytree(ROOT,copied)
        nested=copied/NESTED_REL
        lines=nested.read_text(encoding="utf-8").splitlines()
        nested.write_text("\n".join(lines[:-1])+"\n",encoding="utf-8")
        rebuild_root(copied)
        code,out=run(copied)
        assert code != 0 and "NESTED_MANIFEST_COVERAGE_MISMATCH:STD-VALIDATE-001" in out, out
    with tempfile.TemporaryDirectory() as td:
        copied=Path(td)/ROOT.name; shutil.copytree(ROOT,copied)
        target=copied/"tools/STD-VALIDATE-001_v0.1.5/read me.txt"
        target.write_text(target.read_text(encoding="utf-8")+"tamper\n",encoding="utf-8")
        rebuild_root(copied)
        code,out=run(copied)
        assert code != 0 and "NESTED_MANIFEST_HASH_FAILURE:STD-VALIDATE-001:read me.txt" in out, out
    with tempfile.TemporaryDirectory() as td:
        copied=Path(td)/ROOT.name; shutil.copytree(ROOT,copied)
        rogue=copied/"tools/ROGUE/manifest/MANIFEST.sha256"; rogue.parent.mkdir(parents=True); rogue.write_text("",encoding="utf-8")
        rebuild_root(copied)
        code,out=run(copied)
        assert code != 0 and "NESTED_MANIFEST_UNREGISTERED:tools/ROGUE/manifest/MANIFEST.sha256" in out, out
    print("PASS")
if __name__ == "__main__": main()
