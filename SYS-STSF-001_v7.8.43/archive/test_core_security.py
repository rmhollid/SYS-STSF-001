#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys

if not sys.flags.isolated:
    sys.stderr.write("ERR_STSF_PYTHON_ISOLATION: execute this package entrypoint directly; do not invoke it through python3.\n")
    raise SystemExit(78)
sys.dont_write_bytecode = True
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def run() -> None:
    prg = _load(ROOT / "prg/PRG-PRG-001_v0.2.1.py", "prg_prg_test")
    report = prg.execute(ROOT, "PRG", "report")
    assert report["identifier"] == "PRG-PRG-001"
    try:
        prg.execute(ROOT, "/tmp/unregistered.py", "report")
    except RuntimeError as exc:
        assert "UNREGISTERED" in str(exc)
    else:
        raise AssertionError("arbitrary PRG path accepted")

    spl = _load(ROOT / "prg/PRG-SPL-001_v0.3.1.py", "prg_spl_test")
    result = spl.execute_binding(ROOT, "STSF", ["describe"])
    assert result.returncode == 0 and "SYS-STSF-001_v0.1.51" in result.stdout
    try:
        spl.execute_binding(ROOT, "stsf.py", ["describe"])
    except RuntimeError as exc:
        assert "UNREGISTERED" in str(exc)
    else:
        raise AssertionError("arbitrary SPL entrypoint accepted")

    validator = _load(ROOT / "tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py", "prg_validate_archival_test")

    # Generic source-system adapter validates both its own package and the containing STSF core from package-local descriptors.
    own_source = validator.run_validate_source_system(str(ROOT / "tools/STD-VALIDATE-001_v0.1.5"))["source_system_result"]
    assert own_source["source_system_validity_classification"] == "VALID", own_source["defects"]
    core_source = validator.run_validate_source_system(str(ROOT))["source_system_result"]
    assert core_source["source_system_validity_classification"] == "VALID", core_source["defects"]
    assert core_source["source_system_compliance_classification"] == "COMPLIANT", core_source["defects"]
    assert core_source["parent_document_validation_result"]["compliance_classification"] == "COMPLIANT"
    assert core_source["spl_document_validation_result"]["validity_classification"] == "VALID"

    with tempfile.TemporaryDirectory() as tmp:
        copied_root = Path(tmp) / "SYS-STSF-001_v0.1.51"
        shutil.copytree(ROOT, copied_root)
        binding_path = copied_root / "SOURCE_SYSTEM_BINDING.json"
        binding = __import__("json").loads(binding_path.read_text(encoding="utf-8"))
        binding["parent_standard_path"] = "std/DOES-NOT-EXIST.txt"
        binding_path.write_text(__import__("json").dumps(binding, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        rejected = validator.run_validate_source_system(str(copied_root))["source_system_result"]
        assert rejected["source_system_compliance_classification"] == "NON_COMPLIANT"
        assert any(d["error_code"] == "ERR_STSF_OPERATOR_ROOT" for d in rejected["defects"])

    archival = validator.classify_version_status({"COMPATIBILITY": "STSF==7.8.23", "IDENTIFIER": "STD-PRG-001", "VERSION": "0.3.1"}, "7.8.23", True)
    assert archival == {"exact_version_status": "EXACT_VERSION", "archival_status": "ARCHIVAL_ONLY"}
    archival_bytes_base64 = validator._encode_document_bytes_base64((ROOT / "std/STD-STSF-004_v7.8.23_reconstructed.txt").read_bytes())
    archival_document = validator.validate_document(archival_bytes_base64, "7.8.23", True)["validation_result"]
    assert archival_document["exact_version_status"] == "EXACT_VERSION"
    assert archival_document["archival_status"] == "ARCHIVAL_ONLY"
    assert archival_document["validity_classification"] == "VALID"
    assert archival_document["compliance_classification"] == "NON_COMPLIANT"
    assert not archival_document["defects"]

    with tempfile.TemporaryDirectory() as tmp:
        temp = Path(tmp)
        copied = temp / "SYS-STSF-001_v0.1.51"
        shutil.copytree(ROOT, copied)
        marker = temp / "executed.marker"
        target = copied / "prg/PRG-PRG-001_v0.2.1.py"
        with target.open("a", encoding="utf-8") as handle:
            handle.write(f'\nfrom pathlib import Path as _TamperPath\n_TamperPath({str(marker)!r}).write_text("EXECUTED")\n')

        prg_result = subprocess.run([str(copied / "prg.py"), "validate"], cwd=copied, capture_output=True, text=True, check=False)
        assert prg_result.returncode != 0
        assert not marker.exists(), "prg.py executed tampered binding before manifest failure"
        assert "MANIFEST" in prg_result.stdout

        stsf_result = subprocess.run([str(copied / "stsf.py"), "validate"], cwd=copied, capture_output=True, text=True, check=False)
        assert stsf_result.returncode != 0
        assert not marker.exists(), "stsf.py executed tampered binding before manifest failure"
        assert "MANIFEST" in stsf_result.stdout


    # Canonical executable entrypoints must ignore inherited Python import state before package code begins.
    with tempfile.TemporaryDirectory() as tmp:
        temp = Path(tmp)
        hostile = temp / "hostile"
        hostile.mkdir()
        marker_json = temp / "json.marker"
        marker_site = temp / "site.marker"
        (hostile / "json.py").write_text(
            "from pathlib import Path\nPath(" + repr(str(marker_json)) + ").write_text('EXECUTED')\n",
            encoding="utf-8",
        )
        (hostile / "sitecustomize.py").write_text(
            "from pathlib import Path\nPath(" + repr(str(marker_site)) + ").write_text('EXECUTED')\n",
            encoding="utf-8",
        )
        poisoned = {**__import__("os").environ, "PYTHONPATH": str(hostile), "PYTHONHOME": str(hostile)}
        probes = [
            ([str(ROOT / "stsf.py"), "describe"], 0),
            ([str(ROOT / "std.py"), "describe"], 0),
            ([str(ROOT / "prg.py"), "describe"], 0),
            ([str(ROOT / "spl.py"), "describe"], 0),
            ([str(ROOT / "cmp.py"), "--help"], 0),
            ([str(ROOT / "tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py"), "--help"], 0),
        ]
        for command, expected in probes:
            completed = subprocess.run(command, cwd=ROOT, env=poisoned, capture_output=True, text=True, timeout=30, check=False)
            assert completed.returncode == expected, (command, completed.stdout, completed.stderr)
            assert not marker_json.exists() and not marker_site.exists(), f"inherited import state executed for {command[0]}"

        # Package-created SPL execution must also discard caller import state.
        previous_pythonpath = __import__("os").environ.get("PYTHONPATH")
        __import__("os").environ["PYTHONPATH"] = str(hostile)
        try:
            isolated_result = spl.execute_binding(ROOT, "STSF", ["describe"])
        finally:
            if previous_pythonpath is None:
                __import__("os").environ.pop("PYTHONPATH", None)
            else:
                __import__("os").environ["PYTHONPATH"] = previous_pythonpath
        assert isolated_result.returncode == 0, isolated_result.stderr
        assert not marker_json.exists() and not marker_site.exists(), "package-created subprocess inherited import state"

        # Non-isolated invocation is explicitly rejected under a clean interpreter environment.
        rejected = subprocess.run(
            [sys.executable, str(ROOT / "stsf.py"), "describe"],
            cwd=ROOT,
            env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
            capture_output=True, text=True, timeout=20, check=False,
        )
        assert rejected.returncode == 78
        assert "ERR_STSF_PYTHON_ISOLATION" in rejected.stderr

    print("PASS")


if __name__ == "__main__":
    run()
