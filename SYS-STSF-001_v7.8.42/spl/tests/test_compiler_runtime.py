#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations
import json
import sys

if not sys.flags.isolated:
    sys.stderr.write("ERR_STSF_PYTHON_ISOLATION: execute this package entrypoint directly; do not invoke it through python3.\n")
    raise SystemExit(78)
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "prg"))

from spl_core.compiler import canonical_json_bytes, check_source, compile_source
from spl_core.runtime import run_ir
from spl_core.stdlib import catalog_json

class SPLCompilerRuntimeTests(unittest.TestCase):
    def test_every_accepted_fixture(self):
        cases = json.loads((ROOT / "spl/fixtures/CONFORMANCE_CASES_v0.1.0.json").read_text())
        for item in cases["accepted"]:
            source = (ROOT / item["path"]).read_text()
            self.assertEqual(check_source(source, item["path"])["status"], "PASS")
            result = run_ir(compile_source(source, item["path"]), item["entry"], item["args"])
            self.assertEqual(result["result"], item["result"])
            self.assertEqual(result["state"], item["state"])
            self.assertEqual(result["output"], item["output"])

    def test_every_rejected_fixture(self):
        cases = json.loads((ROOT / "spl/fixtures/CONFORMANCE_CASES_v0.1.0.json").read_text())
        for item in cases["rejected"]:
            result = check_source((ROOT / item["path"]).read_text(), item["path"])
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["errors"][0]["code"], item["code"])

    def test_deterministic_ir(self):
        path = ROOT / "spl/examples/records_and_enums.spl"
        source = path.read_text()
        self.assertEqual(canonical_json_bytes(compile_source(source, str(path))), canonical_json_bytes(compile_source(source, str(path))))

    def test_common_catalog_matches_materialized_reference(self):
        expected = json.loads((ROOT / "spl/stdlib/SPL-COMMON-FUNCTIONS-001_v0.1.0.json").read_text())
        self.assertEqual(expected, catalog_json())

if __name__ == "__main__":
    unittest.main(verbosity=2)
