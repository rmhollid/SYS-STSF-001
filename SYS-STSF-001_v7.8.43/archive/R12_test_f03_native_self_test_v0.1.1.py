#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
"""Native self-test migration preserves reference failures and package bytes."""
from pathlib import Path
import ast,hashlib,importlib.util,io,json,subprocess,sys,unittest
from contextlib import redirect_stdout
from unittest.mock import patch
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
LEGACY=ROOT/'tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py'
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
native=load('selftest_native',ROOT/'stsf.py');reference=load('selftest_reference',LEGACY)
def snapshot():return {p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in ROOT.rglob('*') if p.is_file()}

class NativeSelfTestMigration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before=snapshot()
        with patch.object(subprocess,'run',side_effect=AssertionError('self-test delegated externally')):
            cls.native_result=native.run_self_test()
        cls.legacy_result=reference.run_self_test()
        cls.after=snapshot()

    def test_self_test_and_read_only_helpers_are_native(self):
        for name in ('run_self_test','run_validate','run_canonical','run_manifest_verify','_sha256_file','_manifest_rows','_manifest_relative_path','_help_text_exposes_excluded','_copy_root_for_probe'):
            self.assertEqual(Path(getattr(native,name).__code__.co_filename),ROOT/'stsf.py')
        self.assertFalse(hasattr(native,'run_manifest_build'))

    def test_all_reference_probe_names_and_outcomes_retained(self):
        old=self.legacy_result['probes'];new=self.native_result['probes']
        self.assertEqual(len(old),102);self.assertEqual(len(new),103)
        self.assertEqual([(p['probe'],p['ok']) for p in new[:-1]],[(p['probe'],p['ok']) for p in old])
        self.assertEqual(new[-1]['probe'],'current_package_compliant');self.assertFalse(new[-1]['ok'])
        self.assertEqual(self.native_result['status'],'FAIL');self.assertFalse(self.native_result['ok'])
        self.assertEqual(sum(p['ok'] for p in new),101)

    def test_self_test_never_changes_package_bytes(self):
        self.assertEqual(self.before,self.after)
        self.assertFalse(list(ROOT.rglob('__pycache__')));self.assertFalse(list(ROOT.rglob('*.pyc')))

    def test_read_only_wrapper_results_equal_reference(self):
        fixture=ROOT/'tools/STD-VALIDATE-001_v0.1.5/fixtures/VALID_STSF_MINIMAL.txt'
        for mode in ('summary','standard','audit'):
            self.assertEqual(native.run_validate(str(fixture),mode),reference.run_validate(str(fixture),mode))
        for mode in ('standard','audit'):
            self.assertEqual(native.run_canonical(str(fixture),canonical_evidence_mode=mode),reference.run_canonical(str(fixture),canonical_evidence_mode=mode))

    def test_canonical_wrapper_refuses_emitted_file_writes(self):
        fixture=ROOT/'tools/STD-VALIDATE-001_v0.1.5/fixtures/VALID_STSF_MINIMAL.txt'
        with patch.object(Path,'write_text',side_effect=AssertionError('artifact write')):
            with self.assertRaises(ValueError):native.run_canonical(str(fixture),emit_ast=str(ROOT/'DO_NOT_CREATE.json'))
        self.assertFalse((ROOT/'DO_NOT_CREATE.json').exists())

    def test_cli_reports_native_identity_and_failed_status(self):
        result=subprocess.run([str(ROOT/'stsf.py'),'self-test'],capture_output=True,text=True,timeout=60)
        self.assertEqual(result.returncode,8,result.stderr);value=json.loads(result.stdout)
        self.assertEqual(value['package'],ROOT.name);self.assertEqual(value['package_version'],'7.8.35')
        self.assertEqual(value['stsf_version'],'7.8.23');self.assertEqual(value['governing_stsf_version'],'7.8.31')
        self.assertEqual(value['reference_probe_count'],102);self.assertEqual(len(value['probes']),103)
        self.assertEqual(value['status'],'FAIL')

    def test_self_test_admission_stops_execution(self):
        with patch.object(native,'_verify_manifest',return_value=['ADMISSION_FAILURE']),patch.object(native,'run_self_test',side_effect=AssertionError('ran after failed admission')),redirect_stdout(io.StringIO()) as output:
            self.assertEqual(native._self_test_command(),1)
        self.assertEqual(json.loads(output.getvalue())['gate'],'MANIFEST_FIRST')

    def test_seventeen_migrated_callers_preserve_all_assertions(self):
        paths=[p for p in (ROOT/'validation').glob('test_*_v0.1.1.py') if (ROOT/'archive'/p.name.replace('_v0.1.1.py','.py')).exists()]
        self.assertEqual(len(paths),17)
        for path in paths:
            original=ROOT/'archive'/path.name.replace('_v0.1.1.py','.py')
            assertions=lambda text:[ast.dump(n,include_attributes=False) for n in ast.walk(ast.parse(text)) if isinstance(n,ast.Assert)]
            self.assertEqual(assertions(path.read_text()),assertions(original.read_text()),path.name)
            self.assertIn('stsf.py',path.read_text())
            self.assertEqual(path.stat().st_mode & 0o111,original.stat().st_mode & 0o111,path.name)

if __name__=='__main__':unittest.main()
