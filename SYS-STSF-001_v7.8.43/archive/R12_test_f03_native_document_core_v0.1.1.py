#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
"""Native/reference equivalence and truthful current-conformance boundaries."""
from pathlib import Path
import base64, copy, importlib.util, io, json, subprocess, sys, unittest
from contextlib import redirect_stdout
from unittest.mock import patch
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
LEGACY=ROOT/'tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py'
FIXTURE=ROOT/'tools/STD-VALIDATE-001_v0.1.5/fixtures/VALID_STSF_MINIMAL.txt'
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
native=load('f03_native',ROOT/'stsf.py');reference=load('f03_reference',LEGACY)
std=load('f03_std',ROOT/'std.py');spl=load('f03_spl',ROOT/'spl.py')
def b64(data):return base64.b64encode(data).decode('ascii')
def cli(*args):return subprocess.run([str(ROOT/'stsf.py'),*map(str,args)],capture_output=True,text=True,timeout=30)

class NativeDocumentTests(unittest.TestCase):
    def test_implementation_functions_are_local_and_legacy_version_explicit(self):
        self.assertEqual(native.STSF_VERSION,'7.8.23')
        self.assertEqual(native.STSF_TARGET_VERSION,'7.8.31')
        for name in ('parse_document','canonicalize_document','validate_document','canonical_json','classify_version_status','_shape_validation'):
            self.assertEqual(Path(getattr(native,name).__code__.co_filename),ROOT/'stsf.py')
        self.assertEqual(Path(native.run_validate_source_system.__code__.co_filename),ROOT/'stsf.py')

    def test_all_governed_document_outputs_equal_reference(self):
        paths=[FIXTURE,ROOT/native.PRIMARY_STANDARD_REL]
        paths+=sorted((ROOT/'std').glob('STD-*.txt'))
        paths+=sorted((ROOT/'spl').glob('SPL-*.txt'))
        for path in dict.fromkeys(paths):
            blob=b64(path.read_bytes())
            with self.subTest(document=str(path.relative_to(ROOT))):
                a=native.parse_document(blob);b=reference.parse_document(blob)
                self.assertEqual(a,b)
                for mode in ('standard','audit'):
                    self.assertEqual(native.canonicalize_document(a,a['structural_acceptance_status'],mode),reference.canonicalize_document(b,b['structural_acceptance_status'],mode))
                for mode in ('summary','standard','audit'):
                    for target in ('7.8.23','7.8.31'):
                        self.assertEqual(native.validate_document(blob,target,False,mode),reference.validate_document(blob,target,False,mode))

    def test_boundary_and_malformed_output_equivalence(self):
        raw=FIXTURE.read_bytes()
        blobs=['','@@@=',b64(b'\xff'),b64(b'\xef\xbb\xbf'+raw),b64(b'not an STSF document'),b64(raw.replace(b'# 2. PURPOSE_SCOPE',b'# 99. WRONG',1)),b64(raw.replace(b'COMPATIBILITY:',b'UNKNOWN_KEY:',1)),b64(raw.replace(b'\n',b'\r\n')),b64(raw.replace(b'\n',b'\r')),b64(raw.rstrip(b'\n'))]
        for blob in blobs:
            with self.subTest(prefix=blob[:12]):
                self.assertEqual(native.parse_document(blob),reference.parse_document(blob))
                for mode in ('summary','standard','audit'):
                    self.assertEqual(native.validate_document(blob,'7.8.23',False,mode),reference.validate_document(blob,'7.8.23',False,mode))

    def test_canonical_identity_survives_evaluation_and_line_endings(self):
        raw=FIXTURE.read_bytes();hashes=[]
        for data in (raw,raw.replace(b'\n',b'\r\n'),raw.replace(b'\n',b'\r'),raw.rstrip(b'\n')):
            parsed=native.parse_document(b64(data));result=native.canonicalize_document(parsed)
            hashes.append(result['canonical_hash'])
            for target,archival in (('7.8.23',False),('7.8.31',False),('7.8.23',True)):
                output=native.validate_document(b64(data),target,archival)['validation_result']
                self.assertEqual(output['canonical_hash'],hashes[-1])
        self.assertEqual(len(set(hashes)),1)

    def test_intrinsic_calls_do_not_call_legacy_or_host_adapters(self):
        blob=b64(FIXTURE.read_bytes())
        with patch.object(subprocess,'run',side_effect=AssertionError('external execution')),patch.object(Path,'read_bytes',side_effect=AssertionError('external read')):
            parsed=native.parse_document(blob)
            self.assertIn('canonical_hash',native.canonicalize_document(parsed))
            self.assertTrue(native._document_validation_succeeded(native.validate_document(blob)))

    def test_current_pass_requires_every_classification_and_hash(self):
        good=native.validate_document(b64(FIXTURE.read_bytes()),'7.8.23',False,'summary')
        self.assertTrue(native._document_validation_succeeded(good))
        expected={'structural_acceptance_status':'STRUCTURALLY_REJECTED','validity_classification':'INVALID','compliance_classification':'NON_COMPLIANT','exact_version_status':'MISMATCHED_VERSION','archival_status':'ARCHIVAL_ONLY','hash_computation_status':'NOT_ATTEMPTED','canonical_hash':'bad'}
        for key,bad in expected.items():
            value=copy.deepcopy(good);value['validation_summary_result'][key]=bad
            self.assertFalse(native._document_validation_succeeded(value),key)
        for value in (None,[],{}, {'validation_result':[]}, {'validation_summary_result':None}):
            self.assertFalse(native._document_validation_succeeded(value))

    def test_cli_default_governing_target_cannot_false_pass(self):
        result=cli('validate-document',ROOT/native.PRIMARY_STANDARD_REL,'--mode','summary')
        self.assertEqual(result.returncode,2,result.stderr)
        payload=json.loads(result.stdout)['validation_summary_result']
        self.assertEqual(payload['compliance_classification'],'NON_COMPLIANT')
        self.assertEqual(payload['exact_version_status'],'MISMATCHED_VERSION')

    def test_cli_legacy_explicit_target_and_archival(self):
        result=cli('validate-document',FIXTURE,'--mode','summary','--target-stsf-version','7.8.23')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertTrue(native._document_validation_succeeded(json.loads(result.stdout)))
        result=cli('validate-document',FIXTURE,'--target-stsf-version','7.8.23','--archival-mode')
        self.assertEqual(result.returncode,2,result.stderr)
        self.assertEqual(json.loads(result.stdout)['validation_result']['archival_status'],'ARCHIVAL_ONLY')

    def test_canonical_cli_and_controlled_missing_file(self):
        result=cli('canonical',FIXTURE,'--mode','audit')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout),reference.run_canonical(str(FIXTURE),canonical_evidence_mode='audit'))
        result=cli('validate-document',ROOT/'NOT_A_FILE')
        self.assertEqual(result.returncode,2)
        self.assertEqual(json.loads(result.stdout)['error'],'FileNotFoundError')
        self.assertNotIn('Traceback',result.stderr)

    def test_family_helpers_reject_exit_zero_nonconformance(self):
        good=native.validate_document(b64(FIXTURE.read_bytes()),'7.8.23',False,'summary')
        bad=copy.deepcopy(good);bad['validation_summary_result']['compliance_classification']='NON_COMPLIANT'
        for module in (std,spl):
            self.assertTrue(module._document_result_passed(subprocess.CompletedProcess([],0,json.dumps(good),'')))
            for body,code in ((json.dumps(bad),0),(json.dumps(good),2),('not JSON',0),('[]',0),('{}',0)):
                self.assertFalse(module._document_result_passed(subprocess.CompletedProcess([],code,body,'')))

    def test_std_aggregate_routes_to_native_with_explicit_target(self):
        bad=native.validate_document(b64((ROOT/native.PRIMARY_STANDARD_REL).read_bytes()),'7.8.31',False,'summary')
        commands=[]
        def run(command,**kwargs):
            commands.append(command)
            return subprocess.CompletedProcess(command,0,json.dumps(bad),'')
        with patch.object(std,'_verify_manifest',return_value=[]),patch.object(std.subprocess,'run',side_effect=run),redirect_stdout(io.StringIO()) as output:
            self.assertEqual(std.validate(),1)
        self.assertEqual(json.loads(output.getvalue())['status'],'FAIL')
        self.assertTrue(commands)
        for cmd in commands:
            self.assertEqual(cmd[:2],[str(ROOT/'stsf.py'),'validate-document'])
            self.assertEqual(cmd[-2:],['--target-stsf-version','7.8.31'])

if __name__=='__main__':unittest.main()
