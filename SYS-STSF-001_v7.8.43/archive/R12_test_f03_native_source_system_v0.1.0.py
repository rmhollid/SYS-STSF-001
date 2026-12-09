#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
"""Source-system port equivalence, host boundaries and truthful exit status."""
from pathlib import Path
import base64,copy,importlib.util,io,json,subprocess,sys,unittest
from contextlib import redirect_stdout
from unittest.mock import patch
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
LEGACY=ROOT/'tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py'
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
native=load('source_native',ROOT/'stsf.py');reference=load('source_reference',LEGACY)
BINDING=json.loads((ROOT/'SOURCE_SYSTEM_BINDING.json').read_text())
SOURCE=native.build_source_system_input(ROOT,BINDING)
def cli(*args,input=None):
    return subprocess.run([str(ROOT/'stsf.py'),'validate-source-system',*map(str,args)],input=input,capture_output=True,text=True,timeout=30)
def compare(payload):
    return native.validate_source_system_input(copy.deepcopy(payload)),reference.validate_source_system_input(copy.deepcopy(payload))

class NativeSourceSystemTests(unittest.TestCase):
    def test_source_implementation_is_local(self):
        names=['_rel_path_safe','_iter_regular_files','_source_rule_id_for_code','_failure','_binding_defect','load_source_system_binding','_source_path_safe','_source_text_sha256','build_source_system_input','_spl_declared_source_paths','_spl_inventory_binding_defects','validate_source_system_input','run_validate_source_system']
        for name in names:self.assertEqual(Path(getattr(native,name).__code__.co_filename),ROOT/'stsf.py')
        self.assertEqual(native.STSF_VERSION,'7.8.23');self.assertEqual(native.STSF_TARGET_VERSION,'7.8.31')

    def test_host_capture_and_descriptor_equal_reference_for_regular_root(self):
        self.assertEqual(SOURCE,reference.build_source_system_input(ROOT,BINDING))
        self.assertEqual(native.load_source_system_binding(ROOT),reference.load_source_system_binding(ROOT))
        self.assertGreater(len(SOURCE['file_inventory']),300)
        for role in ('operator_entrypoint','human_access_document'):
            self.assertEqual(sum(e['file_role']==role for e in SOURCE['file_inventory']),1)

    def test_native_default_root_is_kernel_directory(self):
        self.assertEqual(native.run_validate_source_system(),reference.run_validate_source_system(str(ROOT)))
        self.assertEqual(native.run_validate_source_system(str(ROOT)),reference.run_validate_source_system(str(ROOT)))

    def test_logical_outputs_equal_reference_across_closed_inventory_negatives(self):
        variants=[SOURCE,{},None,[],{'extra':'undeclared'}]
        def mutated(edit):
            value=copy.deepcopy(SOURCE);edit(value);variants.append(value)
        mutated(lambda x:x.update(prg_source_path='unexpected'))
        mutated(lambda x:x['file_inventory'].append(copy.deepcopy(x['file_inventory'][0])))
        mutated(lambda x:x.update(file_inventory=[e for e in x['file_inventory'] if e['path']!=x['parent_standard_path']]))
        mutated(lambda x:x.update(file_inventory=[e for e in x['file_inventory'] if e['file_role']!='cmp_component']))
        mutated(lambda x:next(e for e in x['file_inventory'] if e['file_role']=='cmp_component').update(hash_value='0'*64))
        mutated(lambda x:next(e for e in x['file_inventory'] if e['file_role']=='prg_source').update(content_bytes_base64='@@@'))
        mutated(lambda x:next(e for e in x['file_inventory'] if e['file_role']=='spl_language').update(content_bytes_base64='/w==',hash_value='0'*64))
        mutated(lambda x:x.update(archival_mode=True))
        mutated(lambda x:x.update(target_stsf_version='7.8.23'))
        mutated(lambda x:x.update(materialized_integral_surface_paths=['../bad']))
        mutated(lambda x:x['file_inventory'][0].update(path='../bad'))
        for index,payload in enumerate(variants):
            with self.subTest(index=index):
                a,b=compare(payload);self.assertEqual(a,b)
                self.assertFalse(native._source_system_validation_succeeded(a))

    def test_logical_validator_uses_only_supplied_bytes(self):
        expected=reference.validate_source_system_input(SOURCE)
        original=copy.deepcopy(SOURCE)
        with patch.object(Path,'read_bytes',side_effect=AssertionError('host read')),patch.object(Path,'read_text',side_effect=AssertionError('host read')),patch.object(subprocess,'run',side_effect=AssertionError('process execution')):
            self.assertEqual(native.validate_source_system_input(SOURCE),expected)
        self.assertEqual(SOURCE,original)

    def test_root_symlink_rejected_before_resolve_or_read(self):
        with patch.object(Path,'is_symlink',return_value=True),patch.object(Path,'resolve',side_effect=AssertionError('followed symlink')),patch.object(Path,'read_bytes',side_effect=AssertionError('read symlink target')):
            with self.assertRaises(ValueError):native.build_source_system_input('symbolic-root',BINDING)
            result=native.run_validate_source_system('symbolic-root')['source_system_result']
        self.assertEqual(result['source_system_compliance_classification'],'NON_COMPLIANT')
        self.assertTrue(any('ERR_STSF_VALIDATE_ROOT_MISSING' in d['observed'] for d in result['defects']))

    def test_cli_default_output_equals_native_api_and_fails_truthfully(self):
        result=cli();self.assertEqual(result.returncode,3,result.stderr)
        self.assertEqual(json.loads(result.stdout),native.run_validate_source_system())
        result=cli(ROOT);self.assertEqual(result.returncode,3,result.stderr)
        self.assertEqual(json.loads(result.stdout),reference.run_validate_source_system(str(ROOT)))

    def test_cli_logical_stdin_matches_reference(self):
        result=cli('--input-json','-',input=json.dumps(SOURCE));self.assertEqual(result.returncode,3,result.stderr)
        self.assertEqual(json.loads(result.stdout),reference.validate_source_system_input(SOURCE))

    def test_cli_null_is_logical_rejection_and_does_not_inventory(self):
        with patch.object(native,'_verify_manifest',return_value=[]),patch.object(native,'build_source_system_input',side_effect=AssertionError('host inventory')),patch.object(sys,'stdin',io.TextIOWrapper(io.BytesIO(b'null'),encoding='utf-8')),redirect_stdout(io.StringIO()) as output:
            self.assertEqual(native._source_system_command(['validate-source-system','--input-json','-']),3)
        self.assertEqual(json.loads(output.getvalue()),reference.validate_source_system_input(None))

    def test_cli_malformed_json_and_bad_role_are_controlled_failures(self):
        result=cli('--input-json','-',input='{');self.assertEqual(result.returncode,3)
        self.assertEqual(json.loads(result.stdout)['error'],'JSONDecodeError')
        payload=copy.deepcopy(SOURCE);payload['file_inventory'][0]['file_role']=[]
        result=cli('--input-json','-',input=json.dumps(payload));self.assertEqual(result.returncode,3)
        self.assertEqual(json.loads(result.stdout)['error'],'TypeError');self.assertNotIn('Traceback',result.stderr)

    def test_known_malformed_role_defect_is_not_claimed_repaired(self):
        payload=copy.deepcopy(SOURCE);payload['file_inventory'][0]['file_role']=[]
        for module in (native,reference):
            with self.assertRaises(TypeError):module.validate_source_system_input(copy.deepcopy(payload))

    def test_known_nested_path_parser_remains_reference_equivalent(self):
        raw=b'This binding is subordinate to `std/nested/STD-X.txt` and `prg/nested/PRG-X.py`.'
        self.assertEqual(native._spl_declared_source_paths(raw),reference._spl_declared_source_paths(raw))
        self.assertNotEqual(native._spl_declared_source_paths(raw),(['std/nested/STD-X.txt'],['prg/nested/PRG-X.py']))

    def test_current_conformance_requires_source_and_document_results(self):
        fixture=ROOT/'tools/STD-VALIDATE-001_v0.1.5/fixtures/VALID_STSF_MINIMAL.txt'
        doc=native.validate_document(base64.b64encode(fixture.read_bytes()).decode())['validation_result']
        good={'source_system_result':{'source_system_validity_classification':'VALID','source_system_compliance_classification':'COMPLIANT','defects':[],'parent_document_validation_result':doc,'governing_document_validation_results':[{'path':'std/FIXTURE.txt','validation_result':doc}]}}
        self.assertTrue(native._source_system_validation_succeeded(good))
        for key,bad in [('source_system_validity_classification','INVALID'),('source_system_compliance_classification','NON_COMPLIANT'),('defects',[{}]),('parent_document_validation_result',{}),('governing_document_validation_results',[]),('governing_document_validation_results',[{}])]:
            value=copy.deepcopy(good);value['source_system_result'][key]=bad
            self.assertFalse(native._source_system_validation_succeeded(value),key)
        for value in (None,[],{}, {'source_system_result':[]}):self.assertFalse(native._source_system_validation_succeeded(value))

    def test_cli_json_input_is_bounded_and_admission_runs_first(self):
        with patch.object(native,'_verify_manifest',return_value=[]),patch.object(native,'MAX_FILE_BYTES_VALIDATE',4),patch.object(sys,'stdin',io.TextIOWrapper(io.BytesIO(b'12345'),encoding='utf-8')),redirect_stdout(io.StringIO()) as output:
            self.assertEqual(native._source_system_command(['validate-source-system','--input-json','-']),3)
        self.assertEqual(json.loads(output.getvalue())['error'],'ValueError')
        with patch.object(native,'_verify_manifest',return_value=['BOUNDARY_FAILURE']),patch.object(native,'run_validate_source_system',side_effect=AssertionError('ran after failed admission')),redirect_stdout(io.StringIO()) as output:
            self.assertEqual(native._source_system_command(['validate-source-system']),1)
        self.assertEqual(json.loads(output.getvalue())['gate'],'MANIFEST_FIRST')

    def test_missing_root_result_and_cli_mutual_exclusion(self):
        missing=str(ROOT/'NO_ROOT')
        self.assertEqual(native.run_validate_source_system(missing),reference.run_validate_source_system(missing))
        result=cli(ROOT,'--input-json','-',input='{}');self.assertEqual(result.returncode,2)
        self.assertNotIn('Traceback',result.stderr)

if __name__=='__main__':unittest.main()
