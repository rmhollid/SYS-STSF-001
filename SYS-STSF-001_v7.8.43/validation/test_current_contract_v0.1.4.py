#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
"""Current STSF conformance, typed boundaries, source binding and security."""
from pathlib import Path
import ast,base64,copy,hashlib,importlib.util,io,json,os,subprocess,sys,tempfile,unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
m=load('current_tests_kernel',ROOT/'stsf.py')
REG=json.loads((ROOT/'registry/PARENT_STANDARD_REGISTRY.json').read_text())
STD=ROOT/m.PRIMARY_STANDARD_REL
def encoded(raw):return base64.b64encode(raw).decode('ascii')
def mutate(payload,path,raw):
    e=next(e for e in payload['file_inventory'] if e['path']==path)
    e.update(content_bytes_base64=encoded(raw),hash_value=hashlib.sha256(raw).hexdigest())
def source_result(value):return m.validate_source_system_input(value)['source_system_result']
def snapshot():return {p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in ROOT.rglob('*') if p.is_file()}

class DocumentContracts(unittest.TestCase):
    def test_every_active_governed_document_is_current_compliant(self):
        for path in [ROOT/r['STD'] for r in REG['families'].values()]+[ROOT/r['SPL'] for r in REG['families'].values()]:
            value=m.run_validate(str(path))['validation_result']
            self.assertEqual(value['defects'],[],str(path));self.assertEqual(value['compliance_classification'],'COMPLIANT',str(path));self.assertEqual(value['exact_version_status'],'EXACT_VERSION')

    def test_closed_byte_boundary_and_strict_utf8(self):
        for blob in ('','@@@=',encoded(b'\xff')):
            out=m.validate_document(blob)['validation_result'];self.assertEqual(out['structural_acceptance_status'],'STRUCTURALLY_REJECTED');self.assertEqual(out['hash_computation_status'],'NOT_ATTEMPTED');self.assertEqual([d['rule_id'] for d in out['defects']],['VAL-STSF-024'])

    def test_canonical_modes_normalization_and_evaluation_independence(self):
        raw=STD.read_bytes();hashes=[]
        for data in (raw,raw.replace(b'\n',b'\r\n'),raw.replace(b'\n',b'\r'),raw.rstrip(b'\n')):
            parsed=m.parse_document(encoded(data));c=m.canonicalize_document(parsed)
            hashes.append(c['canonical_hash']);self.assertNotIn('normalized_document_text',c['canonical_ast_json'])
        self.assertEqual(len(set(hashes)),1)
        for mode in ('summary','standard','audit'):
            out=m.validate_document(encoded(raw),validation_output_mode=mode)
            result=out['validation_summary_result'] if mode=='summary' else out['validation_result']
            self.assertEqual(result['canonical_hash'],hashes[0]);self.assertEqual(result['canonical_evidence_mode'],mode)
            self.assertEqual('canonical_byte_sequence_hex' in result,mode=='audit')
        archive=m.validate_document(encoded(raw),archival_mode=True)['validation_result'];self.assertEqual(archive['validity_classification'],'VALID');self.assertEqual(archive['compliance_classification'],'NON_COMPLIANT');self.assertEqual(archive['canonical_hash'],hashes[0])
        with self.assertRaises(ValueError):m.run_canonical(str(STD),emit_ast=str(ROOT/'DO_NOT_WRITE'))

    def test_current_metadata_rejects_superseded_profile_and_unknown_keys(self):
        raw=STD.read_text()
        for changed in (raw.replace('STSF_CODEBASE_PROFILE','STSF_SELF_CONTAINED_SOURCE_SYSTEM_PROFILE'),raw.replace('# 2. PURPOSE_SCOPE','UNDECLARED: "x"\n\n# 2. PURPOSE_SCOPE')):
            self.assertEqual(m.validate_document(encoded(changed.encode()))['validation_result']['compliance_classification'],'NON_COMPLIANT')

    def test_canonical_metadata_contains_only_emitted_fields(self):
        path=ROOT/REG['families']['STSF']['SPL']
        raw=path.read_bytes();self.assertNotIn(b'CANONICAL_AUTHORITY_CONTAINERS:',raw);self.assertNotIn(b'CANONICAL_MATERIALIZED_SURFACE_PATHS:',raw)
        canonical=m.run_canonical(str(path))['canonical_ast_json']['metadata']
        self.assertNotIn('CANONICAL_AUTHORITY_CONTAINERS',canonical);self.assertNotIn('CANONICAL_MATERIALIZED_SURFACE_PATHS',canonical)

    def test_record_placement_and_rule_inventory(self):
        raw=STD.read_text();start=raw.index('requirement_record:\n');end=raw.index('\n\n',start);block=raw[start:end]
        bad=raw[:start]+raw[end:];bad=bad.replace('### Validation Rule Records\n','### Validation Rule Records\n'+block+'\n\n',1)
        out=m.validate_document(encoded(bad.encode()))['validation_result']
        self.assertTrue(any(d['rule_id']=='VAL-STSF-010' and d['location'].endswith('/placement') for d in out['defects']))
        c=m.canonicalize_document(m.parse_document(encoded(bad.encode())))
        parsed=m.parse_document(encoded(raw.encode()));a=m.canonicalize_document(parsed)['canonical_ast_json']
        self.assertEqual({r['rule_id'] for r in a['records']['validation_rules']},set(m.CANONICAL_VALIDATION_RULE_SPECS))
        missing=copy.deepcopy(a);missing['records']['validation_rules'].pop();ctx=m.ValidationContext();m.validate_codebase_profile(missing['metadata'],missing['records'],ctx);self.assertTrue(any(d['rule_id']=='VAL-STSF-010' for d in ctx.defects))

    def test_summary_dedup_order_no_truncation(self):
        ds=[m.build_defect(rule_id='VAL-STSF-010',location='/metadata/K%03d'%i,message='x',expected='x',observed=str(i),remediation_class='SEMANTIC',auto_fix_allowed=False) for i in range(80)]
        out=m._shape_validation({'defects':list(reversed(ds))+[ds[0]]},'summary')['validation_summary_result']
        self.assertEqual(len(out['defect_location_evidence']),80);self.assertEqual(sum(out['defect_counts_by_severity'].values()),80)
        self.assertEqual([e['location'] for e in out['defect_location_evidence']],sorted(d['location'] for d in ds))

    def test_integral_payloads_match_canonical_source_exactly(self):
        canonical=m.run_canonical(str(STD));ids=[r['artifact_id'] for r in canonical['canonical_ast_json']['records']['artifacts'] if r['required']]
        out=m.generate_current_state_artifacts(canonical['canonical_ast_json'],ids,canonical['canonical_hash']);self.assertEqual(out['defects'],[]);self.assertEqual(len(out['generated_artifacts']),6)
        for item in out['generated_artifacts']:
            actual=(ROOT/item['path']).read_bytes();self.assertEqual(actual,base64.b64decode(item['content_base64']));self.assertEqual(hashlib.sha256(actual).hexdigest(),item['sha256'])
        bad=m.generate_current_state_artifacts(canonical['canonical_ast_json'],ids,'0'*64);self.assertFalse(bad['generated_artifacts']);self.assertTrue(bad['defects'])

class SourceContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.source=m.build_source_system_input(ROOT)
    def assert_rejected(self,payload,code=None):
        result=source_result(payload);self.assertEqual(result['source_system_compliance_classification'],'NON_COMPLIANT')
        if code:self.assertTrue(any(code in d['observed'] for d in result['defects']),result['defects'])
        return result
    def test_own_package_current_compliant_and_logical_pure(self):
        expected=m.run_validate_source_system(str(ROOT));self.assertTrue(m._source_system_validation_succeeded(expected),expected)
        original=copy.deepcopy(self.source)
        with patch.object(Path,'read_bytes',side_effect=AssertionError('host read')),patch.object(Path,'read_text',side_effect=AssertionError('host read')),patch.object(subprocess,'run',side_effect=AssertionError('process')):
            self.assertEqual(m.validate_source_system_input(self.source),expected)
        self.assertEqual(self.source,original)
    def test_typed_roles_optional_authority_and_closed_inputs(self):
        for role in ([],{},None,0,False,'invalid'):
            value=copy.deepcopy(self.source);value['file_inventory'][0]['file_role']=role;self.assert_rejected(value,'INVENTORY_ROLE')
        value=copy.deepcopy(self.source);value['file_inventory'][0]['content_bytes_base64']=None;self.assert_rejected(value,'INVENTORY_CONTENT')
        for authority in ([],{},None,0,False,'','../x'):
            value=copy.deepcopy(self.source);value['file_inventory'][0]['parent_authority']=authority;self.assert_rejected(value,'PARENT_AUTHORITY_TYPE')
        for value in (None,[],{}, {'file_inventory':'wrong'}):self.assert_rejected(value)
        value=copy.deepcopy(self.source);value['prg_source_path']='not allowed';self.assert_rejected(value,'INPUT_CLOSED')
    def test_inventory_duplicates_missing_primary_cmp_hashes(self):
        value=copy.deepcopy(self.source);value['file_inventory'].append(copy.deepcopy(value['file_inventory'][0]));self.assert_rejected(value,'DUPLICATE')
        value=copy.deepcopy(self.source);value['file_inventory']=[e for e in value['file_inventory'] if e['path']!=value['parent_standard_path']];self.assert_rejected(value,'PRIMARY_STD_CONTENT')
        value=copy.deepcopy(self.source);value['file_inventory']=[e for e in value['file_inventory'] if e['file_role']!='cmp_component'];self.assert_rejected(value,'CONTAINER_EMPTY')
        value=copy.deepcopy(self.source);next(e for e in value['file_inventory'] if e['file_role']=='cmp_component')['hash_value']='0'*64;self.assert_rejected(value,'CONTENT_HASH')
    def test_nested_references_complete(self):
        raw=b'This binding is subordinate to `std/deep/more/X.txt` and `prg/deep/more/Y.py`.'
        self.assertEqual(m._spl_declared_source_paths(raw),(['std/deep/more/X.txt'],['prg/deep/more/Y.py']))
    def test_governing_spl_not_hidden_by_name_or_first_bytes(self):
        path=REG['families']['STSF']['SPL'];value=copy.deepcopy(self.source)
        e=next(e for e in value['file_inventory'] if e['path']==path);e['path']='spl/arbitrary/hidden.bin';mutate(value,e['path'],b'not an STSF document\n')
        result=self.assert_rejected(value,'SPL_LANGUAGE_INVALID');self.assertIn(e['path'],[r['path'] for r in result['governing_document_validation_results']])
        value=copy.deepcopy(self.source);mutate(value,path,(ROOT/path).read_bytes().replace(b'# 1. DOCUMENT_METADATA',b'broken',1));self.assert_rejected(value,'SPL_LANGUAGE_INVALID')
    def test_spl_parent_prg_missing_invalid_utf8_and_legacy_propagation(self):
        path=REG['families']['STSF']['SPL'];raw=(ROOT/path).read_bytes()
        for token in (self.source['parent_standard_path'],REG['families']['STSF']['PRG']):
            self.assertIn(token.encode(),raw);value=copy.deepcopy(self.source);mutate(value,path,raw.replace(token.encode(),b'prg/NOT_FOUND.py' if token.startswith('prg/') else b'std/NOT_FOUND.txt',1));self.assert_rejected(value,'SPL_SOURCE_BINDING')
        value=copy.deepcopy(self.source);mutate(value,path,b'\xff');self.assert_rejected(value,'SPL_LANGUAGE_INVALID')
        value=copy.deepcopy(self.source);mutate(value,path,raw.replace(b'STSF==7.8.31',b'STSF==7.8.30',1));result=self.assert_rejected(value)
        doc=next(r['validation_result'] for r in result['governing_document_validation_results'] if r['path']==path)
        self.assertEqual(doc['exact_version_status'],'LEGACY');self.assertEqual(doc['validity_classification'],'VALID');self.assertEqual(result['defects'],[])
    def test_function_registry_coverage_reason_and_body_binding(self):
        path=REG['families']['STSF']['PRG'];raw=(ROOT/path).read_bytes();constants=m._literal_source_constants(raw);records=constants['PRG_FUNCTION_RECORDS']
        self.assertGreater(len(records),100)
        value=copy.deepcopy(self.source);bad=copy.deepcopy(records);bad.pop();text=raw.decode();node=next(n for n in ast.parse(text).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='PRG_FUNCTION_RECORDS' for t in n.targets));lines=text.splitlines(keepends=True)
        new=''.join(lines[:node.lineno-1])+'PRG_FUNCTION_RECORDS = '+repr(bad)+'\n'+''.join(lines[node.end_lineno:]);mutate(value,path,new.encode());self.assert_rejected(value,'TRACEABILITY')
        for field,invalid in [('authority_ref','std/NOT_FOUND.txt#8.1'),('prg_binding_ref','WRONG'),('validation_ref','UNKNOWN')]:
            value=copy.deepcopy(self.source);bad=copy.deepcopy(records);bad[0][field]=invalid
            new=''.join(lines[:node.lineno-1])+'PRG_FUNCTION_RECORDS = '+repr(bad)+'\n'+''.join(lines[node.end_lineno:]);mutate(value,path,new.encode());self.assert_rejected(value,'TRACEABILITY')
        value=copy.deepcopy(self.source);kernel=next(e for e in value['file_inventory'] if e['path']=='stsf.py');body=base64.b64decode(kernel['content_bytes_base64']).replace(b'return hashlib.sha256(path.read_bytes()).hexdigest()',b'return "wrong"',1);self.assertNotEqual(body,base64.b64decode(kernel['content_bytes_base64']));mutate(value,'stsf.py',body);self.assert_rejected(value,'TRACEABILITY')
    def test_root_symlinks_rejected_before_read(self):
        with patch.object(Path,'is_symlink',return_value=True),patch.object(Path,'resolve',side_effect=AssertionError('followed root symlink')),patch.object(Path,'read_bytes',side_effect=AssertionError('read')):
            with self.assertRaises(ValueError):m.build_source_system_input('fake')
            self.assertEqual(m.run_validate_source_system('fake')['source_system_result']['source_system_compliance_classification'],'NON_COMPLIANT')

class SecurityContracts(unittest.TestCase):
    def test_support_document_authority_links_resolve(self):
        for path in (ROOT/'spl').rglob('*.txt'):
            for line in path.read_text().splitlines():
                if line.startswith(('GOVERNED_BY:', 'IMPLEMENTED_BY:')):
                    target=line.split(':',1)[1].strip()
                    self.assertTrue((ROOT/target).is_file(),str(path)+': '+target)

    def test_manifest_admission_and_retired_program(self):
        self.assertEqual(m._verify_manifest(ROOT),[])
        self.assertEqual(json.loads((ROOT/'registry/TOOLS_REGISTRY.json').read_text())['tools'],{})
        self.assertFalse(list((ROOT/'tools').rglob('*.py')))
        for method in ('_document_command','_source_system_command'):
            with patch.object(m,'_verify_manifest',return_value=['BROKEN']),patch.object(Path,'read_bytes',side_effect=AssertionError('read after rejection')),patch('sys.stdout',new=io.StringIO()):
                self.assertEqual(getattr(m,method)(['validate-document' if method=='_document_command' else 'validate-source-system','MISSING']),1)
    def test_registry_bound_execution_and_isolation(self):
        prg=load('current_prg',ROOT/REG['families']['PRG']['PRG']);spl=load('current_spl',ROOT/REG['families']['SPL']['PRG'])
        self.assertEqual(prg.execute(ROOT,'PRG','report')['identifier'],'PRG-PRG-001')
        with self.assertRaises(RuntimeError):prg.execute(ROOT,'/tmp/unregistered.py','report')
        self.assertEqual(spl.execute_binding(ROOT,'STSF',['describe']).returncode,0)
        with self.assertRaises(RuntimeError):spl.execute_binding(ROOT,'stsf.py',['describe'])
        env={'PATH':'/usr/local/bin:/usr/bin:/bin','LANG':'C','LC_ALL':'C'}
        result=subprocess.run([sys.executable,str(ROOT/'stsf.py'),'describe'],env=env,capture_output=True,text=True);self.assertEqual(result.returncode,78)
    def test_self_test_current_and_no_package_mutation(self):
        before=snapshot();result=m.run_self_test();self.assertTrue(result['ok'],[p['probe'] for p in result['probes'] if not p['ok']]);self.assertEqual(before,snapshot());self.assertGreaterEqual(len(result['probes']),100)
    def test_source_and_document_closed_cli_contracts(self):
        for args,key in [(['validate-document',str(STD)],'validation_result'),(['validate-source-system'],'source_system_result')]:
            p=subprocess.run([str(ROOT/'stsf.py'),*args],capture_output=True,text=True,timeout=90);self.assertEqual(p.returncode,0,p.stderr);out=json.loads(p.stdout);self.assertIn(key,out)
        self.assertEqual(set(m.validate_source_system_input(m.build_source_system_input(ROOT))['source_system_result']),{'source_system_validity_classification','source_system_compliance_classification','defects','parent_document_validation_result','governing_document_validation_results'})

if __name__=='__main__':unittest.main()
