#!/usr/bin/env python3
"""Direct admission tests; negative identity records are supplied in memory."""
from pathlib import Path
import copy
import importlib.util
import json
import sys
import unittest
from unittest.mock import patch
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('f02_kernel',ROOT/'stsf.py')
kernel=importlib.util.module_from_spec(spec);spec.loader.exec_module(kernel)
MANIFEST=json.loads((ROOT/'MANIFEST.json').read_text())
REAL_READ=Path.read_text
class AdmissionTests(unittest.TestCase):
    def errors_for(self, relative, replacement):
        target=ROOT/relative
        def read(path,*args,**kwargs):
            return replacement if path==target else REAL_READ(path,*args,**kwargs)
        with patch.object(Path,'read_text',read):
            return kernel._release_identity_errors(ROOT,MANIFEST)
    def test_correct_package_and_nested_manifests_admitted(self):
        self.assertEqual(kernel._verify_manifest(ROOT),[])
    def test_package_version_is_distinct_from_std_target(self):
        self.assertEqual(kernel.PACKAGE_VERSION,'7.8.32')
        self.assertEqual(kernel.STSF_TARGET_VERSION,'7.8.31')
        self.assertEqual(kernel._release_identity_errors(ROOT,MANIFEST),[])
    def test_wrong_manifest_package_and_version(self):
        for key in ('package','version'):
            value=copy.deepcopy(MANIFEST);value[key]='WRONG'
            self.assertIn('MANIFEST_IDENTITY_MISMATCH',kernel._release_identity_errors(ROOT,value))
    def test_wrong_root_name(self):
        self.assertIn('ROOT_IDENTITY_MISMATCH',kernel._release_identity_errors(ROOT.with_name('WRONG'),MANIFEST))
    def test_descriptor_fields_checked_individually(self):
        for field,code in [('system_root_name','SOURCE_BINDING_IDENTITY_MISMATCH'),('target_stsf_version','SOURCE_BINDING_TARGET_MISMATCH'),('parent_standard_path','SOURCE_BINDING_PARENT_MISMATCH'),('runnable_entrypoint','SOURCE_BINDING_KERNEL_MISMATCH')]:
            with self.subTest(field=field):
                data=json.loads((ROOT/'SOURCE_SYSTEM_BINDING.json').read_text());data[field]='WRONG'
                self.assertIn(code,self.errors_for('SOURCE_SYSTEM_BINDING.json',json.dumps(data)))
    def test_malformed_descriptor_rejected_without_exception(self):
        for bad,code in [('[]','SOURCE_BINDING_IDENTITY_INVALID'),('{','SOURCE_BINDING_IDENTITY_UNREADABLE')]:
            self.assertIn(code,self.errors_for('SOURCE_SYSTEM_BINDING.json',bad))
    def test_primary_std_metadata_and_duplicates(self):
        source=(ROOT/kernel.PRIMARY_STANDARD_REL).read_text()
        for key,value in [('IDENTIFIER','STD-STSF-001'),('VERSION','7.8.31'),('COMPATIBILITY','STSF==7.8.31')]:
            with self.subTest(key=key):
                old=key+': "'+value+'"'
                self.assertIn('PRIMARY_STD_IDENTITY_MISMATCH:'+key,self.errors_for(kernel.PRIMARY_STANDARD_REL,source.replace(old,key+': "WRONG"',1)))
                self.assertIn('PRIMARY_STD_IDENTITY_MISMATCH:'+key,self.errors_for(kernel.PRIMARY_STANDARD_REL,source.replace(old,old+'\n'+old,1)))
    def test_parent_registry_identity_and_primary(self):
        rel='registry/PARENT_STANDARD_REGISTRY.json';data=json.loads((ROOT/rel).read_text());data['package']='WRONG'
        self.assertIn('PARENT_REGISTRY_IDENTITY_MISMATCH',self.errors_for(rel,json.dumps(data)))
        data=json.loads((ROOT/rel).read_text());data['families']['STSF']['STD']='WRONG'
        self.assertIn('PARENT_REGISTRY_STD_MISMATCH',self.errors_for(rel,json.dumps(data)))
    def test_profile_identity_and_target(self):
        data=json.loads((ROOT/kernel.PROFILE_REL).read_text());data['package']='WRONG'
        self.assertIn('PROFILE_IDENTITY_MISMATCH',self.errors_for(kernel.PROFILE_REL,json.dumps(data)))
        data=json.loads((ROOT/kernel.PROFILE_REL).read_text());data['target_stsf_version']='WRONG'
        self.assertIn('PROFILE_TARGET_MISMATCH',self.errors_for(kernel.PROFILE_REL,json.dumps(data)))
    def test_tools_registry_identity(self):
        rel='registry/TOOLS_REGISTRY.json';data=json.loads((ROOT/rel).read_text());data['package_version']='WRONG'
        self.assertIn('TOOLS_REGISTRY_IDENTITY_MISMATCH',self.errors_for(rel,json.dumps(data)))
if __name__=='__main__':unittest.main()
