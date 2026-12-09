#!/usr/bin/env python3
"""Independent F01 contract and preservation checks; no package mutation.

Optional first argument supplies another root for the negative baseline control.
"""
from pathlib import Path
import hashlib
import json
import re
import sys
import unittest
ROOT = Path(sys.argv.pop(1)).resolve() if len(sys.argv)>1 and not sys.argv[1].startswith('-') else Path(__file__).resolve().parents[1]
MANIFEST = json.loads((ROOT/'MANIFEST.json').read_text())
BINDING = json.loads((ROOT/'SOURCE_SYSTEM_BINDING.json').read_text())
TARGET = BINDING['target_stsf_version']  # Package and governing STD revisions are distinct.
TEXT = (ROOT/BINDING['parent_standard_path']).read_text()
PROTECTED = {'7.3': '0ea08f856fed11975eb9bf928ba7e4f32aae874297de2642f8f3a75d7a2377f4', '7.17': 'e53e9a3636f1b096b82817a4d300d0d6b4067ec99ec5bac618641651ef58a917', '8.1': '785feb65b8114ba74ec60ddc10f9c11ee24a3fe14376aee6ed55d218fff5ed0f', '8.10': '28e959d5449e4a2f48ae793cf894529f34fde974681acd54a6bcc31213923ffa', '10.14': '5493a89f6b6308015c80e951ed3009a7c1541ff459d9ed09294c379012000281'}
OLD_HASH = '18ba5ed7634408d54ebc3ad5b76b2a6655522e9ab725b5f7c6b34f4afccecfae'
PRG_HASH = 'fbf7f8be19a511455124f5dc19585b10ff6163d881b67335f514e2760b22c96e'
def section(label):
    match=re.search(r'^## '+re.escape(label)+r' [^\n]*\n(.*?)(?=^## |^# |\Z)',TEXT,re.M|re.S)
    if not match:raise AssertionError('Missing section '+label)
    return match.group(0)
def pattern(label):
    block=section(label)
    match=re.search(r'  target_stsf_version:\n    type: string\n    pattern: `([^`]+)`',block)
    if not match:raise AssertionError('Missing exact target pattern in '+label)
    return match.group(1)
class VersionContractTests(unittest.TestCase):
    def test_each_schema_accepts_current_and_rejects_other_targets(self):
        for label in ('7.19','7.21','7.30B','7.30E'):
            with self.subTest(schema=label):
                p=pattern(label)
                self.assertIsNotNone(re.fullmatch(p,TARGET))
                for wrong in ('7.8.27','7.8.30','7.8.32','', '7x8x31'):
                    if wrong!=TARGET:self.assertIsNone(re.fullmatch(p,wrong))
    def test_identity_and_normative_exact_constants_agree(self):
        self.assertIn('VERSION: "'+TARGET+'"',TEXT)
        self.assertIn('COMPATIBILITY: "STSF=='+TARGET+'"',TEXT)
        self.assertIn('STATUS: "REVIEW"',TEXT)
        self.assertEqual(BINDING['target_stsf_version'],TARGET)
        self.assertEqual(BINDING['system_root_name'],MANIFEST['package'])
        self.assertEqual(ROOT.name,MANIFEST['package'])
        for label in ('7.19','7.21','8.14'):
            for value in re.findall(r'7\.8\.[0-9]+',section(label)):
                self.assertEqual(value,TARGET)
    def test_parent_registry_selects_same_std(self):
        registry=json.loads((ROOT/'registry/PARENT_STANDARD_REGISTRY.json').read_text())
        self.assertEqual(registry['families']['STSF']['STD'],BINDING['parent_standard_path'])
        self.assertEqual(registry['package'],MANIFEST['package'])
    def test_old_std_preserved_exactly_in_archive(self):
        old=ROOT/'archive/std/STD-STSF-001_v7.8.30_reconstructed_REVIEW.txt'
        self.assertEqual(hashlib.sha256(old.read_bytes()).hexdigest(),OLD_HASH)
    def test_protected_semantics_preserved_exactly(self):
        for label,digest in PROTECTED.items():
            with self.subTest(section=label):
                self.assertEqual(hashlib.sha256(section(label).encode()).hexdigest(),digest)
    def test_r06_program_and_all_six_records_preserved_exactly(self):
        self.assertEqual(hashlib.sha256((ROOT/'prg/PRG-STSF-CORE-001_v0.1.28.py').read_bytes()).hexdigest(),PRG_HASH)
    def test_review_status_keeps_runtime_limits_explicit(self):
        status=json.loads((ROOT/BINDING['build_status_path']).read_text())
        self.assertEqual(status['status'],'REVIEW_INCOMPLETE')
        self.assertEqual(status['conformance_claim'],'NONE')
        self.assertEqual(status['governing_standard']['path'],BINDING['parent_standard_path'])
        self.assertIn('7.8.23',' '.join(status['known_limits']))
if __name__=='__main__':unittest.main()
