"""Check in-source function records without importing program code."""
import ast
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'prg/PRG-STSF-CORE-001_v0.1.28.py'
STD = ROOT / 'archive/std/STD-STSF-001_v7.8.30_reconstructed_REVIEW.txt'


def read_registry():
    tree = ast.parse(SOURCE.read_text(encoding='utf-8'))
    entry = next(n for n in tree.body if isinstance(n, ast.Assign)
                 and any(isinstance(t, ast.Name)
                         and t.id == 'PRG_FUNCTION_RECORDS'
                         for t in n.targets))
    return tree, ast.literal_eval(entry.value)


class FunctionRegistryTests(unittest.TestCase):
    def test_each_function_registered_once(self):
        tree, records = read_registry()
        functions = [n.name for n in tree.body
                     if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        ids = [r['function_id'] for r in records]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(functions), set(ids))

    def test_contract_fields_and_no_side_effects(self):
        _, records = read_registry()
        required = {'function_id', 'prg_binding_ref', 'authority_ref',
                    'purpose', 'input_description', 'output_description',
                    'side_effect_class', 'deterministic_state',
                    'failure_states', 'validation_ref'}
        for record in records:
            with self.subTest(record=record['function_id']):
                self.assertTrue(required <= record.keys())
                self.assertEqual(record['validation_ref'], 'VAL-STSF-022')
                for key in required - {'failure_states'}:
                    self.assertTrue(isinstance(record[key], str))
                    self.assertTrue(record[key].strip())
                self.assertIsInstance(record['failure_states'], list)

    def test_reasons_exist_in_preserved_declared_std(self):
        _, records = read_registry()
        content = STD.read_text(encoding='utf-8')
        self.assertIn('IDENTIFIER: "STD-STSF-001"', content)
        for record in records:
            with self.subTest(record=record['function_id']):
                target, section = record['authority_ref'].split('#', 1)
                self.assertEqual(target, 'STD-STSF-001_v7.8.30')
                if section == '13.2B:VAL-STSF-018':
                    self.assertIn('VAL-STSF-018', content)
                else:
                    self.assertRegex(content, re.compile(
                        r'^## ' + re.escape(section) + r' ', re.MULTILINE))

    def test_legacy_registry_not_promoted_to_current_authority(self):
        current = ROOT / 'std/STD-STSF-001_v7.8.31_reconstructed_REVIEW.txt'
        self.assertIn('VERSION: "7.8.31"', current.read_text(encoding='utf-8'))
        _, records = read_registry()
        for record in records:
            self.assertTrue(record['authority_ref'].startswith('STD-STSF-001_v7.8.30#'))
            self.assertFalse(record['authority_ref'].startswith('STD-STSF-001_v7.8.31#'))

    def test_old_version_markers_not_changed(self):
        text = SOURCE.read_text(encoding='utf-8')
        self.assertIn('PROGRAM_VERSION = "0.1.28"', text)
        self.assertIn('IMPLEMENTS_STD = "STD-STSF-004_v7.8.23"', text)
        self.assertIn('PARENT_STANDARD_PATH = '
                      '"std/STD-STSF-004_v7.8.23_reconstructed.txt"', text)

    def test_format_readable_on_paper(self):
        text = SOURCE.read_text(encoding='utf-8')
        block = text.split('# FUNCTION REGISTRY', 1)[1].split(
            'def package_root()', 1)[0]
        self.assertTrue(all(len(line) <= 80 for line in block.splitlines()))


if __name__ == '__main__':
    unittest.main()
