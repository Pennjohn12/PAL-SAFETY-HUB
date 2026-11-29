"""Offline inventory parser checks only; no browser or form submission."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('inventory', ROOT / 'tools/package8-field-form-inventory.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def fixture(control='<input name="field" type="text">'):
    return ''.join(f'<section id="{key}">{control}</section>' for key in m.FORMS)


class Forms(unittest.TestCase):
    def test_actual_eight_form_inventory_is_bounded_and_explicitly_not_runtime_or_payload_approval(self):
        result = m.inventory((ROOT / 'index.html').read_bytes().decode('utf8'))
        self.assertEqual(set(result['forms']), set(m.FORMS))
        for value in result['forms'].values():
            self.assertTrue(0 < value['uniqueFields'] <= value['controls'] <= 1024)
            self.assertRegex(value['controlSha256'], r'^[0-9a-f]{64}$')
        for flag in ('runtimeDomVerified', 'payloadSchemaApproved', 'authorityFieldsTrusted'):
            self.assertIs(result[flag], False)

    def test_entities_radio_groups_and_select_options_are_captured_without_label_authority(self):
        data = m.inventory(fixture('<input name="choice" type="radio" value="Y&amp;N">'
                                  '<input name="choice" type="radio" value="NO">'
                                  '<select name="mode"><option value="">Pick</option>'
                                  '<option value="a&amp;b">A</option><option disabled> Not   available </option></select>'))
        fields = data['forms'][m.FORMS[0]]['fields']
        self.assertEqual([x['value'] for x in fields['choice']], ['Y&N', 'NO'])
        self.assertEqual(fields['mode'][0]['options'], [{'value': '', 'disabled': False},
                         {'value': 'a&b', 'disabled': False}, {'value': 'Not available', 'disabled': True}])

    def test_named_enabled_controls_only_and_constraint_metadata_preserved(self):
        result = m.inventory(fixture('<input name="date" type="date" required readonly min="2026-01-01">'
                                     '<input disabled name="ignore"><input><textarea name="notes" maxlength="250"></textarea>'))
        fields = result['forms'][m.FORMS[0]]['fields']
        self.assertEqual(set(fields), {'date', 'notes'})
        self.assertEqual(fields['date'][0]['min'], '2026-01-01')
        self.assertTrue(fields['date'][0]['required']); self.assertTrue(fields['date'][0]['readOnly'])
        self.assertEqual(fields['notes'][0]['maxLength'], '250')

    def test_missing_duplicate_nested_unclosed_sections_and_ambiguous_controls_deny(self):
        bad = [fixture().replace(f'<section id="{m.FORMS[0]}"><input name="field" type="text"></section>', ''),
               fixture() + f'<section id="{m.FORMS[0]}"><input name="a"></section>',
               fixture().replace('</section>', '', 1),
               fixture(f'<section id="{m.FORMS[1]}"><input name="field"></section>'),
               fixture('<input name="same"><textarea name="same"></textarea>'),
               fixture('<input name="same" type="radio" value="Y"><input name="same" type="radio" value="Y">'),
               fixture('<input name="same" name="other">'), fixture('<input name="x" type="file">')]
        for source in bad:
            with self.assertRaises(ValueError): m.inventory(source)

    def test_control_schema_digest_changes_when_field_or_type_or_enum_changes(self):
        baseline = m.inventory(fixture('<input name="choice" type="radio" value="Y">'))
        for change in ('<input name="other" type="radio" value="Y">',
                       '<input name="choice" type="checkbox" value="Y">',
                       '<input name="choice" type="radio" value="N">'):
            updated = m.inventory(fixture(change))
            self.assertNotEqual(baseline['forms'][m.FORMS[0]]['controlSha256'], updated['forms'][m.FORMS[0]]['controlSha256'])

    def test_recorded_source_catalog_matches_every_control_and_no_comment_controls(self):
        recorded = json.loads((ROOT / 'functions/linked-field-form-inventory.json').read_bytes())
        actual = m.inventory((ROOT / 'index.html').read_bytes().decode('utf8'))
        self.assertEqual(actual['forms'], recorded['forms'])
        self.assertEqual(sum(value['controls'] for value in actual['forms'].values()), 494)
        self.assertEqual(sum(value['uniqueFields'] for value in actual['forms'].values()), 277)
        with_comment = m.inventory(fixture('<!-- <input name="not-real"> --><input name="real">'))
        self.assertEqual(set(with_comment['forms'][m.FORMS[0]]['fields']), {'real'})

    def test_runtime_content_catalog_is_exactly_compiled_from_recorded_controls_not_handwritten(self):
        record = m.inventory((ROOT / 'index.html').read_bytes().decode('utf8'))
        generated = m.payload_catalog(record)
        actual = json.loads((ROOT / 'functions/linked-field-form-catalog.json').read_bytes())
        self.assertEqual(actual, generated)
        self.assertEqual(sum(len(fields) for fields in actual['forms'].values()), 277)
        self.assertTrue(all(rule['multiple'] is False and rule['required'] is False
                            for fields in actual['forms'].values() for rule in fields.values()))


if __name__ == '__main__': unittest.main()
