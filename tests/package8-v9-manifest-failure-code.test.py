import importlib.util
from pathlib import Path
import unittest

source = Path(__file__).resolve().parents[1] / 'tools/package8-v9-manifest-failure-code.py'
spec = importlib.util.spec_from_file_location('reader', source)
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
prefix = b'P7_PROCESSOR_SELF_TEST_PASS\nSESSION_PROJECT_PASS\nPROPOSED_SA_PRESENT\n'
suffix = b'\nINVENTORY_CLEANUP_PASS\n'


class Classification(unittest.TestCase):
    def test_each_fixed_code(self):
        for code in reader.CODES:
            self.assertEqual(reader.classify(prefix + ('INVENTORY_FAIL_' + code).encode() + suffix), 'P8_V9_FAILURE_CODE_' + code)

    def test_untrusted_or_incomplete_is_never_echoed(self):
        valid = prefix + b'INVENTORY_FAIL_MANIFEST_LABEL_SET' + suffix
        for data in (b'', valid + b'extra', b'secret\n' + valid, valid[:-1], valid.replace(b'PRESENT', b'ABSENT'), prefix + b'INVENTORY_FAIL_secret' + suffix, valid + valid):
            self.assertEqual(reader.classify(data), 'P8_V9_FAILURE_CODE_UNCLASSIFIED')

    def test_no_cloud_or_write_capabilities(self):
        text = source.read_text()
        for forbidden in ('subprocess', 'urllib', 'requests', 'O_WRONLY', 'O_RDWR', 'O_CREAT', 'unlink', 'chmod'):
            self.assertNotIn(forbidden, text)


if __name__ == '__main__':
    unittest.main()
