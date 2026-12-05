import base64
import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch
import zlib

spec = importlib.util.spec_from_file_location('transfer', Path(__file__).resolve().parents[1] / 'tools/package8-rules-transcript-transfer.py')
transfer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(transfer)

class TransferTests(unittest.TestCase):
    def test_lossless_bounded_records(self):
        blobs = [bytes(range(256)) * 50, b'rules_version = "2";\r\n' * 200]
        specs = tuple((name, len(blob), hashlib.sha256(blob).hexdigest()) for name, blob in zip(('firestore.rules', 'storage.rules'), blobs))
        with patch.object(transfer, 'SPECS', specs):
            output = transfer.records(blobs)
        for (name, size, digest), original in zip(specs, blobs):
            selected = [row.split('|') for row in output if row.split('|')[1] == name]
            self.assertEqual([int(row[2]) for row in selected], list(range(len(selected))))
            self.assertTrue(all(int(row[3]) == len(selected) and len(row[6]) <= 600 for row in selected))
            self.assertEqual(zlib.decompress(base64.b64decode(''.join(row[6] for row in selected), validate=True)), original)

    def test_bad_bytes_rejected_before_output(self):
        with self.assertRaises(ValueError):
            transfer.records([b'wrong', b'wrong'])

    def test_missing_source_rejected(self):
        with self.assertRaises(ValueError):
            transfer.records([])

    def test_bad_arguments_never_read(self):
        for args in ([], ['-1'], ['64'], ['0', '1'], ['\u0660']):
            with patch.object(transfer.sys, 'argv', ['transfer'] + args), patch.object(transfer, 'read_sources') as read, contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(transfer.main(), 1)
                read.assert_not_called()
                self.assertEqual(out.getvalue(), 'P8_RULE_SOURCE_TRANSFER_FAIL\n')

    def test_exception_is_fixed(self):
        with patch.object(transfer.sys, 'argv', ['transfer', '0']), patch.object(transfer, 'read_sources', side_effect=ValueError('PRIVATE')), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(transfer.main(), 1)
            self.assertEqual(out.getvalue(), 'P8_RULE_SOURCE_TRANSFER_FAIL\n')

if __name__ == '__main__':
    unittest.main()
