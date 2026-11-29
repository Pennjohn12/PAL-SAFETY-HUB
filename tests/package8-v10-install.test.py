import importlib.util
import gzip
import io
import tarfile
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('install', ROOT / 'tools/package8-install-v10-inventory.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def payload():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name in sorted(m.FILES):
            body = (ROOT / 'tools' / name.replace('pal-p8', 'package8', 1)).read_bytes()
            member = tarfile.TarInfo(name)
            member.size = len(body)
            member.mode = 0o600
            archive.addfile(member, io.BytesIO(body))
    return gzip.compress(buffer.getvalue(), compresslevel=9, mtime=0)

class InstallerTests(unittest.TestCase):
    def test_exact_archive_matches_all_six_worktree_scripts(self):
        raw = payload()
        values = m.unpack(raw)
        self.assertEqual(len(values), 6)
        for name, body in values.items():
            self.assertEqual(body, (ROOT / 'tools' / name.replace('pal-p8', 'package8', 1)).read_bytes())

    def test_corrupt_trailing_or_truncated_archive_is_rejected(self):
        raw = payload()
        for corrupt in [raw[:-1], raw + b'extra', bytes([raw[0] ^ 1]) + raw[1:]]:
            with self.assertRaises(ValueError):
                m.unpack(corrupt)

if __name__ == '__main__':
    unittest.main()
