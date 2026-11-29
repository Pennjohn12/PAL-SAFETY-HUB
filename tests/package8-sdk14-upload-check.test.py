"""Offline synthetic ZIP tests using the preserved approved source as data."""
import hashlib
import importlib.util
import io
from pathlib import Path
import stat
import tarfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('upload_check', ROOT / 'tools/package8-sdk14-upload-check.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
raw = (ROOT / 'output/package8-sdk14-disabled-4cc931d/source.tgz').read_bytes()
assert hashlib.sha256(raw).hexdigest() == m.SOURCE_SHA
with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
    FILES = {e.name[len(m.PREFIX):]: archive.extractfile(e).read() for e in archive if e.name.startswith(m.PREFIX)}


def zipped(files=None, special=None):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, body in (FILES if files is None else files).items():
            entry = zipfile.ZipInfo(name)
            entry.external_attr = (stat.S_IFREG | 0o600) << 16
            if special:
                special(entry)
            archive.writestr(entry, body)
    return out.getvalue()


class UploadTests(unittest.TestCase):
    CONFIG = '{"projectId":"pal-safety-hub-staging","storageBucket":"synthetic.invalid"}'
    CONFIG_SHA = '47302f0d84a7385f484089d86386d7a7cb8b7bbeb1ebd77b881383267a10812a'

    def test_endpoint_hash_matches_independent_node22_builtin_crypto_vector(self):
        result = m.verify_endpoint_hash(zipped(), self.CONFIG, self.CONFIG_SHA)
        self.assertEqual(result['cliSourceHash'], '0a2a43b7f894f9a9bf0a58b8db958100b3db39cc')
        self.assertEqual(result['cliEndpointHash'], 'f8c4c85d3f80d2d1095d822e574dd842c7100906')
        self.assertEqual(result['backendEnvironmentSha256'], '0e7c65640ce518d7b2cd30db360873a978e3d6edf7a220aa5b29ebe31d606f55')
        self.assertFalse(result['configurationOriginVerified'])
        self.assertFalse(result['cliExecutionParityVerified'])
        self.assertFalse(result['buildAttested']); self.assertFalse(result['releaseReady'])

    def test_config_wrong_pin_project_unknown_fields_duplicates_and_noncanonical_deny(self):
        values = [self.CONFIG.replace('-staging', ''), self.CONFIG.replace('"storageBucket"', '"token"'),
                  self.CONFIG.replace('}', ',"projectId":"pal-safety-hub-staging"}'),
                  self.CONFIG + '\n', '[]', 'null', '{malformed',
                  self.CONFIG.replace('synthetic.invalid', r'\u0073ynthetic.invalid'),
                  self.CONFIG.replace('synthetic.invalid', r'line\nbreak'),
                  self.CONFIG.replace('"synthetic.invalid"', 'false')]
        for value in values:
            digest = hashlib.sha256(value.encode('utf8')).hexdigest()
            with self.subTest(value=value), self.assertRaises(ValueError):
                m.verify_endpoint_hash(zipped(), value, digest)
        for digest in ('0' * 64, '', None):
            with self.assertRaises(ValueError): m.verify_endpoint_hash(zipped(), self.CONFIG, digest)

    def test_hash_order_fidelity_and_changed_config_never_self_accepted(self):
        config = '{"storageBucket":"synthetic.invalid","projectId":"pal-safety-hub-staging"}'
        digest = hashlib.sha256(config.encode()).hexdigest()
        with self.assertRaises(ValueError): m.verify_endpoint_hash(zipped(), config, self.CONFIG_SHA)
        result = m.verify_endpoint_hash(zipped(), config, digest)
        self.assertNotEqual(result['cliEndpointHash'], 'f8c4c85d3f80d2d1095d822e574dd842c7100906')
        # File enumeration order is irrelevant; config JSON property order is not.
        reversed_zip = zipped(dict(reversed(list(FILES.items()))))
        self.assertEqual(result['cliEndpointHash'], m.verify_endpoint_hash(reversed_zip, config, digest)['cliEndpointHash'])

    def test_endpoint_hash_cannot_bypass_exact_source_member_check(self):
        files = dict(FILES); files['index.js'] += b'\n'
        with self.assertRaises(ValueError): m.verify_endpoint_hash(zipped(files), self.CONFIG, self.CONFIG_SHA)

    def test_exact_17_and_no_build_or_release_claim(self):
        payload = zipped()
        result = m.verify_upload(payload)
        self.assertEqual(result['members'], 17)
        self.assertEqual(result['zipSha256'], hashlib.sha256(payload).hexdigest())
        self.assertFalse(result['buildAttested']); self.assertFalse(result['releaseReady'])
        self.assertRegex(result['cliSourceHash'], r'^[0-9a-f]{40}$')
        self.assertEqual(result['cliSourceHash'], m.verify_upload(zipped(dict(reversed(list(FILES.items())))))['cliSourceHash'])

    def test_missing_extra_rename_and_traversal_rejected(self):
        for name in ('unreviewed.js', '../index.js', '/index.js', 'INDEX.js', 'nested\\index.js'):
            files = dict(FILES); files[name] = files.pop('index.js')
            with self.subTest(name=name), self.assertRaises(ValueError): m.verify_upload(zipped(files))
        for files in ({k:v for k,v in FILES.items() if k != 'index.js'}, {**FILES, 'extra.js': b'x'}):
            with self.assertRaises(ValueError): m.verify_upload(zipped(files))

    def test_changed_byte_or_line_endings_rejected(self):
        for name in FILES:
            body = FILES[name]
            changed = bytes([body[0] ^ 1]) + body[1:]
            with self.subTest(name=name), self.assertRaises(ValueError): m.verify_upload(zipped({**FILES, name: changed}))
        self.assertIn(b'\n', FILES['index.js'])
        changed_lines = FILES['index.js'].replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
        self.assertNotEqual(changed_lines, FILES['index.js'])
        with self.assertRaises(ValueError): m.verify_upload(zipped({**FILES, 'index.js': changed_lines}))

    def test_links_devices_metadata_and_directory_rejected(self):
        for kind in (stat.S_IFLNK, stat.S_IFDIR, stat.S_IFCHR):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                m.verify_upload(zipped(special=lambda e: setattr(e, 'external_attr', (kind | 0o600) << 16)))
        with self.assertRaises(ValueError): m.verify_upload(zipped(special=lambda e: setattr(e, 'comment', b'not reviewed')))

    def test_duplicate_corrupt_and_oversized_rejected(self):
        payload = zipped()
        out = io.BytesIO(payload)
        with zipfile.ZipFile(out, 'a') as archive:
            # Deliberate duplicate fixture, not a filesystem write.
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', UserWarning)
                archive.writestr('index.js', FILES['index.js'])
        for value in (out.getvalue(), payload[:20], b'', b'x'*(m.LIMIT+1), 'not bytes'):
            with self.assertRaises(ValueError): m.verify_upload(value)


if __name__ == '__main__': unittest.main()
