import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('probe',Path(__file__).resolve().parents[1]/'tools/package8-toolchain-platform-probe.py')
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def test_supported_platforms_only(self):
        for arch in ('x86_64','aarch64'):
            self.assertEqual(m.platform_records('Linux',arch,'glibc 2.39'),['P8_PLATFORM|Linux|'+arch,'P8_LIBC|glibc|2.39'])
        for args in [('Darwin','aarch64','glibc 2.39'),('Linux','unknown','glibc 2.39'),('Linux','x86_64','untrusted\ntext')]:
            with self.assertRaises(ValueError):m.platform_records(*args)

    def test_exact_names_and_path_allowlist(self):
        for path,expected in [(None,'NOT_FOUND'),('/usr/bin/bash','/usr/bin/bash'),('/outside/secret','OUTSIDE'),('/usr/bin/a\nsecret','OUTSIDE')]:
            with patch.object(m.shutil,'which',return_value=path),patch.object(m.os.path,'realpath',return_value=path):
                self.assertEqual(m.executable_record('bash'),'P8_EXEC_PATH|bash|'+expected)
        with self.assertRaises(ValueError):m.executable_record('unreviewed')

    def test_no_execution_content_or_network(self):
        source=Path(m.__file__).read_text()
        for text in ('open(', 'subprocess', 'urllib', 'requests', 'chmod', 'unlink'):
            self.assertNotIn(text,source)

if __name__=='__main__':unittest.main()
