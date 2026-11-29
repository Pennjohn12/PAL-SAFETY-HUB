import importlib.util
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('metadata',Path(__file__).resolve().parents[1]/'tools/package8-toolchain-metadata-diagnostic.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def test_metadata_gate_reasons(self):
        info=SimpleNamespace(st_size=100,st_uid=0,st_mode=stat.S_IFREG|0o755)
        self.assertEqual(m.metadata(info,1000),'REGULAR|OWNER_OK|WRITE_OK|EXECUTABLE|SIZE_OK|MODE_755|BYTES_100')
        info.st_mode=stat.S_IFREG|0o775
        self.assertIn('|WRITABLE|',m.metadata(info,1000))
        info.st_uid=1001
        self.assertIn('|OWNER_OTHER|',m.metadata(info,1000))
        info.st_mode=stat.S_IFREG|0o644
        self.assertIn('|NONEXECUTABLE|',m.metadata(info,1000))
        info.st_size=268435457
        self.assertIn('|SIZE_OUTSIDE|',m.metadata(info,1000))

    def test_missing_outside_and_unexpected_tools(self):
        with patch.object(m.shutil,'which',return_value=None): self.assertEqual(m.inspect('node'),'NOT_FOUND')
        with patch.object(m.shutil,'which',return_value='/outside/tool'),patch.object(m.os.path,'realpath',return_value='/outside/tool'):
            self.assertEqual(m.inspect('firebase'),'PATH_OUTSIDE')
        with self.assertRaises(ValueError): m.inspect('unreviewed')

    def test_no_file_content_process_or_network_reads(self):
        text=Path(m.__file__).read_text()
        for forbidden in ('os.open(', 'open(', 'subprocess', 'urllib', 'requests', 'chmod', 'unlink'):
            self.assertNotIn(forbidden,text)

if __name__=='__main__': unittest.main()
