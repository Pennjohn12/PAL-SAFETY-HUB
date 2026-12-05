import importlib.util
import io
import json
from pathlib import Path, PureWindowsPath, PurePosixPath
import tarfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import stat

BASE=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('private',BASE/'tools/package8-private-toolchain.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root=BASE/'output/package8-private-toolchain-8f275be'
        cls.node=(root/'node-v22.23.2-linux-x64.tar.xz').read_bytes()
        cls.pnpm=(root/'pnpm-11.19.0.tgz').read_bytes()

    def test_verified_vendor_archives_produce_exact_894_file_manifest(self):
        values,records=m.payloads(self.node,self.pnpm)
        self.assertEqual(len(values),894)
        self.assertEqual(m.manifest_bytes(records),(BASE/'PAL_CONTROL/PACKAGE_8_PRIVATE_TOOLCHAIN_MANIFEST.json').read_bytes())
        self.assertFalse(any(n.startswith('node/lib/') for n in values))
        self.assertEqual({n for n,r in records.items() if r['mode']==0o700},{'node/bin/node','bin/pnpm'})

    def test_linux_shim_identical_on_windows_and_posix(self):
        expected=b'#!/usr/bin/bash\nexec "/home/jvpanettiere/.pal-p8-toolchain-node22-8f275be/tools/node/bin/node" "/home/jvpanettiere/.pal-p8-toolchain-node22-8f275be/tools/pnpm/bin/pnpm.mjs" "$@"\n'
        for path_type in (PureWindowsPath,PurePosixPath):
            with patch.object(m,'ROOT',path_type('/home/jvpanettiere/.pal-p8-toolchain-node22-8f275be')):
                values,records=m.payloads(self.node,self.pnpm)
                self.assertEqual(values['bin/pnpm'],expected)
                self.assertEqual(m.sha(m.manifest_bytes(records)),m.TREE_SHA)

    def test_corrupt_or_extra_compressed_data_rejected_before_unpack(self):
        for node,pnpm in [(self.node[:-1],self.pnpm),(self.node+b'extra',self.pnpm),(self.node,self.pnpm[:-1])]:
            with self.assertRaises(ValueError):m.payloads(node,pnpm)

    def test_member_traversal_duplicate_and_wrong_prefix_rejected(self):
        for names in [('package/../escape',),('other/file',),('package/a','package/a')]:
            buf=io.BytesIO()
            with tarfile.open(fileobj=buf,mode='w') as t:
                for name in names:t.addfile(tarfile.TarInfo(name),io.BytesIO(b''))
            buf.seek(0)
            with tarfile.open(fileobj=buf,mode='r:') as t:
                with self.assertRaises(ValueError):m.members(t,'package/',len(names))

    def test_minimal_environment_excludes_auth_and_injection(self):
        env=m.environment()
        for key in ('NODE_OPTIONS','NODE_PATH','LD_PRELOAD','GOOGLE_APPLICATION_CREDENTIALS','CLOUDSDK_CONFIG','NPM_CONFIG_USERCONFIG','BASH_ENV','ENV'):
            self.assertNotIn(key,env)
        self.assertTrue(env['HOME'].startswith(str(m.ROOT)))

    def test_no_shared_install_or_cloud_commands(self):
        source=Path(m.__file__).read_text()
        for text in ('gcloud ', 'firebase deploy', 'corepack prepare','chmod(', 'unlink(', 'rmtree(', 'extractall('):self.assertNotIn(text,source)
        for text in ('urllib','socket','requests','download('):self.assertNotIn(text,source)

    def test_upload_integrity_metadata_and_stability(self):
        body=b'fixture'
        digest=m.sha(body)
        def info(**changes):
            fields=dict(st_dev=1,st_ino=1,st_mode=stat.S_IFREG|0o600,st_uid=42,st_size=len(body),st_mtime_ns=1,st_ctime_ns=1)
            fields.update(changes)
            return SimpleNamespace(**fields)
        class Stream(io.BytesIO):
            def close(self):pass
        path=m.NODE_UPLOAD
        cases=[(info(),info(),True),(info(st_mode=stat.S_IFREG|0o666),info(),False),(info(st_uid=7),info(),False),(info(),info(st_mtime_ns=2),False)]
        for first,last,passes in cases:
            with patch.object(Path,'resolve',return_value=path),patch.object(m.os,'open',return_value=9),patch.object(m.os,'fstat',side_effect=[first,last]),patch.object(m.os,'getuid',return_value=42,create=True),patch.object(m.os,'O_NOFOLLOW',0,create=True),patch.object(m.os,'O_NONBLOCK',0,create=True),patch.object(m.os,'fdopen',return_value=Stream(body)),patch.object(m.os,'close'):
                if passes:self.assertEqual(m.read_upload(path,len(body),digest),body)
                else:
                    with self.assertRaises(ValueError):m.read_upload(path,len(body),digest)

if __name__=='__main__':unittest.main()
