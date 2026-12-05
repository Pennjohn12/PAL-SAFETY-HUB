import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import unittest
import subprocess
from unittest.mock import patch

BASE=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('prepare',BASE/'tools/package8-prepare-disabled-source.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def test_frozen_archive_exact_payload_and_embedded_manifest(self):
        manifest=json.loads((BASE/'PAL_CONTROL/PACKAGE_8_DISABLED_SOURCE_MANIFEST.json').read_bytes())
        self.assertEqual(m.MANIFEST,manifest)
        body=(BASE/'output/package8-disabled-ed7ca0f/source.tgz').read_bytes()
        values=m.source_payload(body)
        self.assertEqual(len(values),14)
        for item in manifest['files']:
            self.assertEqual(m.sha(values[item['path']]),item['sha256'])
        self.assertIn(b'PAL_EMPLOYEE_LINK_ACTIVATION_MODE=disabled',values['functions-employee-link/.env.pal-safety-hub-staging'])
    def test_archive_corruption_and_append_fail_before_creation(self):
        body=(BASE/'output/package8-disabled-ed7ca0f/source.tgz').read_bytes()
        for value in (body[:-1],body+b'x',b'bad'):
            with self.assertRaises(ValueError):m.source_payload(value)
    def test_auth_free_environment_uses_private_node_and_local_store(self):
        with patch.object(m,'ROOT',PurePosixPath('/home/jvpanettiere/.pal-p8-disabled-source-22db636')):
            env=m.environment({'ROOT':PurePosixPath('/home/jvpanettiere/.pal-p8-toolchain-node22-8f275be')})
        self.assertTrue(env['PATH'].startswith('/home/jvpanettiere/.pal-p8-toolchain-node22-8f275be/tools/node/bin:'))
        self.assertEqual(env['GCLOUD_PROJECT'],'demo-pal-package8-prepare')
        self.assertEqual(env['npm_config_ignore_scripts'],'true')
        for name in ('CLOUDSDK_CONFIG','GOOGLE_APPLICATION_CREDENTIALS','NODE_OPTIONS','LD_PRELOAD'):
            self.assertNotIn(name,env)
    def test_no_deployment_or_destructive_commands(self):
        source=Path(m.__file__).read_text()
        for forbidden in ('functions delete','firebase deploy','set-iam-policy','services enable','unlink(','rmtree(','extractall('):
            self.assertNotIn(forbidden,source)
        self.assertIn('--frozen-lockfile',source)
        self.assertIn('--ignore-scripts',source)
        script=m.discovery_script()
        for name in m.NAMES:self.assertIn(name,script)
        self.assertIn('unauthenticated',script)
        self.assertIn('failed-precondition',script)

    def test_synthetic_discovery_against_existing_local_dependencies(self):
        node=Path.home()/'.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe'
        if not node.is_file():self.skipTest('Windows bundled Node unavailable')
        env={'SystemRoot':os.environ['SystemRoot'],'GCLOUD_PROJECT':'demo-pal-package8-prepare','FIREBASE_CONFIG':'{"projectId":"demo-pal-package8-prepare"}',
             'PAL_EMPLOYEE_LINK_ACTIVATION_MODE':'disabled','PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT':'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'}
        result=subprocess.run([str(node),'-e',m.discovery_script()],cwd=BASE/'functions-employee-link',env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30)
        self.assertEqual(result.returncode,0)
        self.assertEqual(result.stdout,b'P8_SOURCE_DISCOVERY_PASS\n')

if __name__=='__main__':unittest.main()
