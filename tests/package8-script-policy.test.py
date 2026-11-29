import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('script_policy', ROOT / 'tools/package8-script-policy-prepare.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class ScriptPolicy(unittest.TestCase):
    def test_exact_local_change_and_frozen_dependencies(self):
        values = m.sources()
        self.assertEqual(len(values), 17)
        self.assertEqual(values['pnpm-workspace.yaml'].replace(b'\r\n', b'\n').count(m.POLICY), 1)

    def test_deny_only_exact_versions(self):
        text = m.POLICY.decode()
        self.assertIn('strictDepBuilds: true', text)
        self.assertIn("'@firebase/util@1.15.3': false", text)
        self.assertIn("'protobufjs@7.6.6': false", text)
        self.assertEqual(text.count(': false'), 2)
        self.assertNotIn('dangerouslyAllowAllBuilds', text)

    def test_real_offline_installs_not_ignore_scripts(self):
        text = (ROOT / 'tools/package8-script-policy-offline-run.ps1').read_text()
        for required in ('--offline', '--frozen-lockfile', '--ignore-scripts=false', '--config.strict-dep-builds=true', '--config.side-effects-cache=false',
                         'ERR_PNPM_IGNORED_BUILDS', "Remove('npm_config_ignore_scripts')", 'negative-unreviewed', 'Require-ExactWorkspaceAcl'):
            self.assertIn(required, text)
        self.assertNotIn("'audit'", text)
        self.assertNotIn('Remove-Item', text)
        self.assertNotIn('firebase deploy', text)

    def test_source_and_cache_isolation(self):
        text = (ROOT / 'tools/package8-script-policy-prepare.py').read_text()
        self.assertIn("extractor.create_tree(WORK / 'candidate', values)", text)
        self.assertIn("with target.open('xb')", text)
        self.assertIn('cache_manifest() != prior', text)
        self.assertIn("[version / 'index.db', *files.rglob('*')]", text)
        self.assertNotIn("CACHE.rglob('*')", text)
        self.assertNotIn('rmtree', text)

    def test_genuine_verification_cache_and_no_security_bypass(self):
        body = m.verified_cache()
        self.assertEqual(m.sha(body), m.VERDICT_SHA)
        text = (ROOT / 'tools/package8-script-policy-offline-run.ps1').read_text()
        self.assertNotIn('--trust-lockfile', text)
        self.assertNotIn('minimum-release-age=0', text)
        self.assertIn('--config.fetch-retries=0', text)
        self.assertIn('priorVerificationCacheReused=$true', text)

    def test_candidate_archive_is_deterministic_and_one_member_differs(self):
        spec = importlib.util.spec_from_file_location('policy_package', ROOT / 'tools/package8-script-policy-package.py')
        package = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(package)
        payload, receipt = package.prepare()
        self.assertEqual(package.prepare(), (payload, receipt))
        self.assertEqual(receipt['changedMembers'], ['pnpm-workspace.yaml'])
        self.assertEqual(len(receipt['members']), 17)
        self.assertEqual(receipt['scope'], 'LOCAL_DENY_ONLY_CANDIDATE_NOT_UPLOADED')


if __name__ == '__main__':
    unittest.main()
