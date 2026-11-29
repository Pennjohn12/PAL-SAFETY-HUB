import copy
import importlib.util
from pathlib import Path
import unittest
import types
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT/path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module

m = load('native', 'tools/package8-native-provenance-readback.py')
fixtures = load('corrected_fixtures', 'tests/package8-corrected-update-integration.test.py')


class NativeTests(unittest.TestCase):
    def setUp(self):
        fixtures.IntegrationTests.setUp(self)

    def verify(self, case):
        return self.flow.plan.verify_complete(**case)

    def native(self):
        case = copy.deepcopy(self.c)
        case['build'].pop('source'); case['build']['sourceProvenance'] = {}
        return case

    def test_observed_shape_old_gate_rejects_new_metadata_chain_accepts_without_rewriting(self):
        case = self.native(); before = copy.deepcopy(case)
        with self.assertRaisesRegex(ValueError, 'PROVENANCE_SCHEMA'): self.verify(case)
        m.install(self.flow.plan)
        result = self.verify(case)
        self.assertEqual(result['sourceAuthority'], 'FUNCTION_OUTPUT_BUILD_LINK_AND_SOURCE_PROVENANCE')
        self.assertFalse(result['releaseReady']); self.assertFalse(result['signedAttestationVerified'])
        self.assertEqual(case, before)

    def test_existing_corroborated_source_path_still_passes(self):
        m.install(self.flow.plan)
        self.assertEqual(self.verify(self.c)['sourceAuthority'], 'FUNCTION_AND_BUILD_SOURCE_PROVENANCE')

    def test_missing_malformed_or_conflicting_source_never_becomes_native_fallback(self):
        m.install(self.flow.plan)
        mutations = (
            lambda c: c['build'].pop('sourceProvenance'),
            lambda c: c['build'].update(sourceProvenance=None),
            lambda c: c['build'].update(sourceProvenance={'unknown': {}}),
            lambda c: c['build'].update(source=None),
            lambda c: c['after']['buildConfig'].update(sourceProvenance={}),
            lambda c: c['after']['buildConfig']['sourceProvenance']['resolvedStorageSource'].update(bucket='foreign'),
            lambda c: c['after']['buildConfig']['sourceProvenance']['resolvedStorageSource'].pop('generation'),
        )
        for mutation in mutations:
            case = self.native(); mutation(case)
            with self.subTest(mutation=mutations.index(mutation)):
                with self.assertRaises(ValueError): self.verify(case)
        case = copy.deepcopy(self.c)
        case['build']['sourceProvenance']['resolvedStorageSource']['generation'] = '9999999999999999'
        with self.assertRaises(ValueError): self.verify(case)

    def test_actual_complete_validator_keeps_source_worker_image_runtime_and_iam_checks(self):
        m.install(self.flow.plan)
        mutations = (
            lambda c: c['managed_metadata'].update(md5Hash='wrong'),
            lambda c: c['managed_metadata'].update(generation='999'),
            lambda c: c['build'].update(serviceAccount='foreign'),
            lambda c: c['build'].update(status='FAILURE'),
            lambda c: c['build'].update(name=c['build']['name']+'other'),
            lambda c: c['revision']['containers'][0].update(image='foreign'),
            lambda c: c['revision'].update(serviceAccount='foreign'),
            lambda c: c['policy'].update(bindings=[{'role':'roles/run.invoker','members':['allUsers']}]),
            lambda c: c['after']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled'),
        )
        for mutation in mutations:
            case = self.native(); mutation(case)
            with self.subTest(mutation=mutations.index(mutation)):
                with self.assertRaises(ValueError): self.verify(case)

    def test_actual_read_only_collector_and_chain_six_gets_zero_patch(self):
        old = load('readback_tests', 'tests/package8-corrected-readback.test.py')
        original_load = old.load
        base = original_load('runner', 'tools/package8-corrected-update-run.py').adapter()
        self.c = self.native()
        reader = types.SimpleNamespace(ROOT=ROOT, load=lambda: (base, self.flow, None, None, fixtures.PAYLOAD))
        def pinned(path, size, sha):
            raw = path.read_bytes()
            self.assertEqual((len(raw), m.hashlib.sha256(raw).hexdigest()), (size, sha))
            return raw
        with patch.object(base, 'read_pinned', side_effect=pinned):
            m.configure(reader)
        def replacement(name, path):
            if name == 'runner': return types.SimpleNamespace(adapter=lambda: base)
            return original_load(name, path)
        with patch.object(old, 'load', side_effect=replacement):
            code, result, requests, commands = old.ReadbackTests.run_case(self)
            self.c['revision']['observedGeneration'] = '999'
            denied_code, denied_result, denied_requests, _ = old.ReadbackTests.run_case(self)
        self.assertEqual(code, 0, result)
        self.assertEqual(len(commands), 4); self.assertEqual(len(requests), 6)
        self.assertTrue(all(method == 'GET' for method, _, _ in requests))
        self.assertFalse(result['buildPerformed']); self.assertFalse(result['protectedInventoryRechecked'])
        self.assertEqual(result['checks']['sourceAuthority'], 'FUNCTION_OUTPUT_BUILD_LINK_AND_SOURCE_PROVENANCE')
        self.assertEqual(denied_code, 1)
        self.assertEqual(denied_result['reason'], 'REVISION_STATE')
        self.assertEqual(len(denied_requests), 6)

    def test_literal_reason_coverage_and_sensitive_exception_suppression(self):
        reasons = set()
        for name in ('package8-sdk14-first-update-plan.py', 'package8-sdk14-runtime-initialization.py',
                     'package8-sdk14-update-postcheck.py', 'package8-disabled-postcheck.py'):
            reasons |= m.fixed_reason_literals((ROOT/'tools'/name).read_bytes())
        for name in ('REVISION_STATE', 'BUILD_IMAGES', 'ENV_SCHEMA', 'TEMPLATE_IMAGE_BINDING'):
            self.assertIn(name, reasons)
            def denied(**kwargs): raise ValueError(name)
            with self.assertRaisesRegex(ValueError, '^'+name+'$'):
                m.classified_verifier(denied, reasons)()
        for error, fixed in ((ValueError('SENSITIVE_USER_TOKEN'), 'VALIDATOR_VALUE_ERROR'),
                             (KeyError('SENSITIVE_PATH'), 'VALIDATOR_KEY_ERROR'),
                             (TypeError('SENSITIVE_BODY'), 'VALIDATOR_TYPE_ERROR'),
                             (RuntimeError('SENSITIVE_OTHER'), 'VALIDATOR_EXCEPTION')):
            def denied(**kwargs): raise error
            with self.assertRaisesRegex(ValueError, '^'+fixed+'$'):
                m.classified_verifier(denied, reasons)()
        self.assertEqual(m.classified_verifier(lambda **kw: 'UNCHANGED', reasons)(), 'UNCHANGED')


if __name__ == '__main__': unittest.main()
