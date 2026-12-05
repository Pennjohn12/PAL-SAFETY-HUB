import ast
import copy
import hashlib
import importlib.util
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT/path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


m = load('preparation', 'tools/package8-provider-readback-preparation.py')
fixtures = load('provider_tests', 'tests/package8-provider-metadata-verifier.test.py')


class PreparationTests(unittest.TestCase):
    def setUp(self):
        fixtures.ProviderTests.setUp(self)

    def run_case(self, status=200, claim_failure=False, sensitive_error=False):
        old = load('readback_tests', 'tests/package8-corrected-readback.test.py')
        original_load = old.load; original_execute = old.m.execute
        original_definitions = m.definitions
        base = original_load('runner', 'tools/package8-corrected-update-run.py').adapter()
        def replacement(name, path):
            if name == 'runner': return types.SimpleNamespace(adapter=lambda: base)
            return original_load(name, path)
        def definitions(path, sha):
            module, raw = original_definitions(path, sha)
            if path.name == 'package8-provider-metadata-verifier.py':
                # Synthetic fixture pins only; no production implementation branch.
                for key in ('BUILD_SHA', 'REVISION_SHA', 'TEMPLATE_SHA', 'RESULTS_SHA'):
                    setattr(module, key, getattr(fixtures.m, key))
            return module, raw
        def pinned(path, size, sha):
            raw = (ROOT/path.relative_to(old.m.ROOT)).read_bytes()
            self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), (size, sha))
            return raw
        def execute(*args):
            reader = types.ModuleType('fixture_reader'); reader.__dict__.update(old.m.__dict__)
            reader.load = lambda: args
            before_prefix = reader.PREFIX
            with patch.object(base, 'read_pinned', side_effect=pinned), \
                 patch.object(m, 'definitions', side_effect=definitions):
                prepared, prepared_args = m.prepare(reader)
            self.assertEqual(reader.PREFIX, before_prefix)
            self.assertIs(old.m.execute, execute)
            if sensitive_error:
                def deny(**kw): raise RuntimeError('SENSITIVE_TOKEN_EMAIL_PATH')
                # Exercise the exact classified boundary used by prepare.
                native, _ = original_definitions(ROOT/'tools/package8-native-provenance-readback.py', m.NATIVE_SHA)
                self.flow.plan.verify_complete = native.classified_verifier(deny, self.flow.SAFE_REASONS)
            return prepared(*prepared_args)
        with patch.object(old, 'load', side_effect=replacement), patch.object(old.m, 'execute', execute):
            result = old.ReadbackTests.run_case(self, status, claim_failure)
        self.assertIs(old.m.execute, original_execute)
        return result

    def test_actual_io_six_gets_four_session_commands_zero_mutations_limited_credit(self):
        before = copy.deepcopy(self.c)
        code, result, requests, commands = self.run_case()
        self.assertEqual(code, 0, result)
        self.assertEqual(result['status'], m.STATUS)
        self.assertEqual(len(requests), 6); self.assertEqual(len(commands), 4)
        self.assertTrue(all(method == 'GET' for method, _, _ in requests))
        for key in ('independentImageAttestationVerified', 'buildExportedOutputImageVerified',
                    'signedAttestationVerified', 'releaseReady', 'package8Complete',
                    'deploymentChainVerified', 'protectedInventoryRechecked', 'buildPerformed', 'retryAllowed'):
            self.assertIs(result[key], False, key)
        self.assertEqual(result['checks']['status'], m.STATUS)
        self.assertEqual(self.c, before)

    def test_consumed_claim_stops_before_credentials_or_http(self):
        code, result, requests, commands = self.run_case(claim_failure=True)
        self.assertEqual(code, 1); self.assertEqual(result['status'], 'STOP')
        self.assertEqual(requests, []); self.assertEqual(commands, [])

    def test_automatic_default_and_count_denial_through_actual_reader(self):
        self.c['run']['scaling'] = {'scalingMode':'AUTOMATIC'}
        before = copy.deepcopy(self.c)
        code, result, requests, commands = self.run_case()
        self.assertEqual(code,0,result); self.assertEqual(len(requests),6); self.assertEqual(len(commands),4)
        self.assertEqual(self.c,before)
        self.assertFalse(result['releaseReady']); self.assertFalse(result['independentImageAttestationVerified'])
        self.c['run']['scaling'] = {'maxInstanceCount':100}
        before = copy.deepcopy(self.c)
        code, result, requests, commands = self.run_case()
        self.assertEqual(code,0,result); self.assertEqual(len(requests),6); self.assertEqual(len(commands),4)
        self.assertEqual(self.c,before); self.assertFalse(result['releaseReady'])
        self.c['run']['scaling']['maxInstanceCount'] = 0
        code, result, requests, commands = self.run_case()
        self.assertEqual(code,1); self.assertEqual(len(requests),6); self.assertEqual(len(commands),4)
        self.assertEqual(result['reason'],'PROVIDER_SERVICE_SCALING_MAXIMUM')
        self.assertEqual(result['validatorStage'],'RUNTIME'); self.assertFalse(result['retryAllowed'])

    def test_exact_short_parent_and_fixed_resource_failure_through_actual_reader(self):
        self.c['revision']['service'] = self.flow.plan.FIRST.lower()
        before = copy.deepcopy(self.c)
        code, result, requests, commands = self.run_case()
        self.assertEqual(code, 0, result); self.assertEqual(len(requests), 6)
        self.assertEqual(len(commands), 4); self.assertEqual(self.c, before)
        self.assertEqual(result['status'], m.STATUS); self.assertFalse(result['releaseReady'])
        self.assertFalse(result['independentImageAttestationVerified'])
        self.c['revision']['service'] = 'SENSITIVE_WRONG_PARENT'
        code, result, requests, _ = self.run_case()
        self.assertEqual(code, 1); self.assertEqual(len(requests), 6)
        self.assertEqual(result['reason'], 'PROVIDER_RESOURCE_REVISION_SERVICE')
        self.assertNotIn('checks', result); self.assertNotIn('SENSITIVE', str(result))

    def test_http_denial_and_runtime_drift_stop_without_success_credit(self):
        code, result, requests, _ = self.run_case(status=403)
        self.assertEqual(code, 1); self.assertEqual(result['reason'], 'HTTP_STATUS')
        self.assertNotIn('validatorStage',result)
        self.assertEqual(len(requests), 5); self.assertNotIn('checks', result)
        self.c['revision']['observedGeneration'] = '999'
        code, result, requests, _ = self.run_case()
        self.assertEqual(code, 1); self.assertEqual(result['reason'], 'REVISION_STATE')
        self.assertEqual(len(requests), 6); self.assertNotIn('checks', result)

    def test_unknown_validator_error_is_fixed_not_sensitive_output(self):
        code, result, _, _ = self.run_case(sensitive_error=True)
        self.assertEqual(code, 1); self.assertEqual(result['reason'], 'VALIDATOR_EXCEPTION')
        self.assertNotIn('SENSITIVE', str(result))
        self.assertNotIn('validatorStage',result)

    def test_actual_reader_retains_fixed_inner_failure_stage_without_raw_error_data(self):
        original=copy.deepcopy(self.c)
        cases=(
            ('PROVIDER_LEGACY_RUN_UID','RUNTIME',lambda c:c['run'].update(uid='SENSITIVE_BAD_UID')),
            ('MANAGED_METADATA','BUILD_CHAIN',lambda c:c['managed_metadata'].update(md5Hash='SENSITIVE_BAD_HASH')),
            ('PROVIDER_REVISION_TRAFFIC','COMPLETE',lambda c:c['run']['trafficStatuses'][0].update(revision='SENSITIVE_BAD_TRAFFIC')),
        )
        for reason,stage,mutate in cases:
            self.c=copy.deepcopy(original); mutate(self.c)
            with self.subTest(reason=reason):
                code,result,requests,commands=self.run_case()
                self.assertEqual(code,1); self.assertEqual(len(requests),6); self.assertEqual(len(commands),4)
                self.assertEqual(result['reason'],reason); self.assertEqual(result['validatorStage'],stage)
                self.assertNotIn('checks',result); self.assertNotIn('SENSITIVE',str(result))

    def test_short_reference_integration_and_exact_traffic_failure(self):
        short=self.c['revision']['name'].rsplit('/',1)[1]
        self.c['run']['latestCreatedRevision']=short
        self.c['run']['trafficStatuses'][0]['revision']=short
        before=copy.deepcopy(self.c)
        code,result,requests,commands=self.run_case()
        self.assertEqual(code,0,result); self.assertEqual(len(requests),6)
        self.assertEqual(len(commands),4); self.assertEqual(self.c,before)
        self.assertFalse(result['releaseReady']); self.assertFalse(result['independentImageAttestationVerified'])
        self.c['run']['trafficStatuses'][0]['revision']='SENSITIVE_WRONG_REVISION'
        code,result,requests,_=self.run_case()
        self.assertEqual(code,1); self.assertEqual(len(requests),6)
        self.assertEqual(result['reason'],'PROVIDER_REVISION_TRAFFIC')
        self.assertNotIn('checks',result); self.assertNotIn('SENSITIVE',str(result))

    def test_ready_lookup_keeps_full_path_and_fixed_field_reason_before_revision_get(self):
        native=ast.parse((ROOT/'tools/package8-native-provenance-readback.py').read_bytes())
        calls=[n for n in ast.walk(native) if isinstance(n,ast.Call)
               and isinstance(n.func,ast.Attribute) and n.func.attr=='revision_resource']
        self.assertEqual(len(calls),1)
        self.assertEqual(ast.unparse(calls[0].args[0]),"run.get('latestReadyRevision')")
        self.c['run']['latestReadyRevision']=self.c['revision']['name'].rsplit('/',1)[1]
        code,result,requests,commands=self.run_case()
        self.assertEqual(code,1); self.assertEqual(len(requests),4); self.assertEqual(len(commands),4)
        self.assertEqual(result['reason'],'PROVIDER_REVISION_READY'); self.assertNotIn('checks',result)

    def test_pins_and_import_boundary_do_not_invoke_loader_or_executor(self):
        reader = types.SimpleNamespace(__file__=str(ROOT/'tools/package8-corrected-readback.py'),
                                      load=lambda: self.fail('loader called before pin checks'))
        for key in ('READER_SHA', 'NATIVE_SHA', 'PROVIDER_SHA'):
            with patch.object(m, key, '0'*64):
                with self.assertRaisesRegex(ValueError, 'PROVIDER_PREPARATION_PIN'): m.prepare(reader)
        tree = ast.parse((ROOT/'tools/package8-provider-readback-preparation.py').read_bytes())
        self.assertFalse(hasattr(m, 'main'))
        self.assertFalse(any(isinstance(n, ast.If) for n in tree.body))


if __name__ == '__main__': unittest.main()
