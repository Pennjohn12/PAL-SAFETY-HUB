import copy
import ast
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
def load(name,path):
    spec = importlib.util.spec_from_file_location(name,ROOT/path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module

m = load('provider','tools/package8-provider-metadata-verifier.py')
fixtures = load('fixture_integration','tests/package8-corrected-update-integration.test.py')


class ProviderTests(unittest.TestCase):
    def setUp(self):
        fixtures.IntegrationTests.setUp(self)
        self.c['build'].pop('source'); self.c['build']['sourceProvenance'] = {}
        self.c['build']['results'] = {'buildStepImages':['builder']*3,'buildStepOutputs':['','','e30='],
                                     'buildStepResults':{'fetch':'','prepare':'','build':''}}
        self.c['revision']['containers'][0]['image'] = m.IMAGE_REFERENCE
        self.c['run']['template']['containers'][0]['image'] = m.IMAGE_NAME+':version_1'
        plan = self.flow.plan
        for key,value in (
            ('BUILD_SHA',plan.digest(plan.resource(self.c['build']['name'],'builds'))),
            ('REVISION_SHA',plan.digest(self.c['revision']['name'])),
            ('TEMPLATE_SHA',plan.digest(self.c['run']['template']['containers'][0]['image'])),
            ('RESULTS_SHA',plan.digest(self.c['build']['results']))):
            p = patch.object(m,key,value); p.start(); self.addCleanup(p.stop)
        self.verify = m.prepare(plan)

    def test_limited_credit_keeps_attestation_and_release_false_without_rewriting_evidence(self):
        before = copy.deepcopy(self.c)
        result = self.verify(**self.c)
        self.assertEqual(result['status'],'DISABLED_TARGET_PROVIDER_METADATA_ONLY')
        self.assertEqual(result['imageAuthority'],'GOOGLE_FUNCTION_BUILD_SERVICE_REVISION_LINKS')
        self.assertTrue(result['reviewedImmutableImagePinMatched'])
        for key in ('independentImageAttestationVerified','buildExportedOutputImageVerified',
                    'sourceToImageAttestationVerified','signedAttestationVerified','protectedInventoryRechecked',
                    'releaseReady','package8Complete','deploymentAuthorized','nextFunctionAuthorized'):
            self.assertIs(result[key],False,key)
        self.assertEqual(self.c,before)
        with self.assertRaisesRegex(ValueError,'PROVENANCE_SCHEMA'):
            self.flow.plan.verify_complete(**self.c)

    def test_source_build_runtime_revision_traffic_and_private_policy_guards(self):
        mutations = (
            lambda c:c['managed_metadata'].update(md5Hash='wrong'),
            lambda c:c['managed_metadata'].update(generation='1'),
            lambda c:c['managed_metadata'].update(timeCreated='2026-10-20T00:00:00Z'),
            lambda c:c['after']['buildConfig']['sourceProvenance']['resolvedStorageSource'].update(bucket='foreign'),
            lambda c:c['build'].update(status='FAILURE'),
            lambda c:c['build'].update(serviceAccount='foreign'),
            lambda c:c['build'].update(name=c['build']['name']+'other'),
            lambda c:c['build'].update(id='other'),
            lambda c:c['build'].update(projectId='foreign'),
            lambda c:c['build'].update(finishTime='2026-10-21T00:00:00Z'),
            lambda c:c['after']['serviceConfig'].update(service='foreign'),
            lambda c:c['after']['serviceConfig'].update(revision='foreign'),
            lambda c:c['revision'].update(name=c['revision']['name']+'other'),
            lambda c:c['revision']['containers'][0].update(image=m.IMAGE_NAME+'@sha256:'+'f'*64),
            lambda c:c['revision']['containers'][0].update(image=m.IMAGE_NAME+':latest'),
            lambda c:c['revision'].update(serviceAccount='foreign'),
            lambda c:c['revision'].update(observedGeneration='999'),
            lambda c:c['revision']['conditions'][0].update(state='CONDITION_FAILED'),
            lambda c:c['run']['trafficStatuses'][0].update(percent=99),
            lambda c:c['run']['trafficStatuses'][0].update(revision=c['revision']['name']+'other'),
            lambda c:c['after']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled'),
            lambda c:c['run']['template']['containers'][0]['env'].append({'name':'EXTRA','value':'unexpected'}),
            lambda c:c['run']['template']['containers'][0].update(image=m.IMAGE_NAME+':other'),
            lambda c:c['policy'].update(bindings=[{'role':'roles/run.invoker','members':['allUsers']}]),
        )
        for index,mutation in enumerate(mutations):
            case = copy.deepcopy(self.c); mutation(case)
            with self.subTest(index=index):
                with self.assertRaises(ValueError): self.verify(**case)

    def test_exported_or_malformed_images_and_result_drift_never_disappear_into_fallback(self):
        mutations = (
            lambda c:c['build']['results'].update(images=[]),
            lambda c:c['build']['results'].update(images=None),
            lambda c:c['build']['results'].update(images=[{'name':m.IMAGE_NAME,'digest':m.IMAGE_DIGEST}]),
            lambda c:c['build'].update(images=[m.IMAGE_NAME]),
            lambda c:c['build'].update(artifacts={'images':[m.IMAGE_NAME]}),
            lambda c:c['build'].update(artifacts=None),
            lambda c:c['build']['results'].update(extra='unreviewed'),
            lambda c:c['build']['results']['buildStepImages'].append('other'),
            lambda c:c['build'].update(source={'storageSource':{}}),
        )
        for index,mutation in enumerate(mutations):
            case = copy.deepcopy(self.c); mutation(case)
            with self.subTest(index=index):
                with self.assertRaises(ValueError): self.verify(**case)

    def test_pins_and_exact_artifact_scope_cannot_be_replaced_by_arbitrary_current_image(self):
        for key in ('PLAN_SHA','NATIVE_SHA'):
            with patch.object(m,key,'0'*64):
                with self.assertRaisesRegex(ValueError,'PROVIDER_METADATA_PIN'): m.prepare(self.flow.plan)
        for value in ('foreign/image@'+m.IMAGE_DIGEST,m.IMAGE_NAME+'evil@'+m.IMAGE_DIGEST,
                      m.IMAGE_NAME+'/../../other@'+m.IMAGE_DIGEST):
            case = copy.deepcopy(self.c); case['revision']['containers'][0]['image']=value
            with self.assertRaisesRegex(ValueError,'PROVIDER_IMMUTABLE_IMAGE_PIN'): self.verify(**case)

    def test_limited_credit_is_derived_not_read_from_input(self):
        case = copy.deepcopy(self.c)
        case['after'].update(releaseReady=True,independentImageAttestationVerified=True)
        result = self.verify(**case)
        self.assertFalse(result['releaseReady']); self.assertFalse(result['independentImageAttestationVerified'])

    def test_runtime_legacy_failure_is_fixed_and_stage_attributed(self):
        case=copy.deepcopy(self.c); case['run']['uid']='SENSITIVE_INVALID_UID'
        with self.assertRaisesRegex(ValueError,'^PROVIDER_LEGACY_RUN_UID$') as error:
            self.verify(**case)
        self.assertEqual(error.exception.provider_stage,'RUNTIME')

    def test_trusted_legacy_reason_inventory_matches_pinned_source_and_dynamic_fields(self):
        raw=(ROOT/'tools/package8-disabled-postcheck.py').read_bytes()
        reasons=set()
        for node in ast.walk(ast.parse(raw)):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='require' \
                    and len(node.args)==2 and isinstance(node.args[-1],ast.Constant):
                reasons.add(node.args[-1].value)
        self.assertEqual(set(m.LEGACY_MESSAGES),reasons|{'timeoutSeconds','maxInstanceCount','maxInstanceRequestConcurrency'})
        self.assertEqual(len(m.LEGACY_FAILURES),len(set(m.LEGACY_FAILURES.values())))
        for message,code in m.LEGACY_FAILURES.items():
            def deny(): raise ValueError(message)
            with self.assertRaisesRegex(ValueError,'^'+code+'$') as error:
                m.traced_validator(deny,'RUNTIME',set())()
            self.assertEqual(error.exception.provider_stage,'RUNTIME')

    def test_failure_stages_keep_guards_and_suppress_unknown_messages(self):
        cases=(
            ('PROVIDER_LEGACY_RUN_UID','RUNTIME',lambda c:c['run'].update(uid='SENSITIVE_INVALID_UID')),
            ('PROVIDER_LEGACY_RUN_RECONCILIATION','RUNTIME',lambda c:c['run'].update(observedGeneration='999')),
            ('PROVIDER_LEGACY_RUN_READINESS','RUNTIME',lambda c:c['run']['terminalCondition'].update(state='CONDITION_FAILED')),
            ('PROVIDER_LEGACY_FUNCTION_STATE','RUNTIME',lambda c:c['after'].update(state='FAILED')),
            ('PROVIDER_SERVICE_SCALING_MAXIMUM','RUNTIME',lambda c:c['run'].update(scaling={'maxInstanceCount':0})),
            ('PROVIDER_TRACE_VALUE_ERROR','BUILD_CHAIN',lambda c:c['build'].update(finishTime='2026-13-20T12:00:00Z')),
            ('PROVIDER_REVISION_TRAFFIC','COMPLETE',lambda c:c['run']['trafficStatuses'][0].update(revision='SENSITIVE_WRONG')),
        )
        for reason,stage,mutate in cases:
            case=copy.deepcopy(self.c); mutate(case); before=copy.deepcopy(case)
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(ValueError,'^'+reason+'$') as error: self.verify(**case)
                self.assertEqual(error.exception.provider_stage,stage)
                self.assertEqual(case,before); self.assertNotIn('SENSITIVE',str(error.exception))
        for stage in m.TRACE_STAGES:
            for error in (ValueError('Run UID SENSITIVE_TOKEN_PATH'),ValueError('SENSITIVE_ENV_BODY'),
                          KeyError('SENSITIVE_KEY'),RuntimeError('SENSITIVE_EXCEPTION')):
                def deny(): raise error
                with self.assertRaises(m.ProviderValidationError) as caught:
                    m.traced_validator(deny,stage,set())()
                self.assertEqual(caught.exception.provider_stage,stage)
                self.assertIn(caught.exception.args[0],m.SAFE_REASONS)
                self.assertNotIn('SENSITIVE',str(caught.exception))
        with patch.object(m,'runtime_checker',return_value=lambda *args, **kw: (_ for _ in ()).throw(ValueError('SENSITIVE_ENV'))):
            verify=m.prepare(self.flow.plan)
            with self.assertRaisesRegex(ValueError,'^PROVIDER_TRACE_VALUE_ERROR$') as error: verify(**self.c)
            self.assertEqual(error.exception.provider_stage,'RUNTIME')

    def test_automatic_service_mode_is_default_only_without_rewriting_or_historical_changes(self):
        plan = self.flow.plan
        original = plan.init.verify_initialized_configuration
        historical_run = plan.init.postcheck.legacy.verify_run
        for scaling in ({}, {'scalingMode':'AUTOMATIC'}):
            case = copy.deepcopy(self.c); case['run']['scaling'] = scaling
            before = copy.deepcopy(case)
            result = self.verify(**case)
            self.assertEqual(result['status'], 'DISABLED_TARGET_PROVIDER_METADATA_ONLY')
            self.assertFalse(result['releaseReady']); self.assertFalse(result['independentImageAttestationVerified'])
            self.assertEqual(case, before)
        self.assertIs(plan.init.verify_initialized_configuration, original)
        self.assertIs(plan.init.postcheck.legacy.verify_run, historical_run)
        # Historical checker bytes/globals remain intact; no installed hook.
        self.assertNotIn('_provider_service_scaling', historical_run.__globals__)
        self.assertIn("require(not value.get('scaling'), 'service scaling override')",
                      (ROOT/'tools/package8-disabled-postcheck.py').read_text())

    def test_service_scaling_rejects_unreviewed_shapes_minimum_manual_modes_and_invalid_maxima(self):
        cases = [(value,'SCHEMA') for value in (None, [], '', 0, False, 'SENSITIVE_VALUE')]
        cases += [({'scalingMode':value},'MODE') for value in
                  (None, 0, False, [], {}, '', 'MANUAL', 'SCALING_MODE_UNSPECIFIED', 'automatic', 'SENSITIVE_VALUE')]
        cases += [({key:value},'FIELDS') for key in
                  ('minInstanceCount','manualInstanceCount','SENSITIVE_KEY')
                  for value in (0,1,2,None,False)]
        cases += [({'maxInstanceCount':value},'MAXIMUM') for value in
                  (0,-1,False,True,None,'1',1.0,{},[],2147483648)]
        for scaling,suffix in cases:
            case = copy.deepcopy(self.c); case['run']['scaling'] = scaling
            before = copy.deepcopy(case)
            with self.subTest(suffix=suffix, scaling=scaling):
                with self.assertRaisesRegex(ValueError, '^PROVIDER_SERVICE_SCALING_'+suffix+'$') as error:
                    self.verify(**case)
                self.assertEqual(error.exception.provider_stage, 'RUNTIME')
                self.assertEqual(case,before); self.assertNotIn('SENSITIVE',str(error.exception))

    def test_explicit_automatic_cannot_bypass_revision_or_function_caps(self):
        for mutate in (
            lambda c:c['run']['template']['scaling'].update(maxInstanceCount=2),
            lambda c:c['run']['template']['scaling'].update(minInstanceCount=1),
            lambda c:c['after']['serviceConfig'].update(maxInstanceCount=2),
            lambda c:c['run']['template'].update(maxInstanceRequestConcurrency=2),
            lambda c:c['policy'].update(bindings=[{'role':'roles/run.invoker','members':['allUsers']}]),
        ):
            case = copy.deepcopy(self.c); case['run']['scaling'] = {'scalingMode':'AUTOMATIC'}; mutate(case)
            with self.assertRaises(ValueError): self.verify(**case)

    def test_documented_lesser_bound_accepts_positive_service_ceiling_only_with_revision_one(self):
        for maximum in (1,2,100,2147483647):
            for mode in ({},{'scalingMode':'AUTOMATIC'}):
                case=copy.deepcopy(self.c); case['run']['scaling']={'maxInstanceCount':maximum,**mode}
                before=copy.deepcopy(case); result=self.verify(**case)
                self.assertEqual(result['status'],'DISABLED_TARGET_PROVIDER_METADATA_ONLY')
                self.assertFalse(result['releaseReady']); self.assertFalse(result['independentImageAttestationVerified'])
                self.assertEqual(case,before)
        for bound in (None,{},[],{'maxInstanceCount':2},{'maxInstanceCount':True},
                      {'maxInstanceCount':1,'minInstanceCount':1},
                      {'maxInstanceCount':1,'minInstanceCount':False},
                      {'maxInstanceCount':1,'unknown':'SENSITIVE'}):
            with self.assertRaisesRegex(ValueError,'^PROVIDER_SERVICE_SCALING_REVISION_BOUND$'):
                m.service_scaling({'maxInstanceCount':100},bound)
        for mutate in (
            lambda c:c['after']['serviceConfig'].update(maxInstanceCount=2),
            lambda c:c['run']['template']['scaling'].update(maxInstanceCount=2),
            lambda c:c['revision']['scaling'].update(maxInstanceCount=2),
            lambda c:c['run']['template']['scaling'].update(minInstanceCount=1),
            lambda c:c['run']['trafficStatuses'].append(copy.deepcopy(c['run']['trafficStatuses'][0])),
            lambda c:c['run']['trafficStatuses'][0].update(percent=99),
        ):
            case=copy.deepcopy(self.c); case['run']['scaling']={'maxInstanceCount':100}; mutate(case)
            with self.assertRaises(ValueError): self.verify(**case)

    def test_private_runtime_changes_only_reviewed_predicate_and_namespace_bindings(self):
        original = self.flow.plan.init.verify_initialized_configuration
        postcheck = self.flow.plan.init.postcheck
        legacy = postcheck.legacy
        snapshots = [dict(original.__globals__), dict(postcheck.verify_updated_configuration.__globals__),
                     dict(legacy.__dict__)]
        private = m.runtime_checker(self.flow.plan)
        private_post = private.__globals__['postcheck'].verify_updated_configuration
        private_legacy = private_post.__globals__['legacy']
        self.assertIs(private.__code__, original.__code__)
        self.assertIs(private_post.__code__, postcheck.verify_updated_configuration.__code__)
        for before, after, expected in (
            (snapshots[0], private.__globals__, {'postcheck'}),
            (snapshots[1], private_post.__globals__, {'legacy'}),
            (snapshots[2], private_legacy.__dict__, {'verify_run','_provider_service_scaling'}),
        ):
            changed = {k for k in set(before)|set(after) if k not in before or k not in after
                       or before[k] is not after[k]}
            self.assertEqual(changed,expected)
        for before, after in zip(snapshots,(original.__globals__,
                    postcheck.verify_updated_configuration.__globals__,legacy.__dict__)):
            self.assertEqual(set(before),set(after))
            self.assertTrue(all(after[k] is value for k,value in before.items()))
        self.assertIs(private_legacy._provider_service_scaling,m.service_scaling)
        # Independently transform the one reviewed AST node, then compare the
        # real private function's executable code/constants/names. Every other
        # historical assertion must survive byte-for-byte in its code stream.
        tree = ast.parse((ROOT/'tools/package8-disabled-postcheck.py').read_bytes())
        node = next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='verify_run')
        matches = [n for n in node.body if isinstance(n,ast.Expr) and isinstance(n.value,ast.Call)
                   and isinstance(n.value.func,ast.Name) and n.value.func.id=='require'
                   and isinstance(n.value.args[-1],ast.Constant)
                   and n.value.args[-1].value=='service scaling override']
        self.assertEqual(len(matches),1)
        replacement = ast.parse("_provider_service_scaling(value.get('scaling', {}), template.get('scaling'))").body[0]
        node.body[node.body.index(matches[0])] = replacement
        namespace = {}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[node],type_ignores=[])),
                     'independent_reviewed_predicate','exec'),namespace)
        actual, expected = private_legacy.verify_run.__code__, namespace['verify_run'].__code__
        self.assertEqual(actual.co_code,expected.co_code)
        self.assertEqual(actual.co_consts,expected.co_consts)
        self.assertEqual(actual.co_names,expected.co_names)

    def test_tracing_does_not_swallow_denials_or_accept_changed_checker_source(self):
        for filename in m.CHECKER_PINS:
            changed=dict(m.CHECKER_PINS); changed[filename]='0'*64
            with patch.object(m,'CHECKER_PINS',changed):
                with self.assertRaisesRegex(ValueError,'^PROVIDER_METADATA_PIN$'): m.prepare(self.flow.plan)
        self.assertEqual(m.traced_validator(lambda value:value,'COMPLETE',set())('UNCHANGED'),'UNCHANGED')

    def test_exact_short_revision_parent_is_bound_to_pinned_full_revision(self):
        case = copy.deepcopy(self.c)
        case['revision']['service'] = self.flow.plan.FIRST.lower()
        before = copy.deepcopy(case)
        self.assertEqual(self.verify(**case)['status'], 'DISABLED_TARGET_PROVIDER_METADATA_ONLY')
        self.assertEqual(case, before)

    def test_short_traffic_and_created_revision_references_keep_exact_pinned_identity(self):
        case = copy.deepcopy(self.c)
        short = case['revision']['name'].rsplit('/', 1)[1]
        case['run']['trafficStatuses'][0]['revision'] = short
        case['run']['latestCreatedRevision'] = short
        before = copy.deepcopy(case)
        self.assertEqual(self.verify(**case)['status'], 'DISABLED_TARGET_PROVIDER_METADATA_ONLY')
        self.assertEqual(case, before)

    def test_reference_forms_bind_to_exact_anchor_without_broadening_revision_names(self):
        plan = self.flow.plan; name = self.c['revision']['name']; short = name.rsplit('/',1)[1]
        fields = (
            ('PROVIDER_REVISION_FUNCTION', lambda c,v:c['after']['serviceConfig'].update(revision=v)),
            ('PROVIDER_REVISION_CREATED', lambda c,v:c['run'].update(latestCreatedRevision=v)),
            ('PROVIDER_REVISION_TRAFFIC', lambda c,v:c['run']['trafficStatuses'][0].update(revision=v)),
            ('PROVIDER_REVISION_READY', lambda c,v:c['run'].update(latestReadyRevision=v)),
        )
        for label, mutate in fields:
            forms = (name, name.replace(plan.PROJECT,plan.NUMBER))
            if label != 'PROVIDER_REVISION_READY': forms += (short,)
            for value in forms:
                case = copy.deepcopy(self.c); mutate(case,value)
                with self.subTest(label=label,value=value):
                    self.assertEqual(self.verify(**case)['status'],'DISABLED_TARGET_PROVIDER_METADATA_ONLY')
            for value in (None,'',{},[],7,'latest',short+'other',short.upper(),'../'+short,
                          name.replace(plan.PROJECT,'foreign'),name.replace(plan.REGION,'us-east1'),
                          name.replace('/services/'+plan.FIRST.lower(),'/services/other'),
                          name.replace('-00001-abc','-00002-xyz'),'SENSITIVE_TOKEN_PATH'):
                case = copy.deepcopy(self.c); mutate(case,value)
                with self.subTest(label=label,value=value):
                    with self.assertRaisesRegex(ValueError,'^'+label+'$'): self.verify(**case)
        case = copy.deepcopy(self.c); case['run']['latestReadyRevision'] = short
        with self.assertRaisesRegex(ValueError,'^PROVIDER_REVISION_READY$'): self.verify(**case)

    def test_reference_anchor_never_defaults_or_accepts_coherent_replacement(self):
        plan=self.flow.plan; name=self.c['revision']['name']
        for value in (name+'other',name.replace(plan.PROJECT,'foreign'),name.rsplit('/',1)[1],None):
            case=copy.deepcopy(self.c); case['revision']['name']=value
            with self.assertRaisesRegex(ValueError,'^PROVIDER_REVISION_NAME$'): self.verify(**case)
        case=copy.deepcopy(self.c); new=name+'other'; case['revision']['name']=new
        case['after']['serviceConfig']['revision']=new; case['run']['latestReadyRevision']=new
        case['run']['latestCreatedRevision']=new; case['run']['trafficStatuses'][0]['revision']=new
        with self.assertRaisesRegex(ValueError,'^PROVIDER_REVISION_NAME$'): self.verify(**case)
        for label in ('SENSITIVE_LABEL',{},None):
            with self.assertRaisesRegex(ValueError,'^PROVIDER_REVISION_LABEL$'):
                m.revision_field(plan,name,label,self.c['revision'])

    def test_revision_parent_missing_malformed_and_foreign_forms_fail_fixed(self):
        plan = self.flow.plan
        expected = f'projects/{plan.PROJECT}/locations/{plan.REGION}/services/{plan.FIRST.lower()}'
        for value in (expected, expected.replace(plan.PROJECT, plan.NUMBER), plan.FIRST.lower()):
            case = copy.deepcopy(self.c); case['revision']['service'] = value
            self.assertEqual(self.verify(**case)['status'], 'DISABLED_TARGET_PROVIDER_METADATA_ONLY')
        bad = (None, '', {}, [], 7, plan.FIRST, plan.FIRST.lower()+'other',
               expected.replace(plan.PROJECT, 'foreign'), expected.replace(plan.REGION, 'us-east1'),
               expected+'/revisions/other', '../'+plan.FIRST.lower(), 'SENSITIVE_TOKEN_PATH')
        for value in bad:
            case = copy.deepcopy(self.c); case['revision']['service'] = value
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, '^PROVIDER_RESOURCE_REVISION_SERVICE$'):
                    self.verify(**case)
        case = copy.deepcopy(self.c); case['revision'].pop('service')
        with self.assertRaisesRegex(ValueError, '^PROVIDER_RESOURCE_REVISION_SERVICE$'): self.verify(**case)
        for name in (self.c['revision']['name']+'other',
                     self.c['revision']['name'].replace(plan.PROJECT, 'foreign')):
            revision = copy.deepcopy(self.c['revision']); revision['name'] = name
            with self.assertRaisesRegex(ValueError, '^PROVIDER_RESOURCE_REVISION_SERVICE$'):
                m.resource_field(plan, plan.FIRST.lower(), 'services', 'PROVIDER_RESOURCE_REVISION_SERVICE', revision)

    def test_each_resource_field_is_classified_without_exposing_input_or_broadening_scope(self):
        plan = self.flow.plan
        mutations = (
            ('PROVIDER_RESOURCE_FUNCTION_BUILD', lambda c: c['after']['buildConfig'].update(build=None)),
            ('PROVIDER_RESOURCE_BUILD_NAME', lambda c: c['build'].update(name='SENSITIVE_TOKEN_PATH')),
            ('PROVIDER_RESOURCE_FUNCTION_SERVICE', lambda c: c['after']['serviceConfig'].update(service=plan.FIRST.lower())),
            ('PROVIDER_RESOURCE_RUN_SERVICE', lambda c: c['run'].update(name=plan.FIRST.lower())),
        )
        for reason, mutate in mutations:
            case = copy.deepcopy(self.c); mutate(case)
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(ValueError, '^'+reason+'$'): self.verify(**case)
        with self.assertRaisesRegex(ValueError, '^PROVIDER_RESOURCE_LABEL$'):
            m.resource_field(plan, 'SENSITIVE_TOKEN_PATH', 'services', 'SENSITIVE_LABEL')

    def test_pure_module_has_no_cloud_entrypoint_and_all_fixed_reasons_are_available(self):
        tree = ast.parse((ROOT/'tools/package8-provider-metadata-verifier.py').read_bytes())
        imports = {node.names[0].name for node in tree.body if isinstance(node,ast.Import)}
        self.assertEqual(imports,{'ast','hashlib','re','types'})
        reasons = set()
        for node in ast.walk(tree):
            if isinstance(node,ast.Call):
                name = node.func.id if isinstance(node.func,ast.Name) else getattr(node.func,'attr',None)
                args = node.args
                if name == 'require' and len(args) >= 2 and isinstance(args[-1],ast.Constant):
                    reasons.add(args[-1].value)
                if name == 'ValueError' and len(args) == 1 and isinstance(args[0],ast.Constant):
                    reasons.add(args[0].value)
        self.assertTrue(reasons <= m.SAFE_REASONS)
        self.assertFalse(hasattr(m,'main')); self.assertFalse(hasattr(m,'configure'))


if __name__ == '__main__': unittest.main()
