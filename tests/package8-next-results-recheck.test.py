import ast
import copy
import hashlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module
m=load('next_saved_recheck','tools/package8-next-results-recheck.py')

class SavedRecheckTests(unittest.TestCase):
    def value(self):
        return {'buildStepImages':['builder'],'buildStepOutputs':[''],
                'buildStepResults':{'build':{'results':{'example':'opaque'}},'empty':{}}}

    def test_documented_nested_maps_are_valid_immutable_and_not_attestation(self):
        value=self.value(); before=copy.deepcopy(value); m.native_results(value)
        self.assertEqual(value,before)
        for step in ({},{'results':{}}):
            value=self.value(); value['buildStepResults']['build']=step; m.native_results(value)

    def test_flat_strings_unknown_fields_and_invalid_nested_types_fail(self):
        mutations=(lambda v:v['buildStepResults'].update(build='old-flat-fixture'),
            lambda v:v['buildStepResults'].update(build=[]),
            lambda v:v['buildStepResults']['build'].update(extra='sensitive'),
            lambda v:v['buildStepResults']['build'].update(results=None),
            lambda v:v['buildStepResults']['build']['results'].update(example=1),
            lambda v:v.update(images=[]),lambda v:v.update(artifactManifest='path'),
            lambda v:v.update(buildStepImages=[]),lambda v:v['buildStepOutputs'].append(None))
        for mutate in mutations:
            value=self.value(); mutate(value)
            with self.assertRaisesRegex(ValueError,'^NEXT_NATIVE_RESULTS_SCHEMA$'): m.native_results(value)

    def test_counts_key_value_and_aggregate_bounds(self):
        mutations=(lambda v:v.update(buildStepImages=['x']*129),
            lambda v:v.update(buildStepResults={str(k):{} for k in range(129)}),
            lambda v:v['buildStepResults']['build'].update(results={str(k):'v' for k in range(129)}),
            lambda v:v['buildStepResults'].update({'x'*129:{}}),
            lambda v:v['buildStepResults']['build'].update(results={'':'x'}),
            lambda v:v['buildStepResults']['build'].update(results={'x':'x'*1048577}),
            lambda v:v.update(buildStepOutputs=['x'*1048576]*3))
        for mutate in mutations:
            value=self.value(); mutate(value)
            with self.assertRaises(ValueError): m.native_results(value)

    def test_successor_changes_exactly_one_predicate_in_pinned_source(self):
        raw=(ROOT/'tools/package8-next-disabled-postcheck.py').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),m.OLD_POSTCHECK_SHA)
        result=m.corrected_verifier(raw,ROOT/'tools/package8-next-disabled-postcheck.py')
        self.assertIs(result.native_results,m.native_results)
        with self.assertRaises(ValueError): m.corrected_verifier(raw+b'\n',ROOT/'tools/package8-next-disabled-postcheck.py')
        self.assertEqual((ROOT/'tools/package8-next-disabled-postcheck.py').read_bytes(),raw)

    def test_actual_pure_helper_factory_binds_every_carrier_dependency(self):
        raw=(ROOT/'tools/package8-next-postcheck-diagnostic.py').read_bytes()
        prefix='projects/pal-safety-hub-staging/locations/us-central1/'
        record={'name':prefix+'operations/example','done':True,'failed':False,'build':prefix+'builds/example'}
        helper=m.pure_helpers(raw)
        self.assertEqual(helper.carrier(record)['metadata']['target'],m.TARGET)
        self.assertEqual(helper.reasons({'example.py':b"raise ValueError('NEXT_NATIVE_RESULTS_SCHEMA')"}),{'NEXT_NATIVE_RESULTS_SCHEMA'})
        self.assertEqual(helper.classify(ValueError('private token'),set()),('UNCLASSIFIED_CHECK_FAILURE','POSTCHECK'))
        # Reproduces the executed V1 defect without IO; V2 must not omit PROJECT.
        omitted=dict(helper.carrier.__globals__); omitted.pop('PROJECT')
        import types
        with self.assertRaises(NameError): types.FunctionType(helper.carrier.__code__,omitted)(record)
        with self.assertRaises(ValueError): helper.carrier({**record,'done':1})
        with self.assertRaises(ValueError): m.pure_helpers(raw+b'\n')

    def test_actual_verifier_nested_result_and_security_rejections(self):
        cases=load('saved_existing_cases','tests/package8-next-disabled-postcheck.test.py')
        case=cases.PostcheckTests('test_actual_postcheck_accepts_only_limited_provider_link_credit')
        case.setUp(); self.addCleanup(case.doCleanups)
        module=m.corrected_verifier((ROOT/'tools/package8-next-disabled-postcheck.py').read_bytes(),ROOT/'tools/package8-next-disabled-postcheck.py')
        module.pinned=cases.m.pinned
        args=copy.deepcopy(case.args); args['build']['results']=self.value()
        result=module.verify(**args)
        self.assertFalse(result['releaseReady']); self.assertFalse(result['reviewedIndependentImagePinMatched'])
        for mutation in (lambda a:a['policy'].update(bindings=[{'role':'roles/run.invoker','members':['allUsers']}]),
                         lambda a:a['revision']['scaling'].update(maxInstanceCount=2),
                         lambda a:a['after']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled'),
                         lambda a:a['managed_metadata'].update(md5Hash='wrong'),
                         lambda a:a['revision']['containers'][0].update(image='foreign')):
            changed=copy.deepcopy(args); mutation(changed)
            with self.assertRaises(ValueError): module.verify(**changed)

    def test_no_transport_credential_or_mutation_surface_and_one_shot_output(self):
        raw=(ROOT/'tools/package8-next-results-recheck.py').read_text(); tree=ast.parse(raw)
        imports={node.name for item in ast.walk(tree) if isinstance(item,(ast.Import,ast.ImportFrom)) for node in item.names}
        self.assertFalse(imports&{'subprocess','http.client','urllib.request','socket'})
        self.assertNotIn('.session(',raw); self.assertNotIn('.request(',raw); self.assertNotIn('.patch(',raw)
        self.assertIn("os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW",raw)
        self.assertIn("require({p.name for p in ROOT.iterdir()}=={'recheck.py'})",raw)

    def test_complete_default_main_with_synthetic_saved_evidence_and_no_transport(self):
        cases=load('saved_main_cases','tests/package8-next-disabled-postcheck.test.py')
        case=cases.PostcheckTests('test_actual_postcheck_accepts_only_limited_provider_link_credit')
        case.setUp(); self.addCleanup(case.doCleanups)
        args=copy.deepcopy(case.args); args['build']['results']=self.value()
        import json
        manifest=(ROOT/'output/package8-next-disabled-capsule-5e40012-v2/dependencies.json').read_bytes()
        dependency_names=json.loads(manifest)
        assets={str(m.CAPSULE/name):(ROOT/name).read_bytes() for name in dependency_names}
        assets[str(m.CAPSULE/'dependencies.json')]=manifest
        assets[str(m.DIAG/'diagnostic.py')]=(ROOT/'tools/package8-next-postcheck-diagnostic.py').read_bytes()
        runner=(ROOT/'tools/package8-next-results-recheck.py').read_bytes()
        assets[str(m.ROOT/'recheck.py')]=runner
        assets[str(m.PARENT/'readonly-managed-source-bytes-6dcf5a2-source.zip')]=args['payload']
        assets[str(m.PARENT/'readonly-managed-source-bytes-6dcf5a2-result.json')]=m.canonical(args['source_byte_receipt'])+b'\n'
        op=case.integration.operation(args['completed_operation'])
        saved={'preflight.json':args['prepared'],
            'patch-attempt.json':{'function':m.TARGET,'started':args['started'],
                'bodySha256':hashlib.sha256(m.canonical(args['prepared']['request']['body'])).hexdigest()},
            'failure.json':{'phase':'POSTCHECK','patchAttempts':1,'polls':0,'operation':op['name']},
            'operation-000.json':op}
        pins={}
        for name,value in saved.items():
            raw=m.canonical(value)+b'\n'; assets[str(m.CAPSULE/name)]=raw
            pins[name]=[len(raw),hashlib.sha256(raw).hexdigest()]
        assets[str(m.DIAG/'input-pins.json')]=m.canonical(pins)
        assets[str(m.DIAG/'result.json')]=m.canonical({'status':'CHECK_FAILED','reason':'NEXT_NATIVE_RESULTS_SCHEMA','cli':4,'http':6,'releaseReady':False})
        observations={k:args[k] for k in ('after','run','policy','build','revision','managed_metadata')}
        assets[str(m.DIAG/'observations.json')]=m.canonical({'observedAt':args['completed'],'values':observations,
            'operationCarrierReconstructedFromSavedProjection':True,'failureTimeObservations':False})
        def read(path,pin=None,cap=m.CAP):
            raw=assets[str(path)]; self.assertLessEqual(len(raw),cap)
            if pin is not None: self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),tuple(pin))
            return raw
        original=m.corrected_verifier
        def verifier(raw,path):
            module=original(raw,path); module.pinned=cases.m.pinned; return module
        saved_outputs={}; output=io.StringIO()
        with patch.object(m,'read',side_effect=read),patch.object(m,'directory'), \
             patch.object(m,'__file__',str(m.ROOT/'recheck.py')), \
             patch.object(m.sys,'argv',['recheck.py','--sha256',hashlib.sha256(runner).hexdigest()]), \
             patch.object(m.Path,'lstat',return_value=SimpleNamespace(st_size=len(runner))), \
             patch.object(m.Path,'iterdir',return_value=iter([m.ROOT/'recheck.py'])), \
             patch.object(m,'corrected_verifier',side_effect=verifier), \
             patch.object(m,'save',side_effect=lambda name,value:saved_outputs.update({name:value})), \
             patch.object(m.sys,'stdout',output):
            result=m.main()
        self.assertEqual(result,0,output.getvalue())
        self.assertEqual(saved_outputs['result.json']['status'],'MATCH_NOT_ACCEPTANCE',output.getvalue())
        self.assertFalse(saved_outputs['result.json']['credentialsUsed'])
        self.assertEqual(saved_outputs['result.json']['apiRequests'],0)

if __name__=='__main__': unittest.main()
