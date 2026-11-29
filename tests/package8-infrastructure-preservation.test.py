"""Explicit narrower projection; no original-source or overall-pass substitution."""
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
boundary=load('infra_boundary','tools/package8-infrastructure-preservation-boundary.py')
runner=load('infra_runner','tools/package8-infrastructure-preservation-readback.py')
old=load('preservation_fixtures','tests/package8-protected-preservation-readback.test.py')


class InfrastructureTests(unittest.TestCase):
    def setUp(self):
        old.PreservationTests.setUp(self)
        self.base=load('corrected_adapter','tools/package8-corrected-update-run.py').adapter()
        self.snapshot,self.project=boundary.prepare(self.base,self.flow)
    def post(self):
        value=old.PreservationTests.post(self); del value['sourceMetadata']; return value
    def actual(self,**kwargs):
        with patch.object(old,'m',runner),patch.object(runner,'BOUNDARY',boundary):
            return old.PreservationTests.actual(self,**kwargs)
    def test_actual_collector_18_commands_two_policy_gets_no_source_lookup(self):
        code,result,commands,requests,_=self.actual()
        self.assertEqual(code,0,result)
        self.assertEqual(result['status'],'SELECTED_INFRASTRUCTURE_METADATA_ONLY')
        self.assertEqual((len(commands),len(requests)),(18,2))
        self.assertFalse(any(c[1:4]==['storage','objects','describe'] for c in commands))
        self.assertTrue(all('/iam?' in path for _,_,path in requests))
        for field in ('preservationVerified','overallOriginalPreservationGateSatisfied','sourceIntegrityReverified',
                      'originalUploadAvailabilityRechecked','releaseReady','package8Complete',
                      'nextFunctionAuthorized','deploymentAuthorized','independentImageAttestationVerified'):
            self.assertIs(result[field],False,field)
        self.assertTrue(result['selectedInfrastructureRechecked'])
        self.assertEqual(result['historicalUploadMetadataProjectionSha256'],self.preflight['protected']['sourceMetadata'])
    def test_exact_structural_difference_and_original_namespaces_unchanged(self):
        before_flow=dict(self.flow.__dict__); before_base=dict(self.base.__dict__)
        snapshot,project=boundary.prepare(self.base,self.flow)
        for actual, source, cls, name, snippets in (
            (project,Path(self.flow.__file__).read_bytes(),None,'protected',(boundary.PROJECTION_REMOVAL,)),
            (snapshot,Path(self.base.__file__).read_bytes(),'CloudIO','snapshot',boundary.SNAPSHOT_REMOVALS)):
            tree=ast.parse(source); body=tree.body
            if cls: body=next(n for n in body if isinstance(n,ast.ClassDef) and n.name==cls).body
            fn=copy.deepcopy(next(n for n in body if isinstance(n,ast.FunctionDef) and n.name==name))
            # Independent expected AST removal/compile; retain every other node.
            for snippet in snippets:
                wanted=ast.dump(ast.parse(snippet).body[0],include_attributes=False)
                self.assertEqual(sum(ast.dump(n,include_attributes=False)==wanted for n in fn.body),1)
                fn.body=[n for n in fn.body if ast.dump(n,include_attributes=False)!=wanted]
            namespace=dict(self.flow.__dict__ if cls is None else self.base.__dict__)
            exec(compile(ast.fix_missing_locations(ast.Module(body=[fn],type_ignores=[])),'<independent>','exec'),namespace)
            expected=namespace[name]
            self.assertEqual(actual.__code__.co_code,expected.__code__.co_code)
            self.assertEqual(actual.__code__.co_consts,expected.__code__.co_consts)
            self.assertEqual(actual.__code__.co_names,expected.__code__.co_names)
        self.assertEqual(self.flow.__dict__,before_flow); self.assertEqual(self.base.__dict__,before_base)
        self.assertEqual(project.__globals__['SNAPSHOT_KEYS'],self.flow.SNAPSHOT_KEYS-{'sourceMetadata'})
        for key,value in before_flow.items():
            if key not in ('protected','SNAPSHOT_KEYS'): self.assertIs(project.__globals__[key],value)
    def test_six_sibling_and_all_remaining_baseline_hashes_stay_required(self):
        for index in range(1,7):
            snap=self.post(); snap['FUNCTIONS_INVENTORY'][index]['labels']['unexpected']='drift'
            with self.assertRaises(ValueError): boundary.compare(self.flow,self.preflight,snap,self.project)
        for key in self.preflight['protected']:
            if key=='sourceMetadata': continue
            baseline=copy.deepcopy(self.preflight); baseline['protected'][key]='0'*64
            with self.assertRaises(ValueError): boundary.compare(self.flow,baseline,self.post(),self.project)
    def test_no_fake_source_or_rewritten_observation_allowed(self):
        snap=self.post(); untouched=copy.deepcopy(snap)
        boundary.compare(self.flow,self.preflight,snap,self.project)
        self.assertEqual(snap,untouched)
        snap['sourceMetadata']=copy.deepcopy(self.snap['sourceMetadata'])
        with self.assertRaises(ValueError): boundary.compare(self.flow,self.preflight,snap,self.project)
        baseline=copy.deepcopy(self.preflight); del baseline['protected']['sourceMetadata']
        with self.assertRaises(ValueError): boundary.compare(self.flow,baseline,self.post(),self.project)
    def test_target_failed_and_missing_first_service_deny(self):
        snap=self.post(); snap['FUNCTIONS_INVENTORY'][0]['state']='FAILED'
        with self.assertRaises(ValueError): boundary.compare(self.flow,self.preflight,snap,self.project)
        snap=self.post(); snap['RUN_CENTRAL'].pop()
        with self.assertRaises(ValueError): boundary.compare(self.flow,self.preflight,snap,self.project)
    def test_consumed_claim_and_policy_http_failure_do_not_retry(self):
        code,result,commands,requests,_=self.actual(claim_failure=True)
        self.assertEqual((code,commands,requests),(1,[],[]))
        code,result,_,requests,_=self.actual(http_status=403)
        self.assertEqual(code,1); self.assertEqual(len(requests),1)
        self.assertIs(result['preservationVerified'],False)
    def test_source_pins_and_exact_removal_cardinality_fail_closed(self):
        raw=Path(self.flow.__file__).read_bytes()
        with self.assertRaises(ValueError):
            boundary.prepared_definition(raw+b'\n',boundary.FLOW_PIN,'protected',{},(boundary.PROJECTION_REMOVAL,))
        with self.assertRaises(ValueError):
            boundary.prepared_definition(raw,hashlib.sha256(raw).hexdigest(),'protected',{},('out["absent"]=0',))

    def test_recorded_evidence_binds_same_zip_without_attestation_upgrade(self):
        receipt=json.loads((ROOT/'PAL_CONTROL/PACKAGE_8_SCRIPT_POLICY_SOURCE_READ_PASS_2026_10_20.json').read_bytes())['record']['source']
        provider=json.loads((ROOT/'PAL_CONTROL/PACKAGE_8_EFFECTIVE_SCALING_RESULT_2026_10_21.json').read_bytes())['result']['checks']
        missing=json.loads((ROOT/'PAL_CONTROL/PACKAGE_8_UPLOAD_SOURCE_DIAGNOSTIC_RESULT_2026_10_21.json').read_bytes())
        self.assertEqual(receipt['storageSource'],self.flow.plan.SOURCE)
        self.assertEqual(missing['source'],receipt['storageSource'])
        self.assertEqual(missing['record']['httpStatus'],404)
        self.assertEqual(receipt['submittedZipSha256'],provider['reviewedSourceZipSha256'])
        self.assertEqual(receipt['zipBytes'],154004)
        self.assertNotEqual(provider['resolvedSource'],receipt['storageSource'])
        for flag in ('independentImageAttestationVerified','sourceToImageAttestationVerified','signedAttestationVerified',
                     'downloadedSourceSha256Verified','protectedInventoryRechecked','package8Complete','releaseReady'):
            self.assertIs(provider[flag],False)


if __name__=='__main__': unittest.main()
