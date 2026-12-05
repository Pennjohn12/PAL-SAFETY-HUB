"""Actual successor flow/chain tests with synthetic metadata, no cloud."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

corrected=load('corrected','tools/package8-corrected-update-plan.py')
integration=load('integration','tools/package8-corrected-update-integration.py')
fixtures=load('fixtures','tests/package8-sdk14-first-update-flow.test.py')
newfixtures=load('newfixtures','tests/package8-corrected-update-plan.test.py')
PAYLOAD=newfixtures.PAYLOAD


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.flow=integration.configure(corrected)
        b=newfixtures.before()
        p=patch.object(corrected,'TARGET_SHA',corrected.digest({k:b.get(k) for k in corrected.SELECTED}))
        p.start(); self.addCleanup(p.stop)
        self.flow.BEFORE_PIN=corrected.TARGET_SHA
        c=fixtures.fixtures.case()
        c.pop('request')
        # Move the synthetic successful build window after the real failure.
        c=json.loads(json.dumps(c).replace('2026-10-19T12','2026-10-20T12'))
        c['request']=self.flow.plan.make_request(b,PAYLOAD)
        c['after']['createTime']=b['createTime']
        c['after']['labels']=copy.deepcopy(c['request']['body']['labels'])
        c['managed_metadata'].update(size='154004',md5Hash=self.flow.plan.ZIP_MD5)
        self.c=c
        p=patch.object(fixtures,'m',self.flow); p.start(); self.addCleanup(p.stop)
        snap=fixtures.snapshot(c)
        expected={k:(self.flow.context.normalize(k,snap[k])[2]['nonP8Count'],
                     self.flow.context.normalize(k,snap[k])[2]['nonP8Sha256']) for k in self.flow.BASELINES}
        for key,val in (
            ('BASELINES',expected),('POLICY_PINS',{k:self.flow.plan.digest(snap[k]) for k in self.flow.POLICY_PINS}),
            ('SIBLING_PINS',tuple(self.flow.plan.digest(self.flow.context.function_record(f,n)[0])
                                for f,n in zip(snap['FUNCTIONS_INVENTORY'][1:7],self.flow.context.NAMES[1:],strict=True))),
            ('RUNTIME_PIN',self.flow.plan.digest(self.flow.context.normalize('RUNTIME',snap['runtime'])[0]))):
            p=patch.object(self.flow,key,val); p.start(); self.addCleanup(p.stop)
        self.snap=snap

    def io(self): return fixtures.MemoryIO(self.c,self.snap)

    def test_complete_real_flow_build_source_revision_and_private_transport_checks(self):
        io=self.io(); result=self.flow.Once().run(io,PAYLOAD)
        self.assertEqual(result['status'],'FLOW_CHECKS_PASS',result)
        self.assertEqual(io.events.count('patch'),1)
        self.assertEqual(io.records['preflight.json']['before']['state'],'UNKNOWN')
        self.assertEqual(result['checks']['reviewedSourceZipSha256'],corrected.ZIP_SHA)
        for field in ('releaseReady','nextFunctionAuthorized','retryAllowed','deploymentAuthorized'):
            self.assertFalse(result[field])

    def test_each_stage_failure_stops_without_second_patch(self):
        for fault in ('save:attempt.claim','first_function','snapshot','save:preflight.json',
                      'save:patch-attempt.json','patch','poll','collect','save:receipt.json'):
            io=self.io(); io.fault=fault; result=self.flow.Once().run(io,PAYLOAD)
            self.assertEqual(result['status'],'STOP',(fault,result))
            self.assertLessEqual(io.events.count('patch'),1)
            self.assertNotIn('sensitive',json.dumps(result))

    def test_invalid_source_worker_image_and_disabled_mode_fail_postcheck(self):
        mutations=(lambda c:c['build'].update(serviceAccount='foreign'),
                   lambda c:c['managed_metadata'].update(md5Hash='wrong'),
                   lambda c:c['revision']['containers'][0].update(image='foreign'),
                   lambda c:c['after']['serviceConfig']['environmentVariables'].update(PAL_EMPLOYEE_LINK_ACTIVATION_MODE='enabled'),
                   lambda c:c['policy'].update(bindings=[{'role':'roles/run.invoker','members':['allUsers']}]))
        for mutation in mutations:
            io=self.io(); mutation(io.c)
            result=self.flow.Once().run(io,PAYLOAD)
            self.assertEqual(result['status'],'STOP',result)
            self.assertEqual(io.events.count('patch'),1)

    def test_before_drift_and_durable_replay_prevent_patch(self):
        io=self.io(); io.before_mutation=lambda b:b.update(state='FAILED')
        self.assertEqual(self.flow.Once().run(io,PAYLOAD)['phase'],'FINAL_TARGET')
        self.assertNotIn('patch',io.events)
        io=self.io(); flow=self.flow.Once()
        self.assertEqual(flow.run(io,PAYLOAD)['status'],'FLOW_CHECKS_PASS')
        self.assertEqual(flow.run(io,PAYLOAD)['phase'],'ALREADY_USED')
        self.assertEqual(self.flow.Once().run(io,PAYLOAD)['phase'],'CLAIM')

    def test_adapter_capsule_pins_and_production_policy_target_receipts(self):
        runner=load('runner','tools/package8-corrected-update-run.py')
        base=runner.adapter()
        import hashlib
        for name,pin in base.PINS.items():
            path=ROOT/('output/package8-script-policy-3139c79/source.zip' if name=='source.zip' else name)
            raw=path.read_bytes()
            self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),pin,name)
        f=integration.configure(corrected)
        receipt=json.loads((ROOT/'PAL_CONTROL/PACKAGE_8_SCRIPT_POLICY_SOURCE_READ_PASS_2026_10_20.json').read_bytes())
        self.assertEqual(f.POLICY_PINS['uploadPolicy'],receipt['record']['policySha256']['upload'])
        self.assertEqual(base.ROOT,runner.ROOT)
        self.assertEqual(base.PINS['source.zip'][1],corrected.ZIP_SHA)

    def test_actual_cloud_adapter_uses_corrected_request_and_stops_ambiguous_patch(self):
        runner=load('runner_actual','tools/package8-corrected-update-run.py'); base=runner.adapter()
        harness=load('adapter_harness','tests/package8-sdk14-first-update-run.test.py')
        for key,value in (('flow',self.flow),('r',base)):
            p=patch.object(harness,key,value); p.start(); self.addCleanup(p.stop)
        p=patch.object(harness.f,'m',self.flow); p.start(); self.addCleanup(p.stop)
        for failure in (False,True):
            transport=harness.FakeTransport(self.c,self.snap); transport.fail_patch=failure
            io=base.CloudIO(self.flow,harness.upload,transport); records={}
            def save(name,value):
                self.assertNotIn(name,records); records[name]=copy.deepcopy(value)
            io.save=save; io.sleep=lambda _:None
            io.utc=lambda:self.c['completed'] if transport.updated else self.c['started']
            with patch.object(harness.upload,'http_once',transport.http_once),patch.object(base,'read_pinned',return_value=PAYLOAD):
                result=self.flow.Once().run(io,PAYLOAD)
            self.assertEqual(result['status'],'STOP' if failure else 'FLOW_CHECKS_PASS',result)
            self.assertEqual(io.patch_attempts,1)
            self.assertEqual(sum(q[3]=='PATCH' for q in transport.requests),1)
            self.assertNotIn('Bearer',json.dumps(records))
            if failure: self.assertEqual(transport.requests[-1][3],'PATCH')
            else: self.assertEqual((io.cli,io.http),(34,14))

    def test_transfer_package_exact_members_source_copy_and_decoder_mutations(self):
        package=load('package','tools/package8-corrected-update-package.py').prepare_module()
        expected,payload=package.make_payload()
        decoded=package.decode_payload(payload,expected)
        self.assertEqual(len(expected),20); self.assertEqual(len(decoded),19)
        script=package.bootstrap(payload,expected)
        self.assertEqual(package.REMOTE,'/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
        self.assertIn("ROOT = Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')",script)
        self.assertIn('/home/jvpanettiere/.pal-p8-script-policy-upload-3139c79/source.zip',script)
        self.assertIn('output/package8-script-policy-3139c79',script)
        self.assertIn('require(not os.path.lexists(ROOT))',script)
        self.assertEqual(script,package.bootstrap(payload,expected))
        with self.assertRaises(Exception): package.decode_payload(payload+b'bad',expected)
        bad=copy.deepcopy(expected); bad.pop('tools/package8-corrected-update-plan.py')
        with self.assertRaises(ValueError): package.decode_payload(payload,bad)


if __name__=='__main__': unittest.main()
