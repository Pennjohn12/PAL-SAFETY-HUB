import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

REPO=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,REPO/path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
m=load('execute','tools/package8-disabled-execute.py')
r=load('refresh','tools/package8-protected-refresh.py')
p=load('post','tests/package8-disabled-postcheck.test.py')

def readiness_output():
    worker='353920863212-compute@developer.gserviceaccount.com'
    roles={'FUNCTIONS':'cloudfunctions.standardServiceAgent','RUN':'run.serviceAgent','BUILD':'cloudbuild.serviceAgent',
           'ARTIFACT':'artifactregistry.serviceAgent','DEPLOYER':'owner','DEFAULT_WORKER':'editor'}
    return ('\n'.join(['P8_BUILD_DEFAULT|'+worker,'P8_EXISTING_P7_BUILD|'+worker,
                     *['P8_PLATFORM_ROLES|'+label+'|1|roles/'+role+':NONE' for label,role in roles.items()],
                     'P8_PRIVATE_READINESS_PASS'])+'\n').encode()


class Tests(unittest.TestCase):
    def test_all_executor_source_pins_match_review_inputs(self):
        paths={'prepare':'tools/package8-prepare-disabled-source.py','readiness':'tools/package8-private-readiness.py',
               'refresh':'tools/package8-protected-refresh.py','postcheck':'tools/package8-disabled-postcheck.py'}
        for kind,path in paths.items():
            data=(REPO/path).read_bytes()
            self.assertEqual((len(data),hashlib.sha256(data).hexdigest()),m.PINS[kind][1:])

    def test_no_approval_argument_no_io_or_cloud(self):
        with patch.object(m.sys,'argv',['execute']),patch.object(m,'definitions') as definitions,patch.object(m,'command') as command:
            self.assertEqual(m.main(),1);definitions.assert_not_called();command.assert_not_called()

    def test_source_failure_precedes_cloud_and_creation(self):
        with patch.object(m.sys,'argv',['execute','--approved-seven-disabled-staging']),patch.object(m,'definitions',side_effect=ValueError('pin')),patch.object(m,'command') as command,patch.object(m,'record') as record:
            self.assertEqual(m.main(),1);command.assert_not_called();record.assert_not_called()

    def test_api_scope_rejects_other_project_and_unrelated_paths(self):
        class NoRequests:
            def open(self,*args,**kwargs):raise AssertionError('must not request')
        for url in ['https://run.googleapis.com/v2/projects/production/locations/us-central1/services/test',
                    'https://example.com/secret','https://run.googleapis.com/v2/projects/pal-safety-hub-staging/locations/us-east1/services/test',
                    'https://run.googleapis.com/v2/projects/pal-safety-hub-staging/locations/us-central1/jobs/test']:
            with self.assertRaises(ValueError):m.get_json(NoRequests(),url,'synthetic')

    def test_projection_preserves_other_regions_names_and_raw_queries(self):
        shell,parser=r.retained_sources((REPO/'tools/package8-staging-readonly-inventory-v10.sh').read_bytes(),(REPO/'tools/package8-inventory-output-parser-v10.sh').read_bytes())
        values=[p.fixture(name) for name in p.m.NAMES];functions=[v[0] for v in values];runs=[v[1] for v in values]
        changed=m.post_inventory_source(shell,functions,runs).decode()
        self.assertIn('run_json FUNCTIONS "$INVENTORY_ROOT/functions.json"',changed)
        lines=[line for line in changed.splitlines() if line.startswith('jq --argjson ids ')]
        self.assertEqual(len(lines),3)
        jq='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-jq-1.8.1/jq.exe'
        for line in lines:
            ids=json.loads(line.split("'",2)[1]);predicate=line.split("'",4)[3]
            if 'functions-protected.json' in line:
                protected={'name':'projects/pal-safety-hub-staging/locations/us-east1/functions/'+p.m.NAMES[0]}
                data=[{'name':ids[0]},protected]
            else:
                protected={'metadata':{'name':ids[0],'labels':{'cloud.googleapis.com/location':'us-east1'}}}
                data=[{'metadata':{'name':ids[0],'labels':{'cloud.googleapis.com/location':'us-central1'}}},protected]
            result=subprocess.run([jq,'--argjson','ids',json.dumps(ids),predicate],input=json.dumps(data),capture_output=True,text=True,check=True)
            self.assertEqual(json.loads(result.stdout),[protected])

    def test_projection_rejects_incomplete_or_duplicate_identity_sets(self):
        shell,_=r.retained_sources((REPO/'tools/package8-staging-readonly-inventory-v10.sh').read_bytes(),(REPO/'tools/package8-inventory-output-parser-v10.sh').read_bytes())
        function,run=p.fixture(p.m.NAMES[0])
        for functions,runs in [([function],[run]),([function]*7,[run]*7)]:
            with self.assertRaises(ValueError):m.post_inventory_source(shell,functions,runs)

    def test_failed_deploy_is_not_retried_and_collects_partial_resources(self):
        prepare={'ROOT':Path('/synthetic/source'),'verify_source':lambda:None,'MANIFEST':{'archiveSha256':'synthetic'}}
        readiness={'verify_private':lambda:None,'verify_cli':lambda:None,'private_environment':lambda:{'PATH':'/synthetic/bin'},
                   'NODE':'/synthetic/node','FIREBASE':'/synthetic/firebase','ACCOUNT':'synthetic',
                   'run':lambda *args:b'abcdefghijklmnopqrstuvwx\n'}
        check={'NAMES':p.m.NAMES}
        inputs={'prepare':prepare,'readiness':readiness,'refresh':{},'postcheck':check}
        responses=[None]*14
        for i,name in enumerate(p.m.NAMES):
            if i<3:
                function,run=p.fixture(name);responses.extend([function,run,{'bindings':[]}])
            else:responses.extend([None,None])
        with patch.object(m.sys,'argv',['execute','--approved-seven-disabled-staging']),\
             patch.object(m,'definitions',side_effect=lambda kind:inputs[kind]),\
             patch.object(m,'read_file',return_value=b'P8_DISABLED_SOURCE_PREP_PASS\n'),\
             patch.object(m,'existing_preflight'),patch.object(Path,'mkdir'),\
             patch.object(m,'record') as record,\
             patch.object(m,'command',side_effect=[(0,readiness_output()),(1,b'partial')]) as command,\
             patch.object(m,'get_json',side_effect=responses):
            self.assertEqual(m.main(),1)
            self.assertEqual(command.call_count,2)
            deploy=command.call_args_list[1].args[0]
            self.assertIn('functions:employee-link-v1',deploy)
            self.assertNotIn('--force',deploy)
            written=[call.args[0] for call in record.call_args_list]
            self.assertEqual(sum(name.endswith('-function.json') for name in written),7)
            self.assertEqual(sum(name.endswith('-run.json') for name in written),7)
            self.assertNotIn('creation-receipt.json',written)
            self.assertEqual(record.call_args.args,('RESULT',b'P8_DISABLED_DEPLOY_STOP|READBACK\n'))

    def test_builder_and_authority_drift_fail_before_deploy(self):
        baseline=readiness_output();m.verify_readiness_output(baseline)
        for value in (baseline.replace(b'P8_BUILD_DEFAULT|353920863212-compute',b'P8_BUILD_DEFAULT|other'),
                      baseline.replace(b'roles/editor:NONE',b'roles/owner:NONE'),
                      baseline.replace(b'roles/run.serviceAgent:NONE',b'roles/run.serviceAgent:conditional'),
                      baseline+baseline,b'P8_PRIVATE_READINESS_PASS\n'):
            with self.assertRaises(ValueError):m.verify_readiness_output(value)


if __name__=='__main__':unittest.main()
