import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('plan',ROOT/'tools/package8-corrected-update-plan.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
PAYLOAD=(ROOT/'output/package8-script-policy-3139c79/source.zip').read_bytes()


def before():
    return {'name':m.FUNCTION,'state':'UNKNOWN','environment':'GEN_2',
            'createTime':'2026-09-12T17:23:02.435473470Z','updateTime':'2026-10-19T21:07:32.652039919Z',
            'buildConfig':{'runtime':'nodejs22','entryPoint':'createEmployeeLinkPendingV1',
                           'environmentVariables':{'GOOGLE_NODE_RUN_SCRIPTS':''},
                           'serviceAccount':'projects/pal-safety-hub-staging/serviceAccounts/historical@example.invalid',
                           'dockerRepository':'historical'},'serviceConfig':{},
            'labels':{'firebase-functions-codebase':'employee-link-v1','deployment-tool':'cli-firebase','deployment-callable':'true'}}


class CorrectedRequestTests(unittest.TestCase):
    def test_real_frozen_zip_endpoint_hash_and_single_policy_delta(self):
        value=m.content(PAYLOAD)
        self.assertEqual(value['members'],17)
        self.assertEqual(value['zipSha256'],m.ZIP_SHA)
        self.assertNotIn('reviewedSourceArchiveSha256',value)
        self.assertEqual(len(value['cliEndpointHash']),40)
        self.assertFalse(value['buildAttested'])

    def test_exact_request_unknown_state_preserved_disabled_resources_and_identity(self):
        b=before(); original=copy.deepcopy(b)
        with patch.object(m,'TARGET_SHA',m.digest({k:b.get(k) for k in m.SELECTED})):
            request=m.make_request(b,PAYLOAD)
            self.assertEqual(m.verify(request,b,PAYLOAD)['status'],'LOCAL_CORRECTED_REQUEST_PASS')
            self.assertEqual(request['before']['state'],'UNKNOWN')
            self.assertEqual(request['mask'],','.join(m.init.MASK))
            self.assertEqual(request['body']['buildConfig'],{'source':{'storageSource':m.SOURCE},
                            'serviceAccount':m.init.contract.WORKER,'dockerRepository':m.init.contract.REPOSITORY})
            self.assertEqual(request['body']['serviceConfig'],m.init.desired_service('createEmployeeLinkPendingV1',m.CONFIG))
            self.assertEqual(request['body']['serviceConfig']['environmentVariables']['PAL_EMPLOYEE_LINK_ACTIVATION_MODE'],'disabled')
            self.assertFalse(request['buildAuthorized'])
        self.assertEqual(b,original)

    def test_every_before_security_field_drift_rejected(self):
        b=before()
        with patch.object(m,'TARGET_SHA',m.digest({k:b.get(k) for k in m.SELECTED})):
            for key in m.SELECTED:
                bad=copy.deepcopy(b); bad[key]=None
                with self.assertRaises(ValueError): m.make_request(bad,PAYLOAD)
            for field in ('secretVolumes','eventTrigger'):
                bad=copy.deepcopy(b)
                if field=='eventTrigger': bad[field]={'eventType':'foreign'}
                else: bad['serviceConfig'][field]=[{'secret':'x'}]
                with self.assertRaises(ValueError): m.make_request(bad,PAYLOAD)

    def test_request_tampering_and_second_read_drift_rejected(self):
        b=before()
        with patch.object(m,'TARGET_SHA',m.digest({k:b.get(k) for k in m.SELECTED})):
            request=m.make_request(b,PAYLOAD)
            for key in request:
                bad=copy.deepcopy(request); bad[key]=None
                with self.assertRaises(ValueError): m.verify(bad,b,PAYLOAD)
            for key in request['body']:
                bad=copy.deepcopy(request); bad['body'][key]=None
                with self.assertRaises(ValueError): m.verify(bad,b,PAYLOAD)
            with self.assertRaises(ValueError): m.verify(request,{**b,'state':'ACTIVE'},PAYLOAD)

    def test_old_or_modified_source_never_accepted(self):
        for payload in (b'',PAYLOAD+b'x',(ROOT/'output/package8-sdk14-upload-a42fda1/source.zip').read_bytes()):
            with self.assertRaises(ValueError): m.content(payload)

    def test_production_pins_bind_verified_cloud_and_upload_receipts(self):
        target=json.loads((ROOT/'PAL_CONTROL/PACKAGE_8_CORRECTED_TARGET_READ_PASS_2026_10_20.json').read_bytes())
        upload=json.loads((ROOT/'PAL_CONTROL/PACKAGE_8_SCRIPT_POLICY_UPLOAD_PASS_2026_10_20.json').read_bytes())
        self.assertEqual(m.TARGET_SHA,target['metadata']['selectedConfigurationSha256'])
        self.assertEqual(m.SOURCE,upload['receipt']['storageSource'])
        self.assertEqual(m.ZIP_SHA,upload['receipt']['zipSha256'])
        with self.assertRaisesRegex(ValueError,'TARGET_DRIFT'): m.make_request(before(),PAYLOAD)


if __name__=='__main__': unittest.main()
