import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('image_format', ROOT/'tools/package8-image-format-readback.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


class ImageFormatTests(unittest.TestCase):
    def setUp(self):
        def image(value):
            if type(value) is not str or not value.startswith('reviewed/'): raise ValueError('FIXED')
        self.plan = types.SimpleNamespace(digest=lambda v:hashlib.sha256(json.dumps(v,sort_keys=True).encode()).hexdigest(),image=image)

    def test_missing_null_empty_and_oversized_images_are_distinguished_without_acceptance(self):
        for results in (None, {}, {'images':None}, {'images':[]}, {'images':[{}]*9}):
            observed = {'build':{'results':results}, 'run':{}, 'revision':{}}
            result = m.summarize(observed, self.plan)
            self.assertEqual(result['buildResults']['type'], m.kind(results))
            self.assertEqual(result['resultFields']['images']['present'], type(results) is dict and 'images' in results)
            self.assertNotIn('chainVerified', result)
            if type(results) is dict and results.get('images') == [{}]*9: self.assertNotIn('builtImages', result)

    def test_arbitrary_metadata_values_and_keys_cannot_escape(self):
        observed = {'build':{'results':{'SENSITIVE_UNKNOWN':'TOKEN', 'buildStepOutputs':['SENSITIVE_OUTPUT'],
                                        'images':[{'name':'SENSITIVE_IMAGE','digest':'SENSITIVE_DIGEST'}]}},
                    'run':{'template':{'containers':[{'image':'reviewed/image:tag','buildInfo':{'sourceLocation':'SENSITIVE_SOURCE'}}]}},
                    'revision':{'name':'SENSITIVE_REVISION','containers':[{'image':'reviewed/image@sha256:'+'a'*64}],
                                'generation':'1','observedGeneration':'1'}}
        result = m.summarize(observed, self.plan)
        self.assertNotIn('SENSITIVE', json.dumps(result)); self.assertNotIn('TOKEN', json.dumps(result))
        self.assertEqual(result['resultsUnknownKeyCount'], 1)
        self.assertFalse(result['builtImages'][0]['digestValid'])
        self.assertTrue(result['revisionImages'][0]['immutableDigest'])
        self.assertTrue(result['revisionGenerationAgrees'])
        self.assertLess(len(json.dumps(result)), 16384)

    def test_wrapper_adds_evidence_but_returns_raw_observations_and_keeps_failure(self):
        observed = {'build':{'results':{}}, 'run':{}, 'revision':{}}
        events = []
        class FakeIO:
            def collect(self): events.append('collect'); return observed
        base = types.SimpleNamespace(CloudIO=FakeIO)
        flow = types.SimpleNamespace(plan=self.plan)
        def execute(*args):
            self.assertIs(base.CloudIO().collect(), observed)
            return 1
        reader = types.SimpleNamespace(execute=execute)
        native = types.SimpleNamespace(configure=lambda r:(base,flow,None,None,b''))
        with patch.object(m, 'write_private', side_effect=lambda *args:events.append('evidence')), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(m.main(reader,native), 1)
        self.assertEqual(events, ['collect','evidence'])
        self.assertTrue(output.getvalue().startswith('P8_IMAGE_FORMAT|'))
        self.assertEqual(reader.PREFIX, m.PREFIX)


if __name__ == '__main__': unittest.main()
