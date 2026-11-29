import hashlib
import importlib.util
import json
from pathlib import Path
import types
import unittest

path = Path(__file__).resolve().parents[1] / 'tools/package8-provenance-shape-read.py'
spec = importlib.util.spec_from_file_location('shape_read', path)
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


class ShapeTests(unittest.TestCase):
    def test_only_allowlisted_names_types_and_hashes_escape(self):
        plan = types.SimpleNamespace(digest=lambda v: hashlib.sha256(json.dumps(v).encode()).hexdigest())
        result = m.shape({'sourceProvenance': {'resolvedStorageSource': {'object': 'SENSITIVE'},
                         'SENSITIVE_KEY': 'TOKEN'}}, 'sourceProvenance', m.PROVENANCE, plan)
        self.assertEqual(result['unknownKeyCount'], 1)
        self.assertNotIn('SENSITIVE', json.dumps(result)); self.assertNotIn('TOKEN', json.dumps(result))
        self.assertEqual(m.shape({}, 'source', m.SOURCE, plan)['present'], False)
        self.assertEqual(m.shape({'source': None}, 'source', m.SOURCE, plan)['type'], 'null')

    def test_exact_two_gets_and_bound_build(self):
        calls = []
        function = 'projects/pal-safety-hub-staging/locations/us-central1/functions/createEmployeeLinkPendingV1'
        build = 'projects/pal-safety-hub-staging/locations/us-central1/builds/fixed'
        def require(ok):
            if not ok: raise ValueError('FIXED')
        def resource(value, category):
            require(value == build and category == 'builds'); return value
        def api(host, path):
            calls.append((host, path))
            if len(calls) == 1: return {'name': function, 'buildConfig': {'build': build}}
            return {'name': build, 'sourceProvenance': {}}
        plan = types.SimpleNamespace(FUNCTION=function, resource=resource, digest=lambda v: 'a'*64)
        result = m.collect(types.SimpleNamespace(api=api, plan=plan), require)
        self.assertEqual(len(calls), 2)
        self.assertFalse(result['buildSourceProvenance']['fields']['resolvedStorageSource']['present'])
        calls.clear()
        def wrong(host, path):
            calls.append(path); return {'name': 'PRODUCTION', 'buildConfig': {'build': build}}
        with self.assertRaises(ValueError): m.collect(types.SimpleNamespace(api=wrong, plan=plan), require)
        self.assertEqual(len(calls), 1)

    def test_build_alias_or_mismatch_cannot_suppress_bounded_shape(self):
        function = 'projects/pal-safety-hub-staging/locations/us-central1/functions/createEmployeeLinkPendingV1'
        build = 'projects/pal-safety-hub-staging/locations/us-central1/builds/fixed'
        alias = build.replace('pal-safety-hub-staging', '353920863212')
        def require(ok):
            if not ok: raise ValueError('FIXED')
        def resource(value, category):
            require(value in (build, alias) and category == 'builds'); return build
        plan = types.SimpleNamespace(FUNCTION=function, resource=resource, digest=lambda v: 'b'*64)
        for observed, matches in ((alias, True), ('SENSITIVE_RESOURCE', False), (None, False)):
            with self.subTest(matches=matches, missing=observed is None):
                calls = []; stages = []
                def api(host, path):
                    calls.append(path)
                    if len(calls) == 1: return {'name': function, 'buildConfig': {'build': build}}
                    result = {'sourceProvenance': {}}
                    if observed is not None: result['name'] = observed
                    return result
                result = m.collect(types.SimpleNamespace(api=api, plan=plan), require, stages.append)
                self.assertEqual(len(calls), 2)
                self.assertEqual(result['buildName']['canonicalMatch'], matches)
                self.assertEqual(stages[-1], 'SHAPE')
                self.assertNotIn('SENSITIVE', json.dumps(result))

    def test_invalid_build_schema_has_fixed_stage(self):
        calls = []; stages = []
        plan = types.SimpleNamespace(FUNCTION='FIXED', resource=lambda value, category: 'BOUND')
        def api(host, path):
            calls.append(path)
            return {'name': 'FIXED', 'buildConfig': {'build': 'BOUND'}} if len(calls) == 1 else []
        def require(ok):
            if not ok: raise ValueError('FIXED')
        with self.assertRaises(ValueError):
            m.collect(types.SimpleNamespace(api=api, plan=plan), require, stages.append)
        self.assertEqual(len(calls), 2); self.assertEqual(stages[-1], 'BUILD_SCHEMA')


if __name__ == '__main__': unittest.main()
