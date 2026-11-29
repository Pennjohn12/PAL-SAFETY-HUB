"""Synthetic offline cases only; no CLI, network, credentials or IAM writes."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / 'tools/package8-sdk14-build-access-plan.py'
spec = importlib.util.spec_from_file_location('access_plan', path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def evidence():
    return {'project': m.PROJECT, 'sourceArchiveSha256': m.SOURCE_ARCHIVE, 'objects': [
        {'bucket': 'synthetic-p8-sources', 'object': 'exact-function/version/source.zip',
         'generation': '123', 'bucketProjectNumber': '353920863212', 'uniformBucketAccess': True}]}


def digest(value):
    return hashlib.sha256(m.canonical(value)).hexdigest()


class AccessPlanTests(unittest.TestCase):
    def test_exact_resources_no_extra_roles_and_no_execution_claim(self):
        e = evidence(); original = copy.deepcopy(e)
        for missing in (False, True):
            plan = m.expected_bindings(e, digest(e), missing)
            self.assertEqual(plan[0], {'resource': 'projects/pal-safety-hub-staging',
                'role': 'roles/logging.logWriter', 'member': m.MEMBER, 'condition': None})
            self.assertEqual(plan[1]['resource'], m.REPOSITORY)
            self.assertEqual(plan[1]['role'], 'roles/artifactregistry.writer')
            self.assertEqual(plan[2]['condition']['expression'],
                'resource.type == "storage.googleapis.com/Object" && (resource.name == "projects/_/buckets/synthetic-p8-sources/objects/exact-function/version/source.zip")')
            self.assertEqual(len(plan), 4 if missing else 3)
            if missing:
                self.assertEqual(plan[-1]['resource'], m.WORKER_RESOURCE)
                self.assertEqual(plan[-1]['member'], m.CALLER)
                self.assertEqual(plan[-1]['role'], 'roles/iam.serviceAccountUser')
            result = m.verify_plan(plan, e, digest(e), missing)
            for key in ('effectiveAuthorityVerified', 'sourceOriginVerified',
                        'repositoryCompatibilityVerified', 'mutationAuthorized', 'releaseReady'):
                self.assertIs(result[key], False)
        self.assertEqual(e, original)

    def test_authority_mutations_reject(self):
        e = evidence(); plan = m.expected_bindings(e, digest(e), False)
        for index, key, value in (
            (0, 'role', 'roles/editor'), (0, 'member', 'allUsers'),
            (1, 'resource', 'projects/pal-safety-hub-staging'),
            (1, 'resource', m.REPOSITORY.replace('pal-p8-build-artifacts', 'gcf-artifacts')),
            (2, 'condition', None), (2, 'role', 'roles/storage.admin'),
            (2, 'member', 'serviceAccount:pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'),
            (2, 'condition', {'expression': 'true', 'title': 'p8-reviewed-source-objects'})):
            bad = copy.deepcopy(plan); bad[index][key] = value
            with self.subTest(index=index, key=key), self.assertRaisesRegex(ValueError, '^ACCESS_DELTA$'):
                m.verify_plan(bad, e, digest(e), False)
        for bad in (plan + [plan[0]], plan[:-1], list(reversed(plan)),
                    m.expected_bindings(e, digest(e), True)):
            with self.assertRaises(ValueError): m.verify_plan(bad, e, digest(e), False)

    def test_missing_malformed_unreviewed_or_injected_source_rejects(self):
        for key, value in (('bucket', 'https://private/?token=secret'),
                           ('object', '*'), ('object', 'a/../b'), ('object', 'a//b'),
                           ('object', 'x" || true'), ('object', 'a\\b'),
                           ('generation', '0'), ('generation', True),
                           ('bucketProjectNumber', '999'), ('uniformBucketAccess', 1)):
            e = evidence(); e['objects'][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                m.expected_bindings(e, digest(e), False)
        for mutate in (lambda e: e.update(objects=[]),
                       lambda e: e['objects'].append(copy.deepcopy(e['objects'][0])),
                       lambda e: e.update(project='production'),
                       lambda e: e.update(sourceArchiveSha256='0' * 64),
                       lambda e: e['objects'][0].update(unreviewed='field')):
            e = evidence(); mutate(e)
            with self.assertRaises(ValueError): m.expected_bindings(e, digest(e), False)

    def test_pin_generation_and_credential_scope_cannot_be_silently_changed(self):
        e = evidence(); old = digest(e)
        for key, value in (('generation', '124'), ('object', 'another/source.zip'), ('bucket', 'another-bucket')):
            bad = copy.deepcopy(e); bad['objects'][0][key] = value
            with self.assertRaisesRegex(ValueError, '^EVIDENCE_PIN$'):
                m.expected_bindings(bad, old, False)
        for wrong in (None, 0, 1, 'false'):
            with self.assertRaises(ValueError): m.expected_bindings(e, old, wrong)

    def test_multiple_exact_sources_are_grouped_without_prefix_or_listing(self):
        e = evidence()
        e['objects'].append({**e['objects'][0], 'object': 'other-version/source.zip'})
        e['objects'].append({**e['objects'][0], 'bucket': 'synthetic-p8-upload'})
        plan = m.expected_bindings(e, digest(e), False)
        self.assertEqual(len(plan), 4)
        expressions = [p['condition']['expression'] for p in plan[2:]]
        self.assertEqual(sum(s.count('resource.name ==') for s in expressions), 3)
        for expression in expressions:
            self.assertNotIn('startsWith', expression)
            self.assertNotIn('storage.googleapis.com/Bucket', expression)
            self.assertNotIn('generation', expression)
            self.assertTrue(expression.startswith('resource.type == "storage.googleapis.com/Object" && ('))


if __name__ == '__main__': unittest.main()
