"""Explicit narrower assurance axis, never a replacement source-integrity pass.

Derive definitions from exact pinned historical bytes. Remove only the original
upload metadata read/projection; keep every infrastructure assertion unchanged.
No fake source record, mutated observation, or historical namespace modification.
"""
import ast
import copy
import hashlib
from pathlib import Path
import re

FLOW_PIN = '10d646d55ca8196a177d2fcd628cf19740324b8c567afdd399a8c7d0fb11ff07'
BASE_PIN = 'bfc74a67839f00d3cd0e4b713b1921ae4aec6025d6559e246ad838ea89fb1334'
PROJECTION_REMOVAL = "out['sourceMetadata'] = plan.digest(SOURCE_REVIEW.object_record(snapshot['sourceMetadata']))"
SNAPSHOT_REMOVALS = (
    's = self.plan.SOURCE',
    "self.observation = 'sourceMetadata'",
    "result['sourceMetadata'] = self.read(['storage', 'objects', 'describe', 'gs://' + s['bucket'] + '/' + s['object'] + '#' + s['generation'], '--raw'], self.flow.SOURCE_REVIEW.OBJECT_FIELDS)",
)


def require(ok):
    if not ok: raise ValueError('INFRASTRUCTURE_BOUNDARY_INVALID')


def remove_exact(node, statements):
    node = copy.deepcopy(node)
    for text in statements:
        expected = ast.dump(ast.parse(text).body[0], include_attributes=False)
        matches = [i for i, item in enumerate(node.body) if ast.dump(item, include_attributes=False) == expected]
        require(len(matches) == 1)
        del node.body[matches[0]]
    return node


def prepared_definition(source, expected_sha, name, namespace, removals, class_name=None):
    require(hashlib.sha256(source).hexdigest() == expected_sha)
    tree = ast.parse(source)
    body = tree.body
    if class_name:
        classes = [n for n in body if isinstance(n, ast.ClassDef) and n.name == class_name]
        require(len(classes) == 1); body = classes[0].body
    found = [n for n in body if isinstance(n, ast.FunctionDef) and n.name == name]
    require(len(found) == 1)
    function = remove_exact(found[0], removals)
    private = dict(namespace)
    exec(compile(ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[])),
                 '<p8-explicit-infrastructure-scope>', 'exec'), private)
    return private[name]


def prepare(base, flow):
    # Loader already validates private stable file metadata; repeat byte pins
    # immediately before deriving the two definitions, without running mains.
    flow_bytes = Path(flow.__file__).read_bytes()
    base_bytes = Path(base.__file__).read_bytes()
    private_flow = dict(flow.__dict__)
    private_flow['SNAPSHOT_KEYS'] = flow.SNAPSHOT_KEYS - {'sourceMetadata'}
    project = prepared_definition(flow_bytes, FLOW_PIN, 'protected', private_flow, (PROJECTION_REMOVAL,))
    snapshot = prepared_definition(base_bytes, BASE_PIN, 'snapshot', base.__dict__, SNAPSHOT_REMOVALS, 'CloudIO')
    return snapshot, project


def compare(flow, preflight, snapshot, project):
    baseline = preflight.get('protected')
    require(type(baseline) is dict and set(baseline) == flow.SNAPSHOT_KEYS)
    require(all(type(v) is str and re.fullmatch('[0-9a-f]{64}', v) for v in baseline.values()))
    require(set(snapshot) == flow.SNAPSHOT_KEYS - {'sourceMetadata'})
    current = project(snapshot)
    expected = {k:v for k,v in baseline.items() if k != 'sourceMetadata'}
    require(flow.plan.init.same(current, expected))
    target = next(f for f in snapshot['FUNCTIONS_INVENTORY'] if f.get('name') == flow.plan.FUNCTION)
    target_record, flags = flow.context.function_record(target, flow.plan.FIRST)
    require(flags['state'] == 'ACTIVE' and all(flags[k] for k in ('node22','codebase','runtimeIdentity','disabled')))
    require(sum(s.get('metadata', {}).get('name') == flow.plan.FIRST.lower()
                for s in snapshot['RUN_CENTRAL']) == 1)
    return {'infrastructureProjectionSha256':flow.plan.digest(current), 'projectionEntries':len(current),
            'historicalUploadMetadataProjectionSha256':baseline['sourceMetadata'],
            'currentTargetSelectedMetadataSha256':flow.plan.digest(target_record),
            'targetActiveDisabledMetadataOnly':True, 'sixSiblingFunctionsUnchanged':True,
            'selectedNonP8InventoryUnchanged':True, 'selectedBuildAuthorityUnchanged':True,
            'selectedInfrastructureRechecked':True, 'originalUploadAvailabilityRechecked':False,
            'sourceIntegrityReverified':False, 'preservationVerified':False,
            'overallOriginalPreservationGateSatisfied':False}
