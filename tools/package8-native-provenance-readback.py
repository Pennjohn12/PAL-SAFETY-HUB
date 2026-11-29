"""Read-only successor for the observed provider-native source metadata shape.

Trusts the Function's output-only build/sourceProvenance linkage, NOT an
independent Cloud Build source attestation. Historical validators remain intact.
"""
import ast
import hashlib
from pathlib import Path
import re
from urllib.parse import quote

PLAN_SHA = '10fe98f5c78cdff01274bf3edc23e82d1fd8b67b951048b3ab4c7fcc7d77f678'
PREFIX = 'readonly-native-provenance-59b14ab-r02-'


def fixed_reason_literals(raw):
    """Read code literals only, never an observed API/error message."""
    reasons = set()
    for node in ast.walk(ast.parse(raw)):
        if not isinstance(node, ast.Call):
            continue
        name = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, 'attr', None)
        if name == 'require' and len(node.args) >= 2:
            reason = node.args[-1]
        elif name == 'ValueError' and len(node.args) == 1:
            reason = node.args[0]
        else:
            continue
        if isinstance(reason, ast.Constant) and type(reason.value) is str \
                and re.fullmatch(r'[A-Z][A-Z0-9_]{1,79}', reason.value):
            reasons.add(reason.value)
    return reasons


def classified_verifier(verify, allowed):
    def wrapped(**kwargs):
        try:
            return verify(**kwargs)
        except Exception as error:
            reason = error.args[0] if len(error.args) == 1 and type(error.args[0]) is str else None
            if reason in allowed:
                raise
            reason = {ValueError:'VALIDATOR_VALUE_ERROR', KeyError:'VALIDATOR_KEY_ERROR',
                      TypeError:'VALIDATOR_TYPE_ERROR', IndexError:'VALIDATOR_INDEX_ERROR',
                      AttributeError:'VALIDATOR_ATTRIBUTE_ERROR', NameError:'VALIDATOR_NAME_ERROR',
                      AssertionError:'VALIDATOR_ASSERTION_ERROR'}.get(type(error), 'VALIDATOR_EXCEPTION')
            raise ValueError(reason) from None
    return wrapped


def source_binding(plan, config, build):
    plan.require(type(config) is dict and type(build) is dict, 'BUILD_SCHEMA')
    resolved = plan.resolved_source(config.get('sourceProvenance'))
    if 'source' not in build and type(build.get('sourceProvenance')) is dict \
            and build['sourceProvenance'] == {}:
        # Exactly the observed native shape; missing/null/unknown provenance
        # does not qualify, and existing nonempty evidence is never ignored.
        return resolved, 'FUNCTION_OUTPUT_BUILD_LINK_AND_SOURCE_PROVENANCE'
    build_resolved = plan.resolved_source(build.get('sourceProvenance'))
    plan.require(plan.init.same(plan.storage_source(build.get('source')), build_resolved),
                 'BUILD_SOURCE_BINDING')
    plan.require(plan.init.same(build_resolved, resolved), 'FUNCTION_PROVENANCE_BINDING')
    return resolved, 'FUNCTION_AND_BUILD_SOURCE_PROVENANCE'


def install(plan):
    raw = Path(plan.__file__).read_bytes()
    plan.require(hashlib.sha256(raw).hexdigest() == PLAN_SHA, 'NATIVE_PLAN_PIN')
    text = raw.decode('utf-8')
    functions = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef)
                 and n.name == 'verify_build_chain']
    plan.require(len(functions) == 1, 'NATIVE_PLAN_PIN')
    source = ast.get_source_segment(text, functions[0])
    old = ("resolved = resolved_source(build.get('sourceProvenance'))\n"
           "    require(init.same(storage_source(build.get('source')), resolved), 'BUILD_SOURCE_BINDING')")
    old_return = "'imageSha256': containers[0]['image'].rsplit('@sha256:', 1)[1],"
    plan.require(source.count(old) == 1 and source.count(old_return) == 1, 'NATIVE_PLAN_PIN')
    source = source.replace(old, 'resolved, authority = _native_source_binding(cfg, build)')
    source = source.replace(old_return, old_return + "\n            'sourceAuthority': authority,")
    plan._native_source_binding = lambda cfg, build: source_binding(plan, cfg, build)
    # Private verifier definitions only; no API object or retained source file
    # is changed or filled with fabricated Build provenance.
    exec(compile(source, 'reviewed_native_verify_build_chain', 'exec'), plan.__dict__)


def configure(reader):
    base, flow, upload, transport, payload = reader.load()
    install(flow.plan)
    reasons = {'NATIVE_PLAN_PIN', 'FUNCTION_PROVENANCE_BINDING', 'VALIDATOR_VALUE_ERROR',
               'VALIDATOR_KEY_ERROR', 'VALIDATOR_TYPE_ERROR', 'VALIDATOR_INDEX_ERROR',
               'VALIDATOR_ATTRIBUTE_ERROR', 'VALIDATOR_NAME_ERROR', 'VALIDATOR_ASSERTION_ERROR',
               'VALIDATOR_EXCEPTION'}
    for name, pin in base.PINS.items():
        if name.startswith('tools/') and name.endswith('.py'):
            reasons |= fixed_reason_literals(base.read_pinned(reader.ROOT/name, *pin))
    flow.SAFE_REASONS |= reasons
    flow.plan.verify_complete = classified_verifier(flow.plan.verify_complete, flow.SAFE_REASONS)
    def collect(io):
        after = io.first_function()
        service = f'projects/{flow.plan.PROJECT}/locations/us-central1/services/{flow.plan.FIRST.lower()}'
        run = io.api('run.googleapis.com', '/v2/' + service)
        policy = io.api('run.googleapis.com', '/v2/' + service + ':getIamPolicy?options.requestedPolicyVersion=3')
        name = flow.plan.resource(after.get('buildConfig', {}).get('build'), 'builds')
        build = io.api('cloudbuild.googleapis.com', '/v1/' + name)
        revision = io.api('run.googleapis.com', '/v2/' + flow.plan.revision_resource(run.get('latestReadyRevision')))
        resolved, authority = source_binding(flow.plan, after.get('buildConfig'), build)
        managed = None
        if not flow.plan.init.same(resolved, flow.plan.SOURCE):
            path = '/storage/v1/b/' + resolved['bucket'] + '/o/' + quote(resolved['object'], safe='')
            path += '?generation=' + resolved['generation'] + '&fields=bucket,name,generation,size,md5Hash,contentType,timeCreated'
            managed = io.api('storage.googleapis.com', path)
        return {'after': after, 'run': run, 'policy': policy, 'build': build,
                'managed_metadata': managed, 'revision': revision}
    base.CloudIO.collect = collect
    reader.PREFIX = PREFIX
    return base, flow, upload, transport, payload


def main(reader):
    try:
        args = configure(reader)
    except Exception:
        print('P8_NATIVE_READBACK_STOP|LOCAL'); return 1
    return reader.execute(*args)
