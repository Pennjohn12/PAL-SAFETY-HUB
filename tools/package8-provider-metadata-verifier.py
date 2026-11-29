"""Local-only, limited provider-metadata verification. No cloud executor.

The Function's latest-successful-Build and service/revision links are the
authority. Independent image attestation and release remain explicitly blocked.
Historical validators and observed API objects are never modified.
"""
import ast
import hashlib
from pathlib import Path
import re
import types

PLAN_SHA = '10fe98f5c78cdff01274bf3edc23e82d1fd8b67b951048b3ab4c7fcc7d77f678'
NATIVE_SHA = '9a2759db499159bce7941106c0c4ec91514867e65dc551ee34716ffa727d9bcc'
BUILD_SHA = 'b6b817b1357e46b9f5ebdb79ec957d5d157379d592f53a67f9b2203eb0021ada'
REVISION_SHA = '2eeff43666e466e1aece1fe6de28a688b87073525370d2cdaac0f165d05ac4d1'
TEMPLATE_SHA = 'aad421c92d140c3eb31c96ff435466845a2aa427dbdc8b38912c3b05fe0b1f69'
RESULTS_SHA = '8a63696fa10b6a19b9d46df479922471b226d69e000f70d007e5f87389a0319e'
IMAGE_NAME = ('us-central1-docker.pkg.dev/pal-safety-hub-staging/pal-p8-build-artifacts/'
              'pal--safety--hub--staging__us--central1__create_employee_link_pending_v1')
IMAGE_DIGEST = 'sha256:e7142ae82e0f4c9c381560ebe7d7bae32e5312477e52d8319b8a4855ef901836'
IMAGE_REFERENCE = IMAGE_NAME+'@'+IMAGE_DIGEST
SAFE_REASONS = frozenset(('PROVIDER_METADATA_PIN PROVIDER_IMAGE_SCHEMA PROVIDER_SERVICE_SCHEMA '
    'PROVIDER_FUNCTION_SERVICE PROVIDER_BUILD_PIN PROVIDER_FUNCTION_REVISION PROVIDER_REVISION_PIN '
    'PROVIDER_IMMUTABLE_IMAGE_PIN PROVIDER_NATIVE_SOURCE_SHAPE PROVIDER_NATIVE_RESULTS_PIN '
    'PROVIDER_UNEXPECTED_DECLARED_IMAGES PROVIDER_UNEXPECTED_ARTIFACT_IMAGES '
    'PROVIDER_TEMPLATE_IMAGE PROVIDER_TEMPLATE_PIN PROVIDER_TEMPLATE_DIGEST '
    'PROVIDER_RESOURCE_LABEL PROVIDER_RESOURCE_FUNCTION_BUILD PROVIDER_RESOURCE_BUILD_NAME '
    'PROVIDER_RESOURCE_FUNCTION_SERVICE PROVIDER_RESOURCE_REVISION_SERVICE PROVIDER_RESOURCE_RUN_SERVICE '
    'PROVIDER_REVISION_LABEL PROVIDER_REVISION_NAME PROVIDER_REVISION_FUNCTION '
    'PROVIDER_REVISION_READY PROVIDER_REVISION_CREATED PROVIDER_REVISION_TRAFFIC').split())

REVISION_FIELDS = frozenset(('PROVIDER_REVISION_NAME', 'PROVIDER_REVISION_FUNCTION',
    'PROVIDER_REVISION_READY', 'PROVIDER_REVISION_CREATED', 'PROVIDER_REVISION_TRAFFIC'))

RESOURCE_FIELDS = {
    'PROVIDER_RESOURCE_FUNCTION_BUILD':'builds',
    'PROVIDER_RESOURCE_BUILD_NAME':'builds',
    'PROVIDER_RESOURCE_FUNCTION_SERVICE':'services',
    'PROVIDER_RESOURCE_REVISION_SERVICE':'services',
    'PROVIDER_RESOURCE_RUN_SERVICE':'services',
}

# Only trusted source literals are normalized here. Observed exception text is
# never normalized, interpolated, hashed or emitted; it can only exact-match.
LEGACY_MESSAGES = (
    'timestamp','build worker','function scope','function name','function state',
    'unexpected trigger','codebase','runtime/entry','build identity','source identity',
    'source generation','runtime identity','resources','timeoutSeconds','maxInstanceCount',
    'maxInstanceRequestConcurrency','minimum instances','disabled environment','unexpected secrets',
    'Run binding','Run name','Run UID','Run generation','Run reconciliation','Run readiness',
    'Run revision','Run revision mismatch','Run traffic','IAM check bypass','Run runtime',
    'Run concurrency','Run maximum','Run minimum','service scaling override','container count',
    'Run resources','Run environment','Run environment value','IAM schema','public transport policy',
    'anonymous response','anonymous denial','creation window',
)
LEGACY_FAILURES = {message:'PROVIDER_LEGACY_'+re.sub(r'[^A-Za-z0-9]+','_',message).upper()
                   for message in LEGACY_MESSAGES}
TRACE_STAGES = frozenset(('BUILD_CHAIN','RUNTIME','COMPLETE'))
TRACE_ERRORS = {ValueError:'PROVIDER_TRACE_VALUE_ERROR', KeyError:'PROVIDER_TRACE_KEY_ERROR',
    TypeError:'PROVIDER_TRACE_TYPE_ERROR', IndexError:'PROVIDER_TRACE_INDEX_ERROR',
    AttributeError:'PROVIDER_TRACE_ATTRIBUTE_ERROR', NameError:'PROVIDER_TRACE_NAME_ERROR',
    AssertionError:'PROVIDER_TRACE_ASSERTION_ERROR'}
SAFE_REASONS |= frozenset(LEGACY_FAILURES.values()) | frozenset(TRACE_ERRORS.values()) | {'PROVIDER_TRACE_EXCEPTION'}
SAFE_REASONS |= {'PROVIDER_SERVICE_SCALING_SCHEMA', 'PROVIDER_SERVICE_SCALING_FIELDS',
                 'PROVIDER_SERVICE_SCALING_MODE', 'PROVIDER_SERVICE_SCALING_MAXIMUM',
                 'PROVIDER_SERVICE_SCALING_REVISION_BOUND'}
CHECKER_PINS = {
    'package8-disabled-postcheck.py':'9f2dbfb141459b55978e8ec8a21971bea5ea3d64e08eb52ec7363828535fe666',
    'package8-sdk14-runtime-initialization.py':'f4e102269309089509b8118bebdbae8823e1966752b2bce02ced4ca8f8a3cee1',
    'package8-sdk14-update-postcheck.py':'312a014e7ac7ff33334ce7f2343be58bf6af36df7cfe934c72341b78e5a23d2c',
}


class ProviderValidationError(ValueError):
    def __init__(self, reason, stage):
        super().__init__(reason)
        self.provider_stage = stage


def require(ok):
    if not ok: raise ValueError('PROVIDER_METADATA_PIN')


def service_scaling(value, revision_scaling):
    """Effective configured maximum one; never claim a hard billing cap.

Google documents the lesser of service/revision maxima. Require independent
revision max1/min0, then allow only a positive int32 service ceiling and optional
automatic mode. No service minimum/manual/unknown fields. Inputs stay intact.
"""
    if (type(revision_scaling) is not dict or set(revision_scaling)-{'minInstanceCount','maxInstanceCount'}
            or type(revision_scaling.get('maxInstanceCount')) is not int
            or revision_scaling['maxInstanceCount'] != 1
            or type(revision_scaling.get('minInstanceCount',0)) is not int
            or revision_scaling.get('minInstanceCount',0) != 0):
        raise ValueError('PROVIDER_SERVICE_SCALING_REVISION_BOUND')
    if type(value) is not dict:
        raise ValueError('PROVIDER_SERVICE_SCALING_SCHEMA')
    if set(value) - {'scalingMode','maxInstanceCount'}:
        raise ValueError('PROVIDER_SERVICE_SCALING_FIELDS')
    if 'scalingMode' in value and (type(value['scalingMode']) is not str
                                 or value['scalingMode'] != 'AUTOMATIC'):
        raise ValueError('PROVIDER_SERVICE_SCALING_MODE')
    if 'maxInstanceCount' in value and (type(value['maxInstanceCount']) is not int
                                       or not 1 <= value['maxInstanceCount'] <= 2147483647):
        raise ValueError('PROVIDER_SERVICE_SCALING_MAXIMUM')
    return True


def runtime_checker(plan):
    """Clone the pinned pure checker chain; never patch historical globals."""
    original = plan.init.verify_initialized_configuration
    if type(original) is not types.FunctionType:
        raise ValueError('PROVIDER_METADATA_PIN')
    postcheck = plan.init.postcheck
    legacy = postcheck.legacy
    private_legacy = types.ModuleType('private_scaling_legacy')
    private_legacy.__dict__.update(legacy.__dict__)
    raw = Path(plan.__file__).with_name('package8-disabled-postcheck.py').read_bytes()
    require(hashlib.sha256(raw).hexdigest() == CHECKER_PINS['package8-disabled-postcheck.py'])
    tree = ast.parse(raw)
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'verify_run']
    require(len(nodes) == 1)
    source = ast.get_source_segment(raw.decode('utf-8'), nodes[0])
    old = "require(not value.get('scaling'), 'service scaling override')"
    require(source.count(old) == 1)
    source = source.replace(old, "_provider_service_scaling(value.get('scaling', {}), template.get('scaling'))")
    private_legacy._provider_service_scaling = service_scaling
    exec(compile(source, 'private_scaling_verify_run', 'exec'), private_legacy.__dict__)
    post_globals = dict(postcheck.verify_updated_configuration.__globals__)
    post_globals['legacy'] = private_legacy
    private_postcheck = types.ModuleType('private_scaling_postcheck')
    private_postcheck.__dict__.update(postcheck.__dict__)
    private_postcheck.verify_updated_configuration = types.FunctionType(
        postcheck.verify_updated_configuration.__code__, post_globals)
    init_globals = dict(original.__globals__)
    init_globals['postcheck'] = private_postcheck
    return types.FunctionType(original.__code__, init_globals)


def traced_validator(function, stage, known):
    require(stage in TRACE_STAGES)
    def checked(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except Exception as error:
            if type(error) is ProviderValidationError:
                raise
            reason = error.args[0] if type(error) is ValueError and len(error.args)==1 \
                and type(error.args[0]) is str else None
            if reason in LEGACY_FAILURES:
                code = LEGACY_FAILURES[reason]
            elif reason in known:
                code = reason
            else:
                code = TRACE_ERRORS.get(type(error),'PROVIDER_TRACE_EXCEPTION')
            raise ProviderValidationError(code,stage) from None
    return checked


def revision_field(plan, value, label, revision):
    """Match references to the independently pinned full revision identity.

The revision object's name and ready-resource lookup stay full paths. Only
Function/created/traffic references may use that exact revision's basename.
No absent/default/latest/traversal/suffix/case-normalization fallback.
"""
    plan.require(type(label) is str and label in REVISION_FIELDS, 'PROVIDER_REVISION_LABEL')
    plan.require(type(revision) is dict and type(revision.get('name')) is str
                 and plan.digest(revision['name']) == REVISION_SHA, label)
    try:
        anchor = plan.revision_resource(revision['name'])
    except Exception:
        raise ValueError(label) from None
    if label in {'PROVIDER_REVISION_FUNCTION','PROVIDER_REVISION_CREATED','PROVIDER_REVISION_TRAFFIC'} \
            and type(value) is str and value == revision['name'].rsplit('/', 1)[1]:
        return anchor
    try:
        parsed = plan.revision_resource(value)
    except Exception:
        raise ValueError(label) from None
    plan.require(parsed == anchor and (label != 'PROVIDER_REVISION_NAME'
                 or plan.digest(value) == REVISION_SHA), label)
    return parsed


def resource_field(plan, value, kind, label, revision=None):
    """Exact target identity, fixed field reason, no broad suffix/case matching.

Only Revision.service can use the literal target's short name, and only
with the independently hash-pinned full revision parent. No absent/null
fallback. Keep the observed field unchanged.
"""
    plan.require(RESOURCE_FIELDS.get(label) == kind, 'PROVIDER_RESOURCE_LABEL')
    expected = f'projects/{plan.PROJECT}/locations/{plan.REGION}/services/{plan.FIRST.lower()}'
    if label == 'PROVIDER_RESOURCE_REVISION_SERVICE':
        plan.require(type(revision) is dict, label)
        try:
            parent = plan.revision_resource(revision.get('name')).rsplit('/revisions/', 1)[0]
        except Exception:
            raise ValueError(label) from None
        plan.require(parent == expected and plan.digest(revision.get('name')) == REVISION_SHA, label)
        if type(value) is str and value == plan.FIRST.lower():
            return expected
    try:
        parsed = plan.resource(value, kind)
    except Exception:
        raise ValueError(label) from None
    plan.require(kind != 'services' or parsed == expected, label)
    return parsed


def image_binding(plan, after, build, revision):
    """Do not equate a provider link with missing Build-exported evidence."""
    plan.require(type(after) is dict and type(build) is dict and type(revision) is dict,
                 'PROVIDER_IMAGE_SCHEMA')
    config = after.get('serviceConfig')
    plan.require(type(config) is dict, 'PROVIDER_SERVICE_SCHEMA')
    service = f'projects/{plan.PROJECT}/locations/{plan.REGION}/services/{plan.FIRST.lower()}'
    plan.require(resource_field(plan, config.get('service'),'services',
                 'PROVIDER_RESOURCE_FUNCTION_SERVICE') == service, 'PROVIDER_FUNCTION_SERVICE')
    linked_build = resource_field(plan, after.get('buildConfig',{}).get('build'),'builds',
                                  'PROVIDER_RESOURCE_FUNCTION_BUILD')
    plan.require(plan.digest(linked_build) == BUILD_SHA and
                 resource_field(plan, build.get('name'),'builds','PROVIDER_RESOURCE_BUILD_NAME') == linked_build,
                 'PROVIDER_BUILD_PIN')
    anchor = revision_field(plan, revision.get('name'), 'PROVIDER_REVISION_NAME', revision)
    reported = revision_field(plan, config.get('revision'), 'PROVIDER_REVISION_FUNCTION', revision)
    plan.require(reported == anchor, 'PROVIDER_REVISION_PIN')
    containers = revision.get('containers')
    plan.require(type(containers) is list and len(containers) == 1 and type(containers[0]) is dict
                 and containers[0].get('image') == IMAGE_REFERENCE, 'PROVIDER_IMMUTABLE_IMAGE_PIN')
    # This narrow mode is for exactly the inspected native shape. Any newly
    # present/malformed/contradictory exported image field is a stop, not ignored.
    results = build.get('results')
    plan.require('source' not in build and build.get('sourceProvenance') == {}
                 and type(build.get('sourceProvenance')) is dict, 'PROVIDER_NATIVE_SOURCE_SHAPE')
    plan.require(type(results) is dict and set(results) ==
                 {'buildStepImages','buildStepOutputs','buildStepResults'}
                 and type(results['buildStepImages']) is list
                 and type(results['buildStepOutputs']) is list
                 and type(results['buildStepResults']) is dict
                 and plan.digest(results) == RESULTS_SHA, 'PROVIDER_NATIVE_RESULTS_PIN')
    plan.require('images' not in build, 'PROVIDER_UNEXPECTED_DECLARED_IMAGES')
    artifacts = build.get('artifacts')
    plan.require('artifacts' not in build or type(artifacts) is dict and 'images' not in artifacts,
                 'PROVIDER_UNEXPECTED_ARTIFACT_IMAGES')
    return {'imageAuthority':'GOOGLE_FUNCTION_BUILD_SERVICE_REVISION_LINKS',
            'reviewedImmutableImagePinMatched':True,
            'buildExportedOutputImageVerified':False,
            'independentImageAttestationVerified':False,
            'sourceToImageAttestationVerified':False}


def template_binding(plan, value, revision):
    plan.require(type(value) is str and value.startswith(IMAGE_NAME), 'PROVIDER_TEMPLATE_IMAGE')
    suffix = value[len(IMAGE_NAME):]
    plan.require(re.fullmatch(r'(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[0-9a-f]{64})?',suffix)
                 and plan.digest(value) == TEMPLATE_SHA, 'PROVIDER_TEMPLATE_PIN')
    if '@' in suffix:
        plan.require(suffix.rsplit('@',1)[1] == IMAGE_DIGEST, 'PROVIDER_TEMPLATE_DIGEST')
    plan.require(revision['containers'][0].get('image') == IMAGE_REFERENCE,
                 'PROVIDER_IMMUTABLE_IMAGE_PIN')


def prepare(plan, native_raw=None):
    """Build a private pure verifier; do not install into historical globals."""
    raw = Path(plan.__file__).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == PLAN_SHA)
    native_path = Path(__file__).with_name('package8-native-provenance-readback.py')
    if native_raw is None: native_raw = native_path.read_bytes()
    require(type(native_raw) is bytes)
    require(hashlib.sha256(native_raw).hexdigest() == NATIVE_SHA)
    native = types.ModuleType('reviewed_native_source'); native.__file__ = str(native_path)
    exec(compile(native_raw,str(native_path),'exec'),native.__dict__)
    known = set(SAFE_REASONS) | native.fixed_reason_literals(raw)
    require(len(set(LEGACY_FAILURES.values())) == len(LEGACY_FAILURES))
    for filename,sha in CHECKER_PINS.items():
        checker_raw = Path(plan.__file__).with_name(filename).read_bytes()
        require(hashlib.sha256(checker_raw).hexdigest() == sha)
        known |= native.fixed_reason_literals(checker_raw)
    text = raw.decode('utf-8'); tree = ast.parse(text)
    namespace = dict(plan.__dict__)
    namespace['_provider_source_binding'] = lambda cfg,build: native.source_binding(plan,cfg,build)
    namespace['_provider_image_binding'] = lambda after,build,rev: image_binding(plan,after,build,rev)
    namespace['_provider_template_binding'] = lambda value,rev: template_binding(plan,value,rev)
    namespace['_provider_resource'] = lambda value,kind,label,revision=None: resource_field(plan,value,kind,label,revision)
    namespace['_provider_revision'] = lambda value,label,revision: revision_field(plan,value,label,revision)
    namespace['_provider_runtime_check'] = traced_validator(runtime_checker(plan),'RUNTIME',known)
    old_source = ("resolved = resolved_source(build.get('sourceProvenance'))\n"
                  "    require(init.same(storage_source(build.get('source')), resolved), 'BUILD_SOURCE_BINDING')")
    old_images = text[text.index("    results = build.get('results')",text.index('def verify_build_chain')):
                      text.index("    require(type(revision) is dict",text.index('def verify_build_chain'))]
    old_template = ("image_refs = [entry['name'] for entry in build['results']['images']]\n"
                    "    image_refs += [image(entry['name']) + '@' + entry['digest'] for entry in build['results']['images']]\n"
                    "    require(template['containers'][0].get('image') in image_refs, 'TEMPLATE_IMAGE_BINDING')")
    for name in ('verify_build_chain','verify_complete'):
        nodes = [node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name == name]
        require(len(nodes) == 1); source = ast.get_source_segment(text,nodes[0])
        replacements = ((old_source,'resolved, source_authority = _provider_source_binding(cfg, build)'),
            (old_images,"    image_evidence = _provider_image_binding(after, build, revision)\n"
                        "    built = ["+repr(IMAGE_REFERENCE)+"]\n"),
            ("'downloadedSourceSha256Verified': False, 'signedAttestationVerified': False}",
             "'downloadedSourceSha256Verified': False, 'signedAttestationVerified': False,\n"
             "            'sourceAuthority': source_authority, **image_evidence}")) if name == 'verify_build_chain' else (
            (old_template,"_provider_template_binding(template['containers'][0].get('image'), revision)"),)
        for old,new in replacements:
            require(source.count(old) == 1); source = source.replace(old,new)
        fields = (
            ("resource(cfg.get('build'), 'builds')", "_provider_resource(cfg.get('build'), 'builds', 'PROVIDER_RESOURCE_FUNCTION_BUILD')"),
            ("resource(build.get('name'), 'builds')", "_provider_resource(build.get('name'), 'builds', 'PROVIDER_RESOURCE_BUILD_NAME')"),
            ("resource(revision.get('service'), 'services')", "_provider_resource(revision.get('service'), 'services', 'PROVIDER_RESOURCE_REVISION_SERVICE', revision)"),
        ) if name == 'verify_build_chain' else (
            ("resource(run['name'], 'services')", "_provider_resource(run['name'], 'services', 'PROVIDER_RESOURCE_RUN_SERVICE')"),
            ("resource(after['serviceConfig']['service'], 'services')", "_provider_resource(after['serviceConfig']['service'], 'services', 'PROVIDER_RESOURCE_FUNCTION_SERVICE')"),
        )
        for old,new in fields:
            require(source.count(old) == 1); source = source.replace(old,new)
        revision_fields = (
            ("revision_resource(revision.get('name'))", "_provider_revision(revision.get('name'), 'PROVIDER_REVISION_NAME', revision)", 1),
        ) if name == 'verify_build_chain' else (
            ("revision_resource(run.get('latestReadyRevision'))", "_provider_revision(run.get('latestReadyRevision'), 'PROVIDER_REVISION_READY', revision)", 1),
            ("revision_resource(run.get('latestCreatedRevision'))", "_provider_revision(run.get('latestCreatedRevision'), 'PROVIDER_REVISION_CREATED', revision)", 1),
            ("revision_resource(run['trafficStatuses'][0].get('revision'))", "_provider_revision(run['trafficStatuses'][0].get('revision'), 'PROVIDER_REVISION_TRAFFIC', revision)", 1),
            ("revision_resource(revision.get('name'))", "_provider_revision(revision.get('name'), 'PROVIDER_REVISION_NAME', revision)", 1),
            ("revision_resource(revision['name'])", "_provider_revision(revision['name'], 'PROVIDER_REVISION_NAME', revision)", 3),
            ("after.get('serviceConfig', {}).get('revision') in\n            (revision['name'], revision['name'].rsplit('/', 1)[1])",
             "_provider_revision(after.get('serviceConfig', {}).get('revision'), 'PROVIDER_REVISION_FUNCTION', revision) == _provider_revision(revision['name'], 'PROVIDER_REVISION_NAME', revision)", 1),
        )
        for old,new,count in revision_fields:
            require(source.count(old) == count); source = source.replace(old,new)
        if name == 'verify_complete':
            old = 'checked = init.verify_initialized_configuration('
            require(source.count(old) == 1)
            source = source.replace(old,'checked = _provider_runtime_check(')
        function_tree = ast.parse(source)
        function = function_tree.body[0]
        if function.body and isinstance(function.body[0],ast.Expr) and isinstance(function.body[0].value,ast.Constant) and type(function.body[0].value.value) is str:
            function.body[0].value.value = 'Provider-linked metadata only; independent image attestation unverified.'
        exec(compile(ast.fix_missing_locations(function_tree),'private_provider_metadata_'+name,'exec'),namespace)
        if name == 'verify_build_chain':
            namespace[name] = traced_validator(namespace[name],'BUILD_CHAIN',known)
    complete = traced_validator(namespace['verify_complete'],'COMPLETE',known)
    def verify(**observations):
        result = complete(**observations)
        result.update(status='DISABLED_TARGET_PROVIDER_METADATA_ONLY',
                      verificationSchema='p8-provider-metadata-only-v1',
                      reviewedSourceZipSha256=plan.ZIP_SHA,
                      independentImageAttestationVerified=False,
                      buildExportedOutputImageVerified=False,
                      sourceToImageAttestationVerified=False,
                      signedAttestationVerified=False,
                      protectedInventoryRechecked=False,
                      releaseReady=False, package8Complete=False,
                      deploymentAuthorized=False, nextFunctionAuthorized=False)
        return result
    return verify
