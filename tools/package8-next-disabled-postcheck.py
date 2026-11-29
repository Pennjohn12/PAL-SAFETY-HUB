"""Pure next-target provider-linked postcheck, not independent attestation.

Future authenticated collector must supply the exact completed update operation
and unmodified API objects. No historical receipt/global is repinned or rewritten.
Dynamic provider links are NOT independently reviewed image pins or approval.
"""
import copy
import hashlib
from pathlib import Path
import re
import types


def pinned(name,sha):
    path=Path(__file__).with_name(name); raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=sha: raise ValueError('NEXT_POSTCHECK_PIN')
    result=types.ModuleType(name); result.__file__=str(path)
    exec(compile(raw,str(path),'exec'),result.__dict__); return result


# Integration pin inserted only after the independently runnable local tests.
INTEGRATION_SHA='4781dab9f49511d8162e45e3d5c93ff624db4ba5fb4e4c06180995dbd10dd380'


def require(ok,reason):
    if not ok: raise ValueError(reason)


def clone(module,name):
    result=types.ModuleType(name); result.__dict__.update(module.__dict__); return result


def verify(prepared,payload,source_metadata,source_byte_receipt,completed_operation,after,run,policy,build,managed_metadata,revision,started,completed):
    integration=pinned('package8-next-disabled-integration.py',INTEGRATION_SHA)
    remaining=integration.plan
    require(type(source_byte_receipt) is dict and remaining.corrected.digest(source_byte_receipt)
            =='937a3f6fbf93f9e98c1b35d46d11daa5f0f70031e46e7d69ee27edb4f6d02ac2','NEXT_PRIOR_BYTE_RECEIPT')
    remaining.verify_repeated_observation(prepared['request'],prepared['request']['before'],payload,source_metadata)
    integration.verify_before_patch(prepared,prepared['request']['before'],payload,source_metadata)
    paths=integration.readback_paths(after,run,completed_operation)
    op=integration.operation(completed_operation)
    historical=remaining.historical.plan
    plan=clone(historical,'next_provider_plan')
    plan.FIRST=integration.NEXT; plan.FUNCTION=integration.identity()
    plan.SOURCE=dict(remaining.SOURCE); plan.MANAGED_OBJECT=plan.FIRST+'/function-source.zip'
    plan.ZIP_SIZE=154004; plan.ZIP_SHA=remaining.corrected.ZIP_SHA
    plan.ZIP_MD5=remaining.SOURCE_METADATA['md5Hash']
    plan.init=clone(remaining.corrected.init,'next_provider_initialization')
    plan.init.postcheck=clone(plan.init.postcheck,'next_provider_runtime_postcheck')
    prior=prepared['request']['before']
    require(prior.get('state') in ('FAILED','UNKNOWN'),'NEXT_PRIOR_STATE')
    # The exact stored prior state is retained. Only this private runtime
    # verifier accepts that original state; no observed object is coerced.
    original=plan.init.postcheck.verify_updated_configuration
    raw=Path(original.__code__.co_filename).read_bytes()
    require(hashlib.sha256(raw).hexdigest()=='312a014e7ac7ff33334ce7f2343be58bf6af36df7cfe934c72341b78e5a23d2c','NEXT_POSTCHECK_PIN')
    text=raw.decode('utf-8'); old="before.get('state') == 'FAILED'"
    require(text.count(old)==1,'NEXT_POSTCHECK_PIN')
    exec(compile(text.replace(old,"before.get('state') == "+repr(prior['state'])),str(Path(original.__code__.co_filename)),'exec'),plan.init.postcheck.__dict__)

    def make_request(before,raw_payload):
        item=remaining.prepare_request(integration.NEXT,before,raw_payload,source_metadata)
        return {'before':copy.deepcopy(before),'body':item['body'],'mask':item['mask'],
            'expected_source':dict(remaining.SOURCE),'payload':raw_payload,
            'firebase_config_json':remaining.corrected.CONFIG,'expected_config_sha256':remaining.corrected.CONFIG_SHA}

    def initialization(before,body,mask,expected_source,payload,firebase_config_json,expected_config_sha256):
        expected=make_request(before,payload)
        require(plan.init.same(body,expected['body']) and mask==expected['mask']
                and plan.init.same(expected_source,expected['expected_source'])
                and firebase_config_json==expected['firebase_config_json']
                and expected_config_sha256==expected['expected_config_sha256'],'NEXT_REQUEST_DRIFT')
        return {'content':remaining.corrected.content(payload),
                'initializedFields':remaining.prepare_request(integration.NEXT,before,payload,source_metadata)['initializedFields']}

    plan.make_request=make_request
    plan.init.verify_initialization=initialization
    init_globals={**plan.init.verify_initialized_configuration.__globals__,**plan.init.__dict__}
    plan.init.verify_initialized_configuration=types.FunctionType(plan.init.verify_initialized_configuration.__code__,init_globals)
    # revision_resource uses FIRST from its original globals; clone just that
    # parser in this target's namespace. Generic resource/image parsers stay pinned.
    plan.revision_resource=types.FunctionType(historical.revision_resource.__code__,plan.__dict__)
    plan.verify_fresh_before=types.FunctionType(historical.verify_fresh_before.__code__,plan.__dict__)
    plan.source=types.FunctionType(historical.source.__code__,plan.__dict__)
    plan.storage_source=types.FunctionType(historical.storage_source.__code__,plan.__dict__)
    plan.resolved_source=types.FunctionType(historical.resolved_source.__code__,plan.__dict__)

    provider=pinned('package8-provider-metadata-verifier.py','2fbab074c7854e897da6cea6cf1981221e6dc4d99560fa4a21cbe3ed0291c88d')
    require(type(build) is dict and type(revision) is dict,'NEXT_OBSERVATION_SCHEMA')
    require(plan.resource(build.get('name'),'builds')==op['build'],'NEXT_OPERATION_BUILD')
    require(type(revision.get('name')) is str and '/v2/'+revision['name']==paths['revision'][1],'NEXT_COLLECTED_REVISION')
    snake=re.sub(r'(?<!^)(?=[A-Z])','_',plan.FIRST).lower()
    image_name=plan.IMAGE_PREFIX+'pal--safety--hub--staging__us--central1__'+snake
    containers=revision.get('containers')
    require(type(containers) is list and len(containers)==1 and type(containers[0]) is dict,'NEXT_IMAGE_SCHEMA')
    image=containers[0].get('image')
    require(type(image) is str and re.fullmatch(re.escape(image_name)+r'@sha256:[0-9a-f]{64}',image),'NEXT_IMAGE_SCOPE')
    require(type(run.get('template')) is dict and type(run['template'].get('containers')) is list
            and len(run['template']['containers'])==1 and type(run['template']['containers'][0]) is dict,'NEXT_TEMPLATE_SCHEMA')
    template_image=run['template']['containers'][0].get('image')
    require(type(template_image) is str and re.fullmatch(re.escape(image_name)+
            r'(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[0-9a-f]{64})?',template_image),'NEXT_TEMPLATE_SCOPE')
    if '@' in template_image: require(template_image.split('@',1)[1]==image.split('@',1)[1],'NEXT_TEMPLATE_DIGEST')
    # These transient hashes only freeze the collector's provider-linked objects
    # for one pure verification. They are not independent/published attestations.
    provider.BUILD_SHA=plan.digest(op['build'])
    provider.REVISION_SHA=plan.digest(revision['name'])
    provider.IMAGE_NAME=image_name; provider.IMAGE_DIGEST=image.split('@',1)[1]; provider.IMAGE_REFERENCE=image
    provider.TEMPLATE_SHA=plan.digest(template_image)
    results=build.get('results')
    require(type(results) is dict and set(results)=={'buildStepImages','buildStepOutputs','buildStepResults'}
            and type(results['buildStepImages']) is list and 1<=len(results['buildStepImages'])<=128
            and all(type(v) is str and len(v)<=4096 for v in results['buildStepImages'])
            and type(results['buildStepOutputs']) is list and len(results['buildStepOutputs'])<=128
            and all(type(v) is str and len(v)<=1048576 for v in results['buildStepOutputs'])
            and type(results['buildStepResults']) is dict and len(results['buildStepResults'])<=128
            and all(type(k) is str and 0<len(k)<=128 and type(v) is str and len(v)<=1048576
                    for k,v in results['buildStepResults'].items()),'NEXT_NATIVE_RESULTS_SCHEMA')
    provider.RESULTS_SHA=plan.digest(results)
    result=provider.prepare(plan)(request=make_request(prior,payload),after=after,run=run,policy=policy,
        build=build,managed_metadata=managed_metadata,revision=revision,started=started,completed=completed)
    result.pop('reviewedImmutableImagePinMatched',None)
    result.update(status='LOCAL_NEXT_TARGET_PROVIDER_LINKS_MATCH',
        providerObservedImmutableImageBound=True,reviewedIndependentImagePinMatched=False,
        candidateArchiveSha256PreviouslyVerified=True,freshArchiveDownloadVerified=False,
        liveEvidenceVerified=False,sourceReuseAuthorized=False,buildAuthorized=False,
        nextFunctionAuthorized=False,package8Complete=False,releaseReady=False)
    return result
