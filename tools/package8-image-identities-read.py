"""Three-GET image identity diagnosis; never a deployment acceptance gate."""
import base64
import json
import os
import re

PREFIX = 'readonly-image-identities-3384b80-'
BUILD_SHA = 'b6b817b1357e46b9f5ebdb79ec957d5d157379d592f53a67f9b2203eb0021ada'
REVISION_SHA = '2eeff43666e466e1aece1fe6de28a688b87073525370d2cdaac0f165d05ac4d1'
IMAGE_SHA = 'b646e5f75e2d02ba2fa67d8bc39e54c4ec9b670da9812fafa90c5c7faa010b98'
IMAGE_PREFIX = 'us-central1-docker.pkg.dev/pal-safety-hub-staging/pal-p8-build-artifacts/'
COMPONENT = r'[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*'
IMAGE_PATTERN = re.compile(re.escape(IMAGE_PREFIX) +
    r'(?P<name>'+COMPONENT+r'(?:/'+COMPONENT+r')*)(?::(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?'
    r'(?:@(?P<digest>sha256:[0-9a-f]{64}))?')


def require(ok):
    if not ok: raise ValueError('IDENTITY_DIAGNOSTIC_STOP')


def image_match(value):
    return IMAGE_PATTERN.fullmatch(value) if type(value) is str and len(value) <= 2048 else None


def identity(value, plan):
    result = {'sha256':plan.digest(value), 'repositoryPrefixMatches':False, 'syntaxValid':False}
    if type(value) is str:
        result['repositoryPrefixMatches'] = value.startswith(IMAGE_PREFIX)
        match = image_match(value)
        if match:
            result.update(syntaxValid=True, reference=value, imageName=IMAGE_PREFIX+match['name'],
                          digest=match['digest'], immutable=match['digest'] is not None)
    return result


def candidates(value, plan, parse, expected_digest=None):
    refs, digests, pairs = {}, set(), set()
    nodes = 0
    def walk(item, depth=0):
        nonlocal nodes
        nodes += 1; require(nodes <= 512 and depth <= 12)
        if type(item) is dict:
            local_refs, local_digests = [], []
            for value in item.values():
                if type(value) is str:
                    match = image_match(value)
                    if match: local_refs.append(value)
                    if re.fullmatch(r'(?:sha256:)?[0-9a-f]{64}', value):
                        local_digests.append(value if value.startswith('sha256:') else 'sha256:'+value)
            for ref in local_refs:
                for digest in local_digests:
                    pairs.add((ref,digest,plan.digest(item)))
            for value in item.values(): walk(value,depth+1)
        elif type(item) is list:
            for value in item: walk(value,depth+1)
        elif type(item) is str:
            match = image_match(item)
            if match: refs[item] = identity(item,plan)
            if re.fullmatch(r'(?:sha256:)?[0-9a-f]{64}', item):
                digests.add(item if item.startswith('sha256:') else 'sha256:'+item)
            if len(item) <= 65536 and item.startswith(('{','[')):
                try: decoded = parse(item.encode('utf-8'))
                except Exception: decoded = None
                if type(decoded) in (dict,list): walk(decoded,depth+1)
        require(len(refs) <= 16 and len(digests) <= 16 and len(pairs) <= 16)
    walk(value)
    return {'references':[refs[key] for key in sorted(refs)],
            'digestCandidates':[{'sha256':plan.digest(digest),'matchesRevisionDigest':
                                 expected_digest is not None and digest == expected_digest} for digest in sorted(digests)],
            'sameObjectPairs':[{'reference':ref,'digestSha256':plan.digest(digest),'contextSha256':context,
                               'matchesRevisionDigest':expected_digest is not None and digest == expected_digest}
                               for ref,digest,context in sorted(pairs)],
            'nodesInspected':nodes, 'acceptanceCredit':False}


def collect(io, parse, record):
    record['stage'] = 'FUNCTION'
    function = io.api('cloudfunctions.googleapis.com','/v2/'+io.plan.FUNCTION)
    require(type(function) is dict and function.get('name') == io.plan.FUNCTION)
    build_name = io.plan.resource(function.get('buildConfig',{}).get('build'),'builds')
    require(io.plan.digest(build_name) == BUILD_SHA)
    record['stage'] = 'BUILD'
    build = io.api('cloudbuild.googleapis.com','/v1/'+build_name)
    require(type(build) is dict and io.plan.resource(build.get('name'),'builds') == build_name)
    config = function.get('serviceConfig'); require(type(config) is dict)
    expected_service = f'projects/{io.plan.PROJECT}/locations/us-central1/services/{io.plan.FIRST.lower()}'
    require(io.plan.resource(config.get('service'),'services') == expected_service)
    name = config.get('revision'); require(type(name) is str)
    if re.fullmatch(re.escape(io.plan.FIRST.lower())+r'-[0-9]{5}-[a-z0-9]+',name):
        name = expected_service+'/revisions/'+name
    name = io.plan.revision_resource(name)
    record['stage'] = 'REVISION'
    revision = io.api('run.googleapis.com','/v2/'+name)
    require(type(revision) is dict and io.plan.revision_resource(revision.get('name')) == name
            and io.plan.digest(revision['name']) == REVISION_SHA)
    containers = revision.get('containers')
    require(type(containers) is list and len(containers) == 1 and type(containers[0]) is dict)
    image = containers[0].get('image'); require(io.plan.digest(image) == IMAGE_SHA)
    record['stage'] = 'STEP_METADATA'
    results = build.get('results'); require(type(results) is dict)
    steps = results.get('buildStepResults'); outputs = results.get('buildStepOutputs')
    require(type(steps) is dict and len(steps) <= 16 and type(outputs) is list and len(outputs) <= 16)
    revision_image = identity(image,io.plan)
    evidence = {'revisionImage':revision_image,'steps':[],'outputs':[], 'deploymentChainVerified':False}
    for key in sorted(steps):
        evidence['steps'].append({'stepIdSha256':io.plan.digest(key),
                                  **candidates(steps[key],io.plan,parse,revision_image.get('digest'))})
    for value in outputs:
        require(type(value) is str and len(value) <= 65536)
        entry = {'encodedSha256':io.plan.digest(value), 'decodedJson':False}
        try:
            raw = base64.b64decode(value,validate=True)
            decoded = parse(raw)
        except Exception: decoded = None
        if type(decoded) in (dict,list):
            entry.update(decodedJson=True, **candidates(decoded,io.plan,parse,revision_image.get('digest')))
        evidence['outputs'].append(entry)
    return evidence


def main(reader):
    io = None
    record = {'status':'STOP','stage':'LOCAL','retryAllowed':False,'buildPerformed':False,
              'deploymentChainVerified':False,'http':[]}
    try:
        base,flow,upload,transport,payload = reader.load()
        io = base.CloudIO(flow,upload,transport)
        def save(name,value):
            require(name in ('attempt.claim','result.json')); base.directory(reader.ROOT)
            raw = flow.plan.canonical(value)+b'\n'; require(len(raw) <= 32768)
            fd = os.open(reader.ROOT/(PREFIX+name),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as stream:
                require(stream.write(raw) == len(raw)); stream.flush(); os.fsync(stream.fileno())
        io.save = save
        original_api = io.api
        def get_only(host,path,body=None,method='GET'):
            require(method == 'GET' and body is None and io.http < 3)
            require(host in ('cloudfunctions.googleapis.com','cloudbuild.googleapis.com','run.googleapis.com'))
            item = {'stage':record['stage'],'httpStatus':None}; record['http'].append(item)
            result = original_api(host,path,body,method)
            item['httpStatus'] = 200  # Pinned transport rejects every non-200.
            return result
        io.api = get_only
        record['stage'] = 'CLAIM'; io.claim({'imageIdentityDiagnostic':True,'maximumGets':3})
        record['evidence'] = collect(io,upload.parse,record)
        record.update(status='IMAGE_IDENTITIES_READ_PASS',stage='COMPLETE')
    except Exception:
        record['reason'] = 'FIXED_IDENTITY_OR_FORMAT_STOP'
    finally:
        if io is not None:
            io.token = None; record.update(cli=io.cli,httpGets=io.http)
    try: save('result.json',record)
    except Exception: record = {'status':'STOP','stage':'EVIDENCE','retryAllowed':False}
    print('P8_IMAGE_IDENTITIES|'+json.dumps(record,sort_keys=True,separators=(',',':')))
    return 0 if record['status'] == 'IMAGE_IDENTITIES_READ_PASS' else 1
