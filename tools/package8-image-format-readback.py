"""Fixed image-format evidence; no image acceptance rule is changed."""
import json
import os
import re

PREFIX = 'readonly-image-format-896f915-'
RESULT_FIELDS = ('images', 'buildStepImages', 'buildStepOutputs', 'buildStepResults',
                 'artifactManifest', 'numArtifacts', 'artifactTiming', 'pythonPackages',
                 'mavenArtifacts', 'goModules', 'npmPackages', 'genericArtifacts')


def kind(value):
    return {type(None):'null', dict:'object', list:'array', str:'string', bool:'boolean',
            int:'integer', float:'number'}.get(type(value), 'invalid')


def field(parent, name, plan):
    exists = type(parent) is dict and name in parent
    value = parent[name] if exists else None
    result = {'present':exists, 'type':kind(value), 'sha256':plan.digest(value) if exists else None}
    if type(value) in (list, dict): result['count'] = len(value)
    return result


def image(value, plan):
    result = {'type':kind(value), 'sha256':plan.digest(value), 'reviewedRepository':False,
              'immutableDigest':False}
    if type(value) is str:
        try:
            plan.image(value)
            result['reviewedRepository'] = True
        except Exception:
            pass
        result['immutableDigest'] = bool(re.fullmatch(r'.+@sha256:[0-9a-f]{64}', value))
    return result


def summarize(observed, plan):
    build, run, revision = (observed[name] for name in ('build', 'run', 'revision'))
    results = build.get('results') if type(build) is dict else None
    output = {'buildResults':field(build, 'results', plan),
              'resultFields':{name:field(results, name, plan) for name in RESULT_FIELDS},
              'resultsUnknownKeyCount':len(set(results)-set(RESULT_FIELDS)) if type(results) is dict else None,
              'declaredImages':field(build, 'images', plan),
              'artifactImages':field(build.get('artifacts'), 'images', plan) if type(build) is dict else {'present':False}}
    entries = results.get('images') if type(results) is dict else None
    if type(entries) is list and len(entries) <= 8:
        output['builtImages'] = []
        for entry in entries:
            row = {'type':kind(entry)}
            if type(entry) is dict:
                digest = entry.get('digest')
                row.update(name=image(entry.get('name'), plan),
                           digestValid=type(digest) is str and bool(re.fullmatch('sha256:[0-9a-f]{64}', digest)),
                           digestSha256=plan.digest(digest),
                           unknownKeyCount=len(set(entry)-{'name','digest','pushTiming','mediaType'}))
            output['builtImages'].append(row)
    for label, parent in (('revision', revision), ('template', run.get('template') if type(run) is dict else None)):
        output[label+'Containers'] = field(parent, 'containers', plan)
        containers = parent.get('containers') if type(parent) is dict else None
        if type(containers) is list and len(containers) <= 8:
            output[label+'Images'] = [image(c.get('image') if type(c) is dict else None, plan) for c in containers]
            output[label+'BuildInfo'] = [field(c, 'buildInfo', plan) for c in containers]
    keys = ('name','service','serviceAccount','reconciling','generation','observedGeneration',
            'createTime','deleteTime','expireTime','conditions')
    output['revisionFields'] = {name:field(revision, name, plan) for name in keys}
    if type(revision) is dict:
        output['revisionGenerationAgrees'] = 'generation' in revision and revision.get('observedGeneration') == revision['generation']
    return output


def write_private(reader, base, plan, evidence):
    base.directory(reader.ROOT)
    raw = plan.canonical(evidence) + b'\n'
    reader.require(len(raw) <= 16384)
    fd = os.open(reader.ROOT/(PREFIX+'image-format.json'),
                 os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        reader.require(stream.write(raw) == len(raw)); stream.flush(); os.fsync(stream.fileno())


def main(reader, native):
    try:
        args = native.configure(reader)
        base, flow, upload, transport, payload = args
        original_collect = base.CloudIO.collect
        def collect(io):
            observed = original_collect(io)
            evidence = summarize(observed, flow.plan)
            write_private(reader, base, flow.plan, evidence)
            print('P8_IMAGE_FORMAT|' + json.dumps(evidence, sort_keys=True, separators=(',', ':')))
            return observed
        base.CloudIO.collect = collect
        reader.PREFIX = PREFIX
    except Exception:
        print('P8_IMAGE_FORMAT_STOP|LOCAL'); return 1
    return reader.execute(*args)
