"""Pure release/rollback planning. This module never executes cloud commands."""
from datetime import datetime

PROJECT='pal-safety-hub-staging'
REGION='us-central1'
SOURCE_SHA='f856be49a0b2f7fbaf86c10e541a9eeaa9a837887efdd68fd137fe8bd47cc3f9'
RUNTIME='pal-staging-employee-link@'+PROJECT+'.iam.gserviceaccount.com'
BUILD_WORKER='353920863212-compute@developer.gserviceaccount.com'
NAMES=('createEmployeeLinkPendingV1','approveEmployeeLinkV1','revokeEmployeeLinkV1',
       'relinkEmployeeIdentityV1','resumeMyEmployeeLinkOperationV1',
       'getMyLinkedEmployeeCenterV2','submitLinkedEmployeeFieldFormV2')
NODE='/home/jvpanettiere/.pal-p8-toolchain-node22-8f275be/tools/node/bin/node'
FIREBASE='/usr/local/node_packages/node_modules/firebase-tools/lib/bin/firebase.js'
GCLOUD='/usr/lib/google-cloud-sdk/bin/gcloud'

def function_name(name):
    if name not in NAMES:raise ValueError('function scope')
    return f'projects/{PROJECT}/locations/{REGION}/functions/{name}'

def timestamp(value):
    if not isinstance(value,str) or not value.endswith('Z'):raise ValueError('timestamp')
    return datetime.fromisoformat(value[:-1]+'+00:00')

def verify_preflight(record):
    if record.get('project')!=PROJECT or record.get('region')!=REGION or record.get('sourceArchiveSha256')!=SOURCE_SHA:
        raise ValueError('scope')
    if record.get('p8Functions')!=[] or record.get('p8RunServices')!=[]:
        raise ValueError('preexisting resource')
    if record.get('protectedBaselinesMatch') is not True or record.get('readinessPassed') is not True:
        raise ValueError('baseline/readiness')
    if record.get('billingDisposition') not in ('fresh-reviewed-project-costs','john-explicit-risk-amendment'):
        raise ValueError('billing gate')
    timestamp(record.get('observedAt'))

def deployment_command(record):
    verify_preflight(record)
    return [NODE,FIREBASE,'deploy','--only','functions:employee-link-v1','--project',PROJECT,
            '--config','firebase.employee-link.staging.json','--non-interactive']

def rollback_commands(preflight,receipt,current,run_services):
    """Require exact proven-new identity matches; never select by prefix or wildcard.

    The future executor must obtain the receipt from its own deploy/readback,
    preserve it durably, revalidate it independently, and obtain action-time
    destructive approval. Caller-supplied JSON alone is not authorization.
    """
    verify_preflight(preflight)
    if receipt.get('project')!=PROJECT or receipt.get('sourceArchiveSha256')!=SOURCE_SHA:
        raise ValueError('receipt scope')
    start=timestamp(receipt.get('startedAt'));end=timestamp(receipt.get('completedAt'))
    if start<timestamp(preflight['observedAt']) or end<start:raise ValueError('window')
    created=receipt.get('created')
    if not isinstance(created,list) or not 1<=len(created)<=7:raise ValueError('created count')
    if not isinstance(current,list) or len(current)!=len(created):raise ValueError('current count')
    current_by_name={item['name']:item for item in current}
    if len(current_by_name)!=len(current):raise ValueError('duplicate current')
    if not isinstance(run_services,list) or len(run_services)!=len(created):raise ValueError('Run count')
    run_by_name={item['name']:item for item in run_services}
    if len(run_by_name)!=len(run_services):raise ValueError('duplicate Run')
    seen=set();commands=[]
    for item in created:
        short=item.get('shortName');full=function_name(short)
        if short in seen:raise ValueError('duplicate receipt')
        seen.add(short)
        live=current_by_name.get(full)
        if not live or item.get('name')!=full:
            raise ValueError('identity')
        if live.get('createTime')!=item.get('createTime') or not start<=timestamp(item.get('createTime'))<=end:
            raise ValueError('creation window')
        if not item.get('updateTime') or live.get('updateTime')!=item['updateTime']:
            raise ValueError('function update')
        build=live.get('buildConfig',{}).get('build')
        if not build or build!=item.get('build'):raise ValueError('build identity')
        worker=live.get('buildConfig',{}).get('serviceAccount')
        if worker not in {f'projects/{project}/serviceAccounts/{BUILD_WORKER}' for project in (PROJECT,'353920863212')} or item.get('buildServiceAccount')!=BUILD_WORKER:
            raise ValueError('build worker')
        run_name=live.get('serviceConfig',{}).get('service')
        allowed_run_names={f'projects/{project}/locations/{REGION}/services/{short.lower()}' for project in (PROJECT,'353920863212')}
        if run_name not in allowed_run_names or run_name!=item.get('runName'):raise ValueError('Run binding')
        run=run_by_name.get(run_name)
        if not run or not item.get('runUid') or run.get('uid')!=item['runUid']:raise ValueError('Run identity')
        if run.get('createTime')!=item.get('runCreateTime') or not start<=timestamp(item.get('runCreateTime'))<=end:
            raise ValueError('Run creation')
        if not item.get('runGeneration') or str(run.get('generation'))!=str(item['runGeneration']):raise ValueError('Run generation')
        if live.get('serviceConfig',{}).get('serviceAccountEmail')!=RUNTIME:
            raise ValueError('runtime')
        if live.get('serviceConfig',{}).get('environmentVariables',{}).get('PAL_EMPLOYEE_LINK_ACTIVATION_MODE')!='disabled':
            raise ValueError('activation')
        source=live.get('buildConfig',{}).get('source')
        if not source or source!=item.get('source'):raise ValueError('source binding')
        commands.append([GCLOUD,'functions','delete',short,'--gen2','--region='+REGION,'--project='+PROJECT,'--quiet'])
    # A Functions deletion manages its backing Run resource. Do not independently
    # delete similarly named Run services. Reconcile any orphan separately.
    return commands

if __name__=='__main__':
    raise SystemExit('Planning library only; no deployment or deletion is executed.')
