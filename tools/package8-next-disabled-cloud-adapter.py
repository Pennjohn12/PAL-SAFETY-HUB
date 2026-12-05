"""Concrete bounded IO for the reviewed pure sequence; no main/credential use.

Caller must supply hash-verified private modules, archive, source-byte receipt,
create-new evidence directory and exact action-time approval/cost decision.
This module is only locally tested, not yet a runnable transfer proposal.
"""
import copy
from datetime import datetime, timezone
import http.client
import os
from pathlib import Path
import re
import ssl
import time
from urllib.parse import quote

PROJECT='pal-safety-hub-staging'
ACCOUNT='jvpanettiere@gmail.com'
GCLOUD='/usr/lib/google-cloud-sdk/bin/gcloud'
CAP=2097152
MAX_COMMANDS=32
MAX_HTTP=56
ROOT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
EVIDENCE=ROOT/'next-disabled-approve-5e40012-v2'
ARCHIVE=ROOT/'readonly-managed-source-bytes-6dcf5a2-source.zip'
ARCHIVE_PIN=(154004,'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6')


def require(ok):
    if not ok: raise ValueError('NEXT_ADAPTER_CHECK_FAILED')


class Adapter:
    def __init__(self,base,flow,upload,transport,decision):
        self.base,self.flow,self.upload,self.transport=base,flow,upload,transport
        self.i=flow.integration; self.p=self.i.flow.plan; self.historical=self.i.flow
        self.decision=copy.deepcopy(decision)
        self.claimed=False; self.token=None; self.cli=0; self.http=0; self.patch_attempts=0
        self.target_reads=0; self.source_reads=0; self.snapshots=0; self.polls=0
        self.queue=[]; self.before=None; self.patch_sent=False; self.operation_name=None
        self.collected=False; self.routes={}; self.started=time.monotonic()
        self.patch_dispatched=False
        self.last_route='LOCAL'; self.last_http_status=None

    def monotonic(self): return time.monotonic()
    def utc(self): return datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z')
    def sleep(self,seconds):
        require(seconds==15); self.budget(); time.sleep(seconds)
    def budget(self): require(0<=self.monotonic()-self.started<2400)

    def save(self,name,value):
        allowed={'attempt.claim','preflight.json','patch-attempt.json','receipt.json','failure.json'}
        allowed|={f'operation-{n:03d}.json' for n in range(41)}
        require(name in allowed); self.base.directory(ROOT); self.base.directory(EVIDENCE)
        raw=self.p.canonical(value)+b'\n'; require(len(raw)<=CAP)
        fd=os.open(EVIDENCE/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as stream:
            require(stream.write(raw)==len(raw)); stream.flush(); os.fsync(stream.fileno())

    def _command(self,args,cap=CAP):
        self.budget()
        require(self.claimed and self.queue and args==self.queue[0]
                and 0<cap<=CAP and self.cli<MAX_COMMANDS)
        self.queue.pop(0); self.cli+=1
        return self.transport.command([GCLOUD,*args],cap)

    def _read(self,args,fields=None):
        return self.upload.parse(self._command([*args,'--project='+PROJECT,'--account='+ACCOUNT,
            '--format='+('json('+fields+')' if fields else 'json')]))

    def claim(self,record):
        require(not self.claimed and self.i.plan.corrected.init.same(record,{'function':self.i.identity(),'attemptConsumed':True}))
        # The eventual reviewed bootstrap must bind this decision to the exact
        # human approval and fresh cost evidence. Merely importing grants none.
        require(type(self.decision) is dict and self.i.plan.corrected.init.same(self.decision,{
            'function':self.i.identity(),'sourceReuseApproved':True,'oneDisabledUpdateApproved':True,
            'costStopReviewed':True,'utcDate':self.utc()[:10],'automaticRetry':False}))
        self.base.directory(ROOT); self.base.directory(EVIDENCE)
        self.base.read_pinned(ARCHIVE,*ARCHIVE_PIN)
        self.save('attempt.claim',record); self.claimed=True
        self.queue=[['auth','list','--filter=status:ACTIVE','--format=value(account)','--project='+PROJECT],
            ['config','list','--project='+PROJECT,'--account='+ACCOUNT,'--format=json'],
            ['projects','describe',PROJECT,'--project='+PROJECT,'--account='+ACCOUNT,
             '--format=json(projectId,projectNumber,lifecycleState)'],
            ['auth','print-access-token','--account='+ACCOUNT,'--project='+PROJECT]]
        require(self._command(self.queue[0],256)==(ACCOUNT+'\n').encode())
        config=self._read(['config','list']); self.historical.context.require_standard_context(config)
        require(config.get('core',{}).get('account')==ACCOUNT and config.get('core',{}).get('project')==PROJECT)
        for section in ('storage','iam','functions','builds','run'):
            require(type(config.get(section,{})) is dict and not config.get(section,{}))
        project=self._read(['projects','describe',PROJECT],'projectId,projectNumber,lifecycleState')
        require(type(project) is dict and project.get('projectId')==PROJECT
                and str(project.get('projectNumber'))=='353920863212' and project.get('lifecycleState')=='ACTIVE')
        raw=self._command(self.queue[0],16384)
        require(type(raw) is bytes and re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,16382}\n',raw))
        self.token=raw[:-1].decode('ascii'); require(not self.queue and self.cli==4)

    def _route(self,label):
        function=('cloudfunctions.googleapis.com','/v2/'+self.i.identity())
        service='/v2/projects/'+PROJECT+'/locations/us-central1/services/'+self.i.NEXT.lower()
        bucket=self.i.plan.SOURCE['bucket']; source=self.i.plan.SOURCE
        routes={'target':function,'patch':(function[0],function[1]+'?updateMask='+quote(','.join(self.i.plan.corrected.init.MASK),safe='')),
            'run':('run.googleapis.com',service),
            'source':('storage.googleapis.com','/storage/v1/b/'+bucket+'/o/'+quote(source['object'],safe='')
                +'?generation='+source['generation']+'&fields=bucket,name,generation,size,md5Hash,contentType')}
        for key in ('upload','managed'):
            routes[key+'Iam']=('storage.googleapis.com','/storage/v1/b/'+self.historical.grants.TARGETS[key][0]
                              +'/iam?optionsRequestedPolicyVersion=3')
        if label=='poll':
            require(self.operation_name is not None)
            return function[0],'/v2/'+self.operation_name
        require(label in routes or label in self.routes)
        return routes[label] if label in routes else self.routes[label]

    def _exchange(self,label,body=None):
        self.budget(); require(self.claimed and self.token is not None and self.http<MAX_HTTP)
        host,path=self._route(label); method='PATCH' if label=='patch' else 'GET'
        require(label in {'target','patch','run','source','uploadIam','managedIam','poll','privatePolicy','build','revision','managedCopy'})
        self.last_route=label; self.last_http_status=None
        require(body is None if method=='GET' else type(body) is bytes and len(body)<=CAP)
        if method=='PATCH':
            require(self.patch_attempts==1 and self.patch_sent and not self.patch_dispatched
                    and self.target_reads==2 and self.source_reads==2 and self.snapshots==1)
            self.patch_dispatched=True
        self.http+=1
        connection=http.client.HTTPSConnection(host,timeout=30,context=ssl.create_default_context())
        try:
            connection.request(method,path,body,{'Authorization':'Bearer '+self.token,
                'Content-Type':'application/json','Accept-Encoding':'identity'})
            response=connection.getresponse()
            if type(response.status) is int and 100<=response.status<=599: self.last_http_status=response.status
            # Never read an error body, redirect, retry or emit backend text.
            require(type(response.status) is int and response.status==200
                    and response.getheader('Content-Encoding','identity')=='identity')
            raw=response.read(CAP+1); require(len(raw)<=CAP)
            return self.upload.parse(raw)
        finally: connection.close()

    def target_function(self):
        require(self.target_reads<3 and (self.target_reads==0 and self.snapshots==0
            or self.target_reads==1 and self.snapshots==1 and self.source_reads==1
            or self.target_reads==2 and self.patch_sent))
        self.target_reads+=1; value=self._exchange('target')
        require(type(value) is dict and value.get('name')==self.i.identity())
        if self.before is None: self.before=copy.deepcopy(value)
        return value

    def snapshot(self):
        require(not self.queue and self.snapshots<2 and (self.snapshots==0 and self.target_reads==1
                or self.snapshots==1 and self.collected))
        self.snapshots+=1
        queries={
            'projectPolicy':(['projects','get-iam-policy',PROJECT],None),
            'repositoryPolicy':(['artifacts','repositories','get-iam-policy','pal-p8-build-artifacts','--location=us-central1'],None),
            'builder':(['iam','service-accounts','describe',self.historical.grants.BUILDER],None),
            'runtime':(['iam','service-accounts','describe',self.p.init.contract.RUNTIME],None),
            'repository':(['artifacts','repositories','describe','pal-p8-build-artifacts','--location=us-central1'],None),
            'FUNCTIONS_INVENTORY':(['functions','list','--regions=us-central1,us-east1'],None),
            'RUN_CENTRAL':(['run','services','list','--platform=managed','--region=us-central1'],None),
            'RUN_EAST':(['run','services','list','--platform=managed','--region=us-east1'],None)}
        for key,email in (('builder',self.historical.grants.BUILDER),('runtime',self.p.init.contract.RUNTIME)):
            queries[key+'Keys']=(['iam','service-accounts','keys','list','--iam-account='+email,'--managed-by=user'],None)
            queries[key+'Policy']=(['iam','service-accounts','get-iam-policy',email],None)
        for key in ('upload','managed'):
            queries[key+'Bucket']=(['storage','buckets','describe','gs://'+self.historical.grants.TARGETS[key][0],'--raw'],self.historical.SOURCE_REVIEW.BUCKET_FIELDS)
        self.queue=[[*args,'--project='+PROJECT,'--account='+ACCOUNT,'--format='+('json('+fields+')' if fields else 'json')]
                    for args,fields in queries.values()]
        require(len(self.queue)==14)
        result={key:self._read(args,fields) for key,(args,fields) in queries.items()}
        for key in ('upload','managed'): result[key+'Policy']=self._exchange(key+'Iam')
        require(not self.queue and set(result)==self.i.SNAPSHOT_KEYS)
        return result

    def source_metadata(self):
        require(self.source_reads<3 and (self.source_reads==0 and self.snapshots==1 and self.target_reads==1
            or self.source_reads==1 and self.target_reads==2 and not self.patch_sent
            or self.source_reads==2 and self.snapshots==2 and self.collected))
        self.source_reads+=1; return self._exchange('source')

    def patch(self,body,mask):
        require(self.patch_attempts==0 and self.target_reads==2 and self.source_reads==2 and self.snapshots==1)
        payload=self.base.read_pinned(ARCHIVE,*ARCHIVE_PIN)
        expected=self.i.plan.prepare_request(self.i.NEXT,self.before,payload,dict(self.i.plan.SOURCE_METADATA))
        require(self.i.plan.corrected.init.same(body,expected['body']) and mask==expected['mask'])
        self.patch_attempts=1; self.patch_sent=True
        value=self._exchange('patch',self.p.canonical(body))
        self.operation_name=self.i.operation(value)['name']; return value

    def poll(self,name):
        require(self.patch_sent and name==self.operation_name and self.polls<40 and not self.collected)
        self.polls+=1; value=self._exchange('poll'); self.i.operation(value,self.operation_name); return value

    def collect(self,completed_operation):
        require(self.patch_sent and not self.collected)
        op=self.i.operation(completed_operation,self.operation_name)
        require(op['done'] and not op['failed'] and 'build' in op)
        after=self.target_function(); run=self._exchange('run')
        self.routes.update(self.i.readback_paths(after,run,completed_operation))
        policy=self._exchange('privatePolicy'); build=self._exchange('build'); revision=self._exchange('revision')
        provenance=after.get('buildConfig',{}).get('sourceProvenance')
        require(type(provenance) is dict and set(provenance)<={'resolvedStorageSource','fileHashes'}
                and type(provenance.get('resolvedStorageSource')) is dict)
        source=provenance['resolvedStorageSource']; require(set(source)=={'bucket','object','generation'})
        managed=None
        if not self.i.plan.corrected.init.same(source,dict(self.i.plan.SOURCE)):
            require(source.get('bucket')==self.i.plan.SOURCE['bucket'] and source.get('object')==self.i.NEXT+'/function-source.zip'
                    and type(source.get('generation')) is str and re.fullmatch('[1-9][0-9]{0,19}',source['generation']))
            self.routes['managedCopy']=('storage.googleapis.com','/storage/v1/b/'+source['bucket']+'/o/'+quote(source['object'],safe='')
                +'?generation='+source['generation']+'&fields=bucket,name,generation,size,md5Hash,contentType,timeCreated')
            managed=self._exchange('managedCopy')
        self.collected=True
        return {'after':after,'run':run,'policy':policy,'build':build,'revision':revision,'managed_metadata':managed}

    def clear_token(self): self.token=None
