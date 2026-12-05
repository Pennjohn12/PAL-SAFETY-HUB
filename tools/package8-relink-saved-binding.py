"""Saved-evidence-only recheck/next-target hash preparation. No API/credentials.

Not executed by local preparation. A separate exact approval is needed to
transfer this summary and contract and execute once in the existing Cloud Shell.
No new observation/freshness, build authority, data export or cleanup.
"""
import hashlib
import os
from pathlib import Path
import re
import stat
import types

PARENT=Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
SAVED=PARENT/'revoke-readback-3775214'
ROOT=PARENT/'relink-saved-binding-5ee98f1'
READER_PIN=(13717,'4f0c9e4f27e96f497cb8bfefe5fe3da8bde434d26c91a06776b58dbf9be957e8')
CONTRACT_PIN=(3095,'9211c8b41abd9b0280f1ec7aa5183a9e239f181d76fb450183ef6f2a37d3452a')

def require(ok):
    if not ok: raise ValueError('SAVED_BINDING_CHECK_FAILED')

def derive(c,items,candidate):
    contract,i,backend,session,snapshot,diag,known,successor,prepared,attempt,saved_op,payload,receipt=items
    result_raw=c.read(SAVED/'result.json'); obs_raw=c.read(SAVED/'observations.json',cap=12*c.CAP)
    snapshot_raw=c.read(SAVED/'snapshot.json',cap=12*c.CAP)
    result=c.parse(result_raw); observations=c.parse(obs_raw); final=c.parse(snapshot_raw)
    require(type(result) is dict and set(result)=={'status','historicalReason','checks','preservation','cli','http',
        'readOnly','rawOperationRetrieved','currentReadbackOnly','failureTimeObservations',
        'independentImageAttestationVerified','package8Complete','releaseReady','retryAllowed'})
    require(result['status']=='PROVIDER_AND_SELECTED_PRESERVATION_MATCH' and type(result['cli']) is int and result['cli']==18
        and type(result['http']) is int and result['http']==11)
    require(all(result[k] is True for k in ('readOnly','rawOperationRetrieved','currentReadbackOnly'))
        and all(result[k] is False for k in ('failureTimeObservations','independentImageAttestationVerified',
            'package8Complete','releaseReady','retryAllowed')))
    require(type(observations) is dict and set(observations)=={'observedAt','operation','values','failureTimeObservations','operationCarrierReconstructed'}
        and observations['failureTimeObservations'] is False and observations['operationCarrierReconstructed'] is False)
    op=observations['operation']; values=observations['values']; same=i.plan.corrected.init.same
    require(type(values) is dict and set(values)=={'after','run','policy','build','revision','managed_metadata'})
    require(same(i.operation(op,saved_op['name']),saved_op) and same(op,c.parse(c.read(SAVED/'metadata-01.json'))))
    for n,key in enumerate(('after','run','policy','build','revision','managed_metadata'),2):
        require(same(values[key],c.parse(c.read(SAVED/f'metadata-{n:02}.json'))))
    source=c.parse(c.read(SAVED/'metadata-10.json')); repeated=c.parse(c.read(SAVED/'metadata-11.json'))
    require(same(repeated,values['after']))
    checks=successor.verify(prepared=prepared,payload=payload,source_metadata=source,source_byte_receipt=receipt,
        completed_operation=op,started=attempt['started'],completed=observations['observedAt'],**values)
    preservation=i.verify_final(prepared,final,values['after'],payload,source)
    require(same(checks,result['checks']) and same(preservation,result['preservation']))
    selected=i.flow.context.function_record(values['after'],i.NEXT)[0]
    pin=i.flow.plan.digest(selected)
    require(pin==preservation['targetSelectedSha256'])
    bound={'schema':'P8_COMPLETED_REVOKE_READBACK_V1','target':'revokeEmployeeLinkV1',
        'selectedSha256':pin,'readbackResultSha256':hashlib.sha256(result_raw).hexdigest()}
    fourth=candidate.integration(bound)
    targets=[r for r in final['FUNCTIONS_INVENTORY'] if r.get('name')==fourth.identity()]
    require(len(targets)==1)
    plan=fourth.prepare(targets[0],final,payload,source)
    fourth.verify_before_patch(plan,targets[0],payload,source)
    output={'REVOKE_SELECTED':pin,'READBACK_RESULT':bound['readbackResultSha256'],
        'OBSERVATIONS':hashlib.sha256(obs_raw).hexdigest(),'SNAPSHOT':hashlib.sha256(snapshot_raw).hexdigest(),
        'RELINK_BEFORE':plan['request']['beforeSelectedSha256'],
        'RELINK_BODY':fourth.flow.plan.digest(plan['request']['body']),
        'RELINK_PROTECTED':fourth.flow.plan.digest(plan['protected'])}
    require(all(type(v) is str and re.fullmatch('[0-9a-f]{64}',v) for v in output.values()))
    return output

def checked(path,pin):
    require(path.resolve(strict=True)==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd); require(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid()
            and stat.S_IMODE(a.st_mode)==0o600 and a.st_size==pin[0])
        with os.fdopen(fd,'rb',closefd=False) as f: raw=f.read(pin[0]+1)
        b=os.fstat(fd)
        require((len(raw),hashlib.sha256(raw).hexdigest())==pin and all(getattr(a,k)==getattr(b,k)
            for k in ('st_dev','st_ino','st_uid','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
        return raw
    finally: os.close(fd)

def main():
    try:
        for p in (PARENT,SAVED,ROOT):
            s=p.lstat(); require(p.resolve(strict=True)==p and stat.S_ISDIR(s.st_mode)
                and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)
        require(Path(__file__)==ROOT/'summary.py')
        require({p.name for p in ROOT.iterdir()}=={'summary.py','relink-contract.py'})
        raw=checked(SAVED/'reader.py',READER_PIN)
        reader=types.ModuleType('verified_saved_reader'); reader.__file__=str(SAVED/'reader.py')
        exec(compile(raw,str(SAVED/'reader.py'),'exec'),reader.__dict__)
        c=reader.load_core(); items=reader.assets(c)
        raw=checked(ROOT/'relink-contract.py',CONTRACT_PIN)
        # Its pure dependency loaders must resolve the already pinned27-file
        # capsule, not an arbitrary adjacent file or a new installed package.
        candidate=c.definitions(raw,'saved_relink_contract',reader.CAPSULE/'tools/package8-relink-disabled-contract.py')
        result=derive(c,items,candidate)
        for label,value in result.items(): print('P8_RELINK_SAVED_'+label+'_SHA256='+value)
        print('P8_RELINK_SAVED_PREPARATION_PASS credentials=False api=0 build=False fresh=False')
        return 0
    except Exception:
        print('P8_RELINK_SAVED_PREPARATION_STOP credentials=False api=0 retry=False preserve=True')
        return 1

if __name__=='__main__': raise SystemExit(main())
