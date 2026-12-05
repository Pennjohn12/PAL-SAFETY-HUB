// INACTIVE. Pure controller: no SDK, credential, process, timer or IO at import.
// Native ports must be reviewed/pinned separately. A model PASS is not Linux
// process-group ownership or shutdown evidence. No retry/relaunch is provided.
export const P6_METADATA_SUPERVISOR_LIMITS=Object.freeze({
  workerMs:45000,drainMs:1000,termMs:1000,killMs:1000,pipeMs:1000,pollMs:25,
  stdoutBytes:16384,stderrBytes:4096,executionReady:false
});
const own=(v,k)=>{const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw 0;return d.value;};
const exact=(v,keys)=>{if(!v||Object.getPrototypeOf(v)!==Object.prototype||Reflect.ownKeys(v).length!==keys.length)throw 0;return keys.map(k=>own(v,k));};
export function validateP6MetadataWorkerResult(bytes){
  // Raw output is never evidence. Only the collector's bounded projection may
  // escape this decoder; unknown fields (including credential/error text) deny.
  const value=JSON.parse(bytes.toString('utf8'));
  exact(value,['project','projectNumber','metadataReads','buckets','incomplete','targetSelected','writeAuthorized','cleanupAuthorized','deadlineEnforced','cancellationBounded','independentClosureVerified','executionReady','scope']);
  if(value.project!=='pal-safety-hub-staging'||typeof value.projectNumber!=='string'||!/^\d{1,32}$/.test(value.projectNumber)||value.metadataReads!==2||
    !Array.isArray(value.buckets)||value.buckets.length>10||typeof value.incomplete!=='boolean'||
    ['targetSelected','writeAuthorized','cleanupAuthorized','deadlineEnforced','cancellationBounded','independentClosureVerified','executionReady'].some(k=>value[k]!==false)||
    value.scope!=='PROJECT_AND_BUCKET_METADATA_ONLY_NOT_CONTENTS_IAM_GRANTS_OR_WORKFLOW_ACCEPTANCE')throw 0;
  const seen=new Set();
  for(const row of value.buckets){
    if(!row||Object.getPrototypeOf(row)!==Object.prototype)throw 0;
    const allowed=['name','projectNumber','location','uniformBucketLevelAccess','publicAccessPrevention','versioningEnabled','defaultEventBasedHold','retentionPolicy'];
    if(Object.keys(row).some(k=>!allowed.includes(k))||typeof row.name!=='string'||row.name.length>222||
      !/^[a-z0-9][a-z0-9._-]+[a-z0-9]$/.test(row.name)||seen.has(row.name)||row.projectNumber!==value.projectNumber||
      typeof row.location!=='string'||row.location.length>64||!/^[A-Z0-9-]+$/.test(row.location))throw 0;
    seen.add(row.name);
    for(const k of ['uniformBucketLevelAccess','versioningEnabled','defaultEventBasedHold'])if(k in row&&typeof row[k]!=='boolean')throw 0;
    if('publicAccessPrevention'in row&&!['enforced','inherited','unspecified'].includes(row.publicAccessPrevention))throw 0;
    if('retentionPolicy'in row){const r=row.retentionPolicy;if(!r||Object.getPrototypeOf(r)!==Object.prototype||Object.keys(r).some(k=>!['retentionPeriod','isLocked'].includes(k))||typeof r.retentionPeriod!=='string'||!/^\d{1,32}$/.test(r.retentionPeriod)||('isLocked'in r&&typeof r.isLocked!=='boolean'))throw 0;}
  }
  for(const row of value.buckets){if(row.retentionPolicy)Object.freeze(row.retentionPolicy);Object.freeze(row);}
  Object.freeze(value.buckets);return Object.freeze(value);
}
export function superviseP6MetadataWorker(ports){
  // Ports are synchronous except event delivery; they must never log raw data.
  // watch installs callbacks before launch so a fast child cannot outrun them.
  return new Promise(resolve=>{
    const L=P6_METADATA_SUPERVISOR_LIMITS;let handle,timer,done=false,launching=false,reentry=false;
    let start,last,phase='RUN',phaseAt,primary=null,closure=null,exited=false,closed=false,exitCode;
    let out=[],outBytes=0,errBytes=0,projection=null,verifiedAbsent=false;
    const mark=code=>{primary??=code;};
    const finish=()=>{
      if(done)return;done=true;try{if(timer!==undefined)ports.cancel(timer);}catch{closure??='TIMER_CLOSURE';}
      try{ports.finalize(Object.freeze({primary,closure,processGroupAbsent:verifiedAbsent}));}catch{closure??='HOST_CLOSURE';}
      out=[];resolve(Object.freeze({status:primary||closure?'FAILED':'OBSERVED',primary,closure,
        result:primary||closure?null:projection,processGroupAbsent:verifiedAbsent,
        executionReady:false}));
    };
    const absent=()=>{try{verifiedAbsent=ports.groupAbsent(handle)===true;return verifiedAbsent;}catch{closure??='OWNERSHIP_OR_INSPECTION';return false;}};
    const signal=kind=>{try{if(ports.signalOwned(handle,kind)!==true)closure??='OWNERSHIP_OR_SIGNAL';}catch{closure??='OWNERSHIP_OR_SIGNAL';}};
    const dispose=()=>{try{ports.disposePipes(handle);}catch{closure??='PIPE_DISPOSAL';}};
    const pipesClosed=()=>{try{return ports.pipesClosed(handle)===true;}catch{closure??='PIPE_INSPECTION';return false;}};
    const emergency=()=>{if(handle){signal('SIGKILL');absent();dispose();}closure??='SUPERVISION_UNAVAILABLE';finish();};
    const closePhase=now=>{if(exited&&closed){finish();return;}phase='CLOSE';phaseAt=now;};
    const schedule=()=>{if(done)return;try{timer=ports.schedule(tick,L.pollMs);}catch{mark('SCHEDULER');emergency();}};
    function tick(){
      if(done)return;if(launching){reentry=true;return;}
      let now;try{now=ports.now();if(!Number.isFinite(now)||now<last)throw 0;last=now;}catch{mark('CLOCK');emergency();return;}
      if(!exited){try{ports.observeOwned(handle);}catch{mark('OWNERSHIP_OBSERVATION');}}
      if((phase==='RUN'||phase==='DRAIN')&&now-start>=L.workerMs)mark('WORKER_DEADLINE');
      if(phase==='RUN'){
        if(exited&&closed){
          if(exitCode!==0)mark('WORKER_EXIT');
          if(!primary){try{projection=validateP6MetadataWorkerResult(Buffer.concat(out));}catch{mark('WORKER_PROTOCOL');}}
          if(absent()){finish();return;}
          mark('RESIDUAL_GROUP');
        }
        if(exited&&!closed){phase='DRAIN';phaseAt=now;}
        if(primary){phase='TERM';phaseAt=now;signal('SIGTERM');}
      }else if(phase==='DRAIN'){
        if(primary){phase='TERM';phaseAt=now;signal('SIGTERM');schedule();return;}
        if(closed){phase='RUN';tick();return;}
        if(now-phaseAt>=L.drainMs){mark('STREAM_DRAIN');phase='TERM';phaseAt=now;signal('SIGTERM');}
      }else if(phase==='TERM'){
        if(absent()){closePhase(now);if(!done)schedule();return;}
        if(now-phaseAt>=L.termMs){phase='KILL';phaseAt=now;signal('SIGKILL');}
      }else if(phase==='KILL'){
        if(absent()){closePhase(now);if(!done)schedule();return;}
        if(now-phaseAt>=L.killMs){closure??='GROUP_EXIT_UNVERIFIED';phase='CLOSE';phaseAt=now;}
      }else if(phase==='CLOSE'){
        if(exited&&closed){finish();return;}
        if(now-phaseAt>=L.pipeMs){dispose();phase='PIPE_CLOSE';phaseAt=now;}
      }else if(phase==='PIPE_CLOSE'){
        if(pipesClosed()&&exited){finish();return;}
        if(now-phaseAt>=L.pipeMs){closure??='PIPE_EXIT_UNVERIFIED';finish();return;}
      }
      schedule();
    }
    const events=Object.freeze({
      owned(value){if(done)return;if(handle&&handle!==value){mark('LAUNCH_IDENTITY');return;}handle=value;},
      stdout(chunk){if(done)return;if(closed){mark('LATE_OUTPUT');return;}try{if(!(chunk instanceof Uint8Array))throw 0;outBytes+=chunk.byteLength;if(outBytes>L.stdoutBytes){mark('STDOUT_CAP');out=[];}else if(!primary)out.push(Buffer.from(chunk));}catch{mark('WORKER_PROTOCOL');}},
      stderr(chunk){if(done)return;try{if(!(chunk instanceof Uint8Array))throw 0;errBytes+=chunk.byteLength;mark(errBytes>L.stderrBytes?'STDERR_CAP':'WORKER_STDERR');}catch{mark('WORKER_PROTOCOL');}},
      exit(code){if(done)return;if(exited){mark('DUPLICATE_EXIT');return;}exited=true;exitCode=code;},
      close(){if(!done)closed=true;},error(){if(!done)mark('WORKER_ERROR');}
    });
    try{
      if(ports.preflight()!==true)throw 0;start=last=ports.now();if(!Number.isFinite(start))throw 0;
      launching=true;const launched=ports.launch(events);launching=false;
      if(handle&&handle!==launched)mark('LAUNCH_IDENTITY');else handle=launched;
      if(!handle)throw 0;if(reentry)mark('LAUNCH_REENTRY');schedule();
    }catch{launching=false;mark('PREFLIGHT_OR_LAUNCH');if(handle){phase='TERM';phaseAt=last;signal('SIGTERM');schedule();}else finish();}
  });
}
