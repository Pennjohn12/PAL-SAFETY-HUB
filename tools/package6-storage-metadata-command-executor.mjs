// INACTIVE native-compatible binding SOURCE. Inject Node's reviewed spawn only
// in a separately approved host. No native import/default spawn/entry/timer/IO.
// Fake-child tests do not qualify SDK/imports, credentials or OS closure.
import {P6_METADATA_SESSION_COMMANDS as C} from './package6-storage-metadata-worker-contract.mjs';
import {createP6StorageMetadataSessionEnvironment} from './package6-storage-metadata-session-environment.mjs';
const abortGetter=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get;
function fields(value,keys){
  if(!value||Object.getPrototypeOf(value)!==Object.prototype||Reflect.ownKeys(value).length!==keys.length)throw 0;
  return keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);if(!d||!Object.hasOwn(d,'value'))throw 0;return d.value;});
}
export function createP6StorageMetadataCommandExecutor(options){
  let spawn;
  try{[spawn]=fields(options,['spawn']);if(typeof spawn!=='function')throw 0;}
  catch{throw Error('P6_METADATA_EXECUTOR_INPUT');}
  let used=0,pending=false,failed=false;
  const sequence=[C.account,C.project,C.token];
  const execute=async function execute(spec){
    let owns=false;
    try{
      if(pending||failed)throw 0;pending=true;owns=true;
      const [executable,argv,cwd,env,signal,stdoutBytes,stderrBytes]=fields(spec,
        ['executable','argv','cwd','env','signal','stdoutBytes','stderrBytes']);
      if(executable!=='/usr/lib/google-cloud-sdk/bin/gcloud'||argv!==sequence[used]||used>=3||cwd!=='/home/jvpanettiere'||
        stdoutBytes!==4096||stderrBytes!==4096||Object.getPrototypeOf(signal)!==AbortSignal.prototype||
        Object.hasOwn(signal,'aborted')||abortGetter.call(signal))throw 0;
      const expected=createP6StorageMetadataSessionEnvironment();
      if(!env||Object.getPrototypeOf(env)!==null||Reflect.ownKeys(env).length!==Object.keys(expected).length)throw 0;
      for(const key of Object.keys(expected)){const d=Object.getOwnPropertyDescriptor(env,key);if(!d||!Object.hasOwn(d,'value')||d.value!==expected[key])throw 0;}
      // Rebuild, never merge or pass an externally mutable environment object.
      if(failed||abortGetter.call(signal))throw 0;
      const receipt=await new Promise((resolve,reject)=>{
        let child,ended=false,exited=false,exitCode,signalCode=null,bad=false;
        let chunks=[],count=0,stderrCount=0;
        const fault=()=>{failed=true;bad=true;chunks=[];};
        const finish=()=>{
          if(ended)return;ended=true;
          // close fires after child exit/error and stdio closure in Node. It is
          // not process-group absence; independent parent supervision remains.
          if(failed||bad||!exited||exitCode!==0||signalCode!==null||abortGetter.call(signal)){
            chunks=[];reject(Error('P6_METADATA_EXECUTOR_DENIED'));return;
          }
          const bytes=Buffer.concat(chunks);chunks=[];
          // UTF-8 replacement must not turn malformed command output into a
          // plausible account, project or token. Validate a round trip.
          const stdout=bytes.toString('utf8');
          if(!Buffer.from(stdout,'utf8').equals(bytes)){reject(Error('P6_METADATA_EXECUTOR_DENIED'));return;}
          resolve(Object.freeze({stdout,stderrBytes:stderrCount,exitCode,signalCode,closed:true}));
        };
        try{
          child=spawn(executable,argv,{cwd,env:expected,shell:false,detached:false,
            windowsHide:true,stdio:['ignore','pipe','pipe'],signal});
          // Ports must have native synchronous event-registration semantics.
          // No child PID, raw stderr or provider Error properties are read.
          child.on('error',fault);
          child.on('exit',(code,termination)=>{
            if(ended||exited){fault();return;}exited=true;exitCode=code;signalCode=termination;
          });
          child.stdout.on('data',chunk=>{
            if(ended||bad)return;
            // Node permits buffered stdout after exit and before close.
            if(!(chunk instanceof Uint8Array)||chunk.byteLength>stdoutBytes-count){fault();return;}
            if(chunk.byteLength===0)return; // bound retained chunk count by byte cap
            count+=chunk.byteLength;chunks.push(Buffer.from(chunk));
          });
          child.stdout.on('error',fault);
          child.stderr.on('data',chunk=>{
            if(ended)return;
            // Saturated count only, never retain stderr, even below its cap.
            if(!(chunk instanceof Uint8Array)){fault();return;}
            stderrCount=Math.min(stderrBytes+1,stderrCount+chunk.byteLength);fault();
          });
          child.stderr.on('error',fault);
          child.on('close',finish);
        }catch{
          // Registration/spawn failure may leave a child. Do not guess a PID,
          // signal it or claim closure. Parent owns the entire worker group.
          fault();reject(Error('P6_METADATA_EXECUTOR_DENIED'));
        }
      });
      if(failed||abortGetter.call(signal))throw 0;
      used++;return receipt;
    }catch{failed=true;throw Error('P6_METADATA_EXECUTOR_DENIED');}
    finally{if(owns)pending=false;}
  };
  return Object.freeze(Object.defineProperty(execute,'assertHealthy',{value:()=>{
    if(failed||pending||used!==3)throw Error('P6_METADATA_EXECUTOR_DENIED');
  }}));
}
// Parent's existing 45s deadline must include these non-detached descendants.
// There is no timer/retry/detached launch/signal-by-PID/credential persistence.
// Host must admit tool/SDK/runtime closure BEFORE supplying spawn; fingerprints
// alone are not admission. No active host or execution-ready manifest exists.
