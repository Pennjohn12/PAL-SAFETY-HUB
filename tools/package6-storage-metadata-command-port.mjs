// INACTIVE injected command boundary. No process/SDK/credential/IO at import or
// construction. execute is a future reviewed native executor, NOT supplied here.
// This validates its model receipt; it cannot attest native bounds or shutdown.
import {P6_METADATA_SESSION_COMMANDS as C} from './package6-storage-metadata-worker-contract.mjs';
import {createP6StorageMetadataSessionEnvironment} from './package6-storage-metadata-session-environment.mjs';
const commands=Object.freeze([C.account,C.project,C.token]);
const aborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get;
function values(value,keys){
  if(!value||Object.getPrototypeOf(value)!==Object.prototype||Reflect.ownKeys(value).length!==keys.length)throw 0;
  return keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);if(!d||!Object.hasOwn(d,'value'))throw 0;return d.value;});
}
export function createP6StorageMetadataCommandPort(options){
  let execute,signal;
  try{
    [execute,signal]=values(options,['execute','signal']);
    if(typeof execute!=='function'||Object.getPrototypeOf(signal)!==AbortSignal.prototype||
      Object.getOwnPropertyDescriptor(signal,'aborted'))throw 0;
    aborted.call(signal);
  }catch{throw Error('P6_METADATA_COMMAND_INPUT');}
  let index=0,pending=false,failed=false;
  const check=()=>{if(failed||aborted.call(signal))throw 0;};
  return async function sessionCommand(...invocation){
    let owns=false,receipt;
    try{
      // Acquire before any provider/receipt inspection. A nested denial cannot
      // release the outer owner's lock or allow it to publish a late success.
      if(pending||failed)throw 0;pending=true;owns=true;check();
      if(invocation.length!==1||index>=commands.length||invocation[0]!==commands[index])throw 0;
      const spec=Object.freeze({
        executable:'/usr/lib/google-cloud-sdk/bin/gcloud',argv:commands[index],
        cwd:'/home/jvpanettiere',env:createP6StorageMetadataSessionEnvironment(),
        signal,stdoutBytes:4096,stderrBytes:4096
      });
      check();receipt=await execute(spec);check();
      const [stdout,stderrBytes,exitCode,signalCode,closed]=values(receipt,
        ['stdout','stderrBytes','exitCode','signalCode','closed']);
      if(typeof stdout!=='string'||Buffer.byteLength(stdout,'utf8')>4096||
        stderrBytes!==0||exitCode!==0||signalCode!==null||closed!==true)throw 0;
      check();index++;return stdout;
    }catch{
      failed=true;throw Error('P6_METADATA_COMMAND_DENIED');
    }finally{
      receipt=undefined;if(owns)pending=false;
      // Reference dropping is not secure erasure. No raw provider error,
      // stdout/token, stderr, receipt or environment is logged/persisted here.
    }
  };
}
// Future execute must actually enforce caps during capture, never forward raw
// stderr, replace env rather than merge it, use shell:false/no stdin/no retry,
// and keep descendants in the already supervised worker group. A closed:true
// model receipt is NOT independent OS closure, distribution/import admission,
// execution permission or cache/network side-effect qualification. Hung execute
// stays pending for the existing parent deadline; no new process framework.
