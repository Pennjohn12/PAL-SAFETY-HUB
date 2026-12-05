// Inactive injected contract. Import obtains no credential, starts no process,
// timer or request and writes no output. Only the approved future host may
// supply real ports; tests use synthetic commands and the actual collector.
import {collectP6StorageTargetMetadata} from './package6-storage-target-metadata.mjs';
const ACCOUNT='jvpanettiere@gmail.com';
const PROJECT='pal-safety-hub-staging';
export const P6_METADATA_SESSION_COMMANDS=Object.freeze({
  account:Object.freeze(['auth','list','--filter=status:ACTIVE','--format=value(account)']),
  project:Object.freeze(['config','get-value','project']),
  token:Object.freeze(['auth','print-access-token','--account='+ACCOUNT,'--configuration=NONE'])
});
const errors=new WeakMap();
const nativeAborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get;
function deny(code){const error=Error('P6_METADATA_WORKER_DENIED');errors.set(error,code);throw error;}
function own(object,key){const d=Object.getOwnPropertyDescriptor(object,key);if(!d||!Object.hasOwn(d,'value'))deny('INPUT');return d.value;}
function checkSignal(signal){
  if(!signal||typeof signal!=='object')deny('INPUT');
  let aborted;
  if(Object.getPrototypeOf(signal)===AbortSignal.prototype){
    if(Object.getOwnPropertyDescriptor(signal,'aborted'))deny('INPUT');
    aborted=nativeAborted.call(signal);
  }else{
    if(Object.getPrototypeOf(signal)!==Object.prototype||Reflect.ownKeys(signal).length!==1)deny('INPUT');
    aborted=own(signal,'aborted');
  }
  if(typeof aborted!=='boolean')deny('INPUT');if(aborted)deny('ABORTED');
}
function commandOutput(value){
  if(typeof value!=='string'||Buffer.byteLength(value,'utf8')>4096)deny('COMMAND_OUTPUT');
  // Only one terminal LF or CRLF is command framing. Do not normalize spaces,
  // multiple lines or arbitrary surrounding Unicode whitespace into identity.
  const result=value.endsWith('\r\n')?value.slice(0,-2):value.endsWith('\n')?value.slice(0,-1):value;
  if(!result||/[\r\n\0]/.test(result))deny('COMMAND_OUTPUT');return result;
}
export async function runP6StorageMetadataWorker(options){
  let phase='INPUT',token='';
  try{
    if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==3)deny('INPUT');
    const sessionCommand=own(options,'sessionCommand'),request=own(options,'request'),signal=own(options,'signal');
    if(typeof sessionCommand!=='function'||typeof request!=='function')deny('INPUT');checkSignal(signal);
    async function command(args){
      checkSignal(signal);const output=await sessionCommand(args);checkSignal(signal);return commandOutput(output);
    }
    phase='ACCOUNT';
    if(await command(P6_METADATA_SESSION_COMMANDS.account)!==ACCOUNT)deny('ACCOUNT_MISMATCH');
    checkSignal(signal);phase='PROJECT';
    if(await command(P6_METADATA_SESSION_COMMANDS.project)!==PROJECT)deny('PROJECT_MISMATCH');
    checkSignal(signal);phase='TOKEN';token=await command(P6_METADATA_SESSION_COMMANDS.token);
    checkSignal(signal);phase='COLLECT';
    const result=await collectP6StorageTargetMetadata({token,request,signal});
    checkSignal(signal);return result;
  }catch(error){
    // Never read a provider error's properties, getters, message or stderr.
    const code=errors.get(error)||'UNAVAILABLE';
    throw Object.assign(Error('P6_METADATA_WORKER_'+phase+'_'+code),{safeCode:code});
  }finally{
    // Drop our local reference only. JS strings/port closures/headers cannot
    // promise secret erasure. No token ever enters arguments, env or evidence.
    token='';
  }
}
// Bounded command execution, unchanged real account/project context, request
// deadlines/cancellation and process/descendant shutdown remain trusted-host
// duties. Hung ports intentionally stay pending for the parent supervisor;
// this contract adds no timer, retry, fallback, login or permission changes.
