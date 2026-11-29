// INACTIVE composition only. Explicit start and injected ports are required.
// No default process, credentials, fetch, stdout, file IO, timer or CLI entry.
import {runP6StorageMetadataWorker} from './package6-storage-metadata-worker-contract.mjs';
import {createP6StorageMetadataRequestPort} from './package6-storage-metadata-request-port.mjs';
import {validateP6MetadataWorkerResult,P6_METADATA_SUPERVISOR_LIMITS} from './package6-storage-metadata-supervisor.mjs';

const aborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get;
const nativeThen=Promise.prototype.then;
export function createP6StorageMetadataWorkerEntry(options){
  let sessionCommand,fetch,signal,write;
  try{
    if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==4)throw 0;
    [sessionCommand,fetch,signal,write]=['sessionCommand','fetch','signal','write'].map(key=>{
      const d=Object.getOwnPropertyDescriptor(options,key);if(!d||!Object.hasOwn(d,'value'))throw 0;return d.value;
    });
    if(typeof sessionCommand!=='function'||typeof fetch!=='function'||typeof write!=='function'||
      Object.getPrototypeOf(signal)!==AbortSignal.prototype||Object.hasOwn(signal,'aborted'))throw 0;
    aborted.call(signal);
  }catch{throw Error('P6_METADATA_ENTRY_INPUT');}
  let started=false,failed=false,owner=null,publicationAttempted=false;
  const deny=()=>{failed=true;throw Object.assign(Error('P6_METADATA_ENTRY_DENIED'),{publicationAttempted});};
  const current=run=>{if(failed||owner!==run||aborted.call(signal))deny();};
  return async function start(...args){
    // Acquire permanent single-use ownership before any injected callback.
    // A rejected nested start cannot reset or unlock the original invocation.
    if(started)return deny();started=true;const run={};owner=run;
    try{
      if(args.length)deny();current(run);
      const request=createP6StorageMetadataRequestPort({signal,fetch:async(...values)=>{
        current(run);const response=await fetch(...values);current(run);return response;
      }});
      const result=await runP6StorageMetadataWorker({signal,request,sessionCommand:async values=>{
        current(run);const output=await sessionCommand(values);current(run);return output;
      }});
      current(run);
      const bytes=Buffer.from(JSON.stringify(result)+'\n','utf8');
      if(bytes.byteLength>P6_METADATA_SUPERVISOR_LIMITS.stdoutBytes)deny();
      // Reuse the parent's exact protocol, including all false authority flags.
      validateP6MetadataWorkerResult(bytes);current(run);
      // Independent backing storage: the writer can reach bytes.buffer, which
      // may expose other slices of Node's small-Buffer pool.
      const expected=new Uint8Array(bytes),length=bytes.byteLength;
      publicationAttempted=true;
      // Synchronous exact-byte write contract, intended for future writeSync.
      // Short/throw/async results may mean partial output: never write again.
      const written=write(bytes);
      if(typeof written!=='number'){
        failed=true;
        // Reject without awaiting. Observe ordinary native Promise rejection
        // without inspecting arbitrary then/catch or raw error properties.
        // This cannot cancel an invalid asynchronous writer's external work.
        try{Reflect.apply(nativeThen,written,[undefined,()=>{}]);}catch{}
        deny();
      }
      current(run);
      if(written!==length)deny();
      // Bounded integer-index reads avoid writable methods/length accessors.
      for(let index=0;index<length;index++)if(bytes[index]!==expected[index])deny();
      current(run);
      return Object.freeze({status:'OUTPUT_WRITTEN',bytes:length,executionReady:false});
    }catch{return deny();}finally{owner=null;}
  };
}
// Successful injected write is not durability, actual stdout delivery, native
// runtime/credential qualification or metadata acceptance. Parent validation,
// exit/pipe/group closure and tool/source pins remain required. No retry exists.
