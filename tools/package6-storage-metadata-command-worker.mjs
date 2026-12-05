// INACTIVE composition. No default native bindings, host entry or execution.
import {createP6StorageMetadataCommandExecutor} from './package6-storage-metadata-command-executor.mjs';
import {createP6StorageMetadataCommandPort} from './package6-storage-metadata-command-port.mjs';
import {createP6StorageMetadataWorkerEntry} from './package6-storage-metadata-worker-entry.mjs';
const nativeThen=Promise.prototype.then;
export function createP6StorageMetadataCommandWorker(options){
  let spawn,fetch,write,signal;
  try{
    if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==4)throw 0;
    [spawn,fetch,write,signal]=['spawn','fetch','write','signal'].map(key=>{
      const d=Object.getOwnPropertyDescriptor(options,key);if(!d||!Object.hasOwn(d,'value'))throw 0;return d.value;
    });
    if([spawn,fetch,write].some(value=>typeof value!=='function'))throw 0;
    const execute=createP6StorageMetadataCommandExecutor({spawn});
    const sessionCommand=createP6StorageMetadataCommandPort({execute,signal});
    return createP6StorageMetadataWorkerEntry({signal,sessionCommand,
      fetch:async(...args)=>{execute.assertHealthy();const result=await fetch(...args);execute.assertHealthy();return result;},
      write:bytes=>{
        execute.assertHealthy();const result=write(bytes);
        // Invalid async writers are still denied by the actual entry. Observe
        // native rejection here too if a late health fault prevents returning
        // their Promise to that entry's normal rejection observer.
        if(typeof result!=='number')try{Reflect.apply(nativeThen,result,[undefined,()=>{}]);}catch{}
        execute.assertHealthy();return result;
      }
    });
  }catch{throw Error('P6_METADATA_COMMAND_WORKER_INPUT');}
}
// Health checks reject faults retained after a command receipt at the next
// network/publication boundary. They cannot retract already published bytes or
// exclude errors after final completion. Native parent exit/group/pipe/final
// evidence remain mandatory. Synthetic ports cannot prove actual side effects.
