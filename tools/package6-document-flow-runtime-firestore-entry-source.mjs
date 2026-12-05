// Inactive fixture entry only. No SDK import, client creation, IO or installation
// on import. Preserve the original PUBLIC Firestore transaction entry; install
// capture only when its actual callback receives the allocated transaction.
import {types} from 'node:util';
import {createHash} from 'node:crypto';
import {createDocumentTransactionHook} from './package6-document-flow-runtime-transaction-hook-source.mjs';
export const DOCUMENT_FIRESTORE_ENTRY_SOURCE_PIN='eb766fec2be344206944fc5dd5014cceb358dd8d70b395f3fc7ce8c38c2e9096';
const leases=new WeakSet(),failed=new WeakSet(),then=Promise.prototype.then;
const deny=()=>Error('P6_DOCUMENT_FIRESTORE_ENTRY_DENIED');
function object(value){if(!value||!['object','function'].includes(typeof value)||types.isProxy(value))throw deny();return value;}
function own(value,key){object(value);const d=Object.getOwnPropertyDescriptor(value,key);if(!d||!Object.hasOwn(d,'value'))throw deny();return d.value;}
const same=(a,b)=>!!a&&!!b&&['value','get','set','writable','enumerable','configurable'].every(k=>a[k]===b[k]);
function ordinaryPromise(value){
  if(!value||types.isProxy(value)||!types.isPromise(value)||Object.getPrototypeOf(value)!==Promise.prototype||Object.hasOwn(value,'constructor'))throw deny();
  return value;
}
export function reviewDocumentFirestoreEntrySource(bytes){
  if(!Buffer.isBuffer(bytes)||createHash('sha256').update(bytes).digest('hex')!==DOCUMENT_FIRESTORE_ENTRY_SOURCE_PIN)throw deny();
  const text=bytes.toString('utf8').replace(/\r\n/g,'\n'),marker='    runTransaction(updateFunction, transactionOptions) {';
  const start=text.indexOf(marker),end=text.indexOf('    /**',start+marker.length);
  if(start<0||start!==text.lastIndexOf(marker)||end<0)throw deny();
  return Object.freeze({methodSource:text.slice(start,end),nativeQualified:false,executionReady:false});
}

// Qualification-only attempt cap is EXPLICIT. This does not change application
// source or qualify production SDK retry behavior. A future execution approval
// must name this cap. Unknown/read-only/precondition option shapes are denied.
export function installDocumentFlowFirestoreEntry({db,contract,qualificationMaxAttempts}){
  object(db);object(contract);
  if(qualificationMaxAttempts!==1||leases.has(db)||failed.has(db))throw deny();
  const proto=own(contract,'firestorePrototype'),original=own(contract,'runTransaction'),optionsFor=own(contract,'optionsFor');
  object(proto);const descriptor=Object.getOwnPropertyDescriptor(proto,'runTransaction');
  if(!descriptor||descriptor.value!==original||typeof original!=='function'||types.isProxy(original)||typeof optionsFor!=='function'||types.isProxy(optionsFor)
    ||Object.getPrototypeOf(db)!==proto||Object.hasOwn(db,'runTransaction')||!Object.isExtensible(db))throw deny();
  let active=null,unsafe=false,closed=false,restored=false,completed=0,primary=null,closure=[];
  function poison(code){unsafe=true;failed.add(db);primary??=code;if(active?.hook&&!active.hookClosed)closeHook(active);}
  function fail(code){poison(code);throw deny();}
  function safe(){if(unsafe||closed||failed.has(db))fail('TERMINAL');}
  function unchanged(){if(Object.getPrototypeOf(db)!==proto||!same(Object.getOwnPropertyDescriptor(proto,'runTransaction'),descriptor)
    ||!same(Object.getOwnPropertyDescriptor(db,'runTransaction'),shadow))fail('ENTRY_DRIFT');}
  function restore(){
    if(restored)return;
    if(!same(Object.getOwnPropertyDescriptor(db,'runTransaction'),shadow)){closure.push('RESTORE_CONFLICT');poison('RESTORE');return;}
    if(!Reflect.deleteProperty(db,'runTransaction')){closure.push('RESTORE_FAILED');poison('RESTORE');return;}
    restored=true;if(!unsafe)leases.delete(db);
  }
  function closeHook(op){
    if(!op.hook||op.hookClosed)return;op.hookClosed=true;
    try{op.hook.close();}catch{closure.push('HOOK_CLOSE');poison('HOOK_CLOSE');}
    const state=op.hook.diagnostic();
    if(state.unsafe||state.closure.length){poison('HOOK_UNCERTAIN');closure.push('HOOK_UNCERTAIN');}
  }
  async function run(callback,options){
    let op;
    try{
      safe();if(this!==db||active||typeof callback!=='function'||types.isProxy(callback))fail('ENTRY_ORDER');
      if(options!==undefined){
        object(options);if(Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==1||own(options,'maxAttempts')!==1)fail('OPTIONS');
      }
      op={hook:null,hookClosed:false,callbacks:0};active=op;unchanged();
      const result=Reflect.apply(original,db,[function(actualTx){
        safe();unchanged();if(active!==op||++op.callbacks!==1)fail('CALLBACK_ORDER');
        const supplied=Reflect.apply(optionsFor,contract,[actualTx]);safe();unchanged();
        object(supplied);
        // Do not allow the options port to substitute a different transaction.
        const config={transaction:actualTx},allowed=['methods','binding','resolveReference','snapshotValue','admit','valueContract'];
        for(const key of Reflect.ownKeys(supplied)){
          if(!allowed.includes(key))fail('HOOK_OPTIONS');
          const d=Object.getOwnPropertyDescriptor(supplied,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))fail('HOOK_OPTIONS');
          config[key]=d.value;
        }
        for(const key of ['methods','binding','resolveReference','admit'])if(!Object.hasOwn(config,key))fail('HOOK_OPTIONS');
        const binding=config.binding,bindingRun=own(binding,'run');
        if(typeof bindingRun!=='function'||types.isProxy(bindingRun))fail('BINDING');
        // Global database failure must be checked at dispatch as well as entry
        // settlement: an older restored observer can fail while this callback
        // is awaiting a read. Delegate exactly once to the existing controller.
        config.binding=Object.freeze({run(input){
          safe();unchanged();const action=own(input,'action');if(typeof action!=='function')fail('ACTION');
          return Reflect.apply(bindingRun,binding,[{kind:own(input,'kind'),writes:own(input,'writes'),action:()=>{
            safe();unchanged();return Reflect.apply(action,undefined,[]);
          }}]);
        }});
        op.hook=createDocumentTransactionHook(config);
        safe();unchanged();return op.hook.capture(callback,actualTx);
      },Object.freeze({maxAttempts:1})]);
      ordinaryPromise(result);
      const value=await Reflect.apply(then,result,[value=>value]);
      safe();unchanged();if(!op.hook||op.callbacks!==1)fail('MISSING_CALLBACK');
      const settled=op.hook.settle(value);closeHook(op);safe();unchanged();completed++;return settled;
    }catch(error){poison('TRANSACTION');throw error;}
    finally{if(op){closeHook(op);active=null;}}
  }
  const shadow={value:run,writable:false,enumerable:false,configurable:true};
  leases.add(db);
  try{Object.defineProperty(db,'runTransaction',shadow);}catch(error){poison('INSTALL');throw error;}
  return Object.freeze({
    close(){
      if(closed)return;
      if(active){poison('CLOSE_PENDING');throw deny();}
      if(failed.has(db))poison('PRIOR_GENERATION');closed=true;restore();if(unsafe)throw deny();
    },
    diagnostic:()=>Object.freeze({active:active!==null,unsafe:unsafe||failed.has(db),closed,restored,completed,primary,closure:Object.freeze([...closure]),
      qualificationMaxAttempts:1,productionRetryQualified:false,nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
      missing:Object.freeze(['NATIVE_PUBLIC_ENTRY_AND_TRANSACTION_PROVENANCE','EXCLUSIVE_NATIVE_METHOD_INSTALLATION','GAX_RETRY_AND_ROLLBACK_DRAIN',
        'ISOLATED_BACKEND_DURABLE_JOURNAL_AND_PROCESS_SHUTDOWN'])})
  });
}
