// Inactive qualification seam for an already-owned, failed ZERO-WRITE intake
// transaction. Does not classify a policy denial, authorize reuse, start IO or
// establish native provenance. The enclosing host must still attest all ports.
import {types} from 'node:util';
import {createHash} from 'node:crypto';
import {captureDocumentCommitRequest} from './package6-document-flow-runtime-witness-source.mjs';
import {TRANSACTION_SOURCE_PINS} from './package6-document-flow-runtime-transaction-hook-source.mjs';
import {DOCUMENT_FIRESTORE_ENTRY_SOURCE_PIN} from './package6-document-flow-runtime-firestore-entry-source.mjs';
const DATABASE='projects/pal-safety-hub-staging/databases/(default)';
const then=Promise.prototype.then,witnesses=new WeakMap(),failed=new WeakSet();
const denied=()=>Error('P6_INTAKE_ROLLBACK_DENIED');
function object(v){if(!v||!['object','function'].includes(typeof v)||types.isProxy(v))throw denied();return v;}
function own(v,k){const d=Object.getOwnPropertyDescriptor(object(v),k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
const same=(a,b)=>!!a&&!!b&&['value','get','set','writable','enumerable','configurable'].every(k=>a[k]===b[k]&&Object.hasOwn(a,k)===Object.hasOwn(b,k));
function promise(p){object(p);if(!types.isPromise(p)||Object.getPrototypeOf(p)!==Promise.prototype
  ||['constructor','then','catch','finally'].some(k=>Object.hasOwn(p,k)))throw denied();return p;}
export function reviewDocumentIntakeRollbackSources({transaction,index}){
  for(const [bytes,pin]of [[transaction,TRANSACTION_SOURCE_PINS.transaction],[index,DOCUMENT_FIRESTORE_ENTRY_SOURCE_PIN]])
    if(!Buffer.isBuffer(bytes)||createHash('sha256').update(bytes).digest('hex')!==pin)throw denied();
  const section=(bytes,start)=>{const text=bytes.toString('utf8').replaceAll('\r\n','\n'),a=text.indexOf(start),b=text.indexOf('    /**',a+start.length);
    if(a<0||a!==text.lastIndexOf(start)||b<0)throw denied();return text.slice(a,b);};
  return Object.freeze({rollbackSource:section(transaction,'    async rollback() {'),requestSource:section(index,'    request(methodName, request, requestTag, retryCodes) {'),
    nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
}

// Installed ONLY inside the derived existing immutable commit observer. Its
// request property remains nonconfigurable/nonwritable for the client lifetime.
export function createDocumentIntakeRollbackWitnessPort(db,original){
  object(db);if(typeof original!=='function'||types.isProxy(original)||witnesses.has(db)||failed.has(db))throw denied();
  const state={active:null,descriptor:null};witnesses.set(db,state);
  const fail=()=>{failed.add(db);throw denied();};
  function healthy(){if(failed.has(db)||!state.descriptor||!same(Object.getOwnPropertyDescriptor(db,'request'),state.descriptor))fail();}
  return Object.freeze({
    seal(){if(state.descriptor)fail();const d=Object.getOwnPropertyDescriptor(db,'request');
      if(!d||!Object.hasOwn(d,'value')||typeof d.value!=='function'||d.value===original||d.configurable||d.writable)fail();state.descriptor=d;},
    assertHealthy:healthy,
    diagnostic:()=>Object.freeze({unsafe:failed.has(db),active:state.active!==null,sealed:state.descriptor!==null}),
    request(receiver,args){healthy();if(receiver!==db||!state.active)fail();return state.active(args,()=>Reflect.apply(original,db,args));}
  });
}

export function createDocumentIntakeRollbackDrain({db,transaction,rollback}){
  object(db);object(transaction);object(rollback);
  const witness=witnesses.get(db);
  if(typeof rollback!=='function'||!witness?.descriptor||witness.active||failed.has(db))throw denied();
  const batch=own(transaction,'_writeBatch'),ops=own(batch,'_ops'),idPromise=promise(own(transaction,'_transactionIdPromise'));
  const tag=own(transaction,'_requestTag');
  if(typeof tag!=='string'||tag.length<1||tag.length>128)throw denied();
  let used=false,active=false,unsafe=false,closed=false,observerReleased=false,sent=false,settled=false;
  let primary=null,closure=[],id,expectedHash,observed=null;
  const poison=code=>{unsafe=true;failed.add(db);primary??=code;};
  const fail=code=>{poison(code);throw denied();};
  const safe=()=>{if(unsafe||closed||failed.has(db))fail('TERMINAL');};
  const digest=value=>captureDocumentCommitRequest({database:DATABASE,writes:[],transaction:value}).sha256;
  function pristine(){
    safe();if(own(transaction,'_firestore')!==db||own(transaction,'_writeBatch')!==batch||own(transaction,'_maxAttempts')!==1
      ||own(transaction,'_readOnlyReadTime')!==undefined||own(transaction,'_requestTag')!==tag||own(batch,'_firestore')!==db
      ||own(batch,'_ops')!==ops||own(batch,'_committed')!==false||types.isProxy(ops)||!Array.isArray(ops)
      ||Object.getPrototypeOf(ops)!==Array.prototype||Reflect.ownKeys(ops).length!==1||own(ops,'length')!==0)fail('NOT_ZERO_WRITE_OWNED');
  }
  function stable(){
    pristine();if(!same(Object.getOwnPropertyDescriptor(db,'request'),witness.descriptor)||witness.active!==request)fail('IMMUTABLE_WITNESS_DRIFT');
  }
  function request(args,dispatch){
    try{
      stable();if(!active||sent||args.length!==3||args[0]!=='rollback'||args[2]!==tag)fail('REQUEST_ASSOCIATION');
      const row=object(args[1]);if(Object.getPrototypeOf(row)!==Object.prototype||Reflect.ownKeys(row).length!==2
        ||own(row,'database')!==DATABASE||own(row,'transaction')!==id||digest(id)!==expectedHash)fail('REQUEST_ASSOCIATION');
      if(own(transaction,'_transactionIdPromise')!==undefined||own(transaction,'_prevTransactionId')!==id)fail('NATIVE_ROLLBACK_STATE');
      sent=true;const result=promise(dispatch());
      // Observe the actual returned request promise with builtin then; do not
      // replace it or trust the SDK rollback wrapper's earlier completion.
      observed=Reflect.apply(then,result,[()=>{settled=true;return true;},()=>{settled=true;poison('ROLLBACK_REJECTED');return false;}]);
      stable();if(digest(id)!==expectedHash)fail('TRANSACTION_DRIFT');return result;
    }catch(error){poison('REQUEST');throw error;}
  }
  pristine();if(own(transaction,'_prevTransactionId')!==undefined)fail('PRIOR_TRANSACTION');
  witness.active=request;
  return Object.freeze({
    async run(){
      try{
        safe();if(used||active)fail('RUN_ORDER');used=true;active=true;pristine();
        if(own(transaction,'_transactionIdPromise')!==idPromise)fail('TRANSACTION_PROMISE_DRIFT');
        id=await Reflect.apply(then,idPromise,[v=>v]);pristine();expectedHash=digest(id);
        if(own(transaction,'_transactionIdPromise')!==idPromise||own(transaction,'_prevTransactionId')!==undefined)fail('TRANSACTION_PROMISE_DRIFT');
        stable();
        const result=await Reflect.apply(then,promise(Reflect.apply(rollback,transaction,[])),[v=>v]);
        stable();if(result!==undefined||!sent||!observed)fail('MISSING_ROLLBACK_REQUEST');
        if(await observed!==true)fail('ROLLBACK_REJECTED');
        stable();if(!settled||digest(id)!==expectedHash||own(transaction,'_prevTransactionId')!==id
          ||own(transaction,'_transactionIdPromise')!==undefined)fail('ROLLBACK_SETTLEMENT');
        return undefined;
      }catch(error){poison('ROLLBACK');throw error;}
      finally{active=false;if(unsafe)failed.add(db);}
    },
    close(){if(closed)return;if(active){poison('CLOSE_PENDING');throw denied();}closed=true;
      if(witness.active!==request){closure.push('OBSERVER_RELEASE_CONFLICT');poison('RELEASE');}
      else{witness.active=null;observerReleased=true;}if(unsafe||failed.has(db))throw denied();},
    diagnostic:()=>Object.freeze({used,active,unsafe:unsafe||failed.has(db),closed,sent,settled,observerReleased,terminalRequestGuardRetained:true,primary,closure:Object.freeze([...closure]),
      nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
      missing:Object.freeze(['ATTESTED_NATIVE_TRANSACTION_AND_REQUEST_METHODS','EXPECTED_POLICY_DENIAL_CLASSIFICATION_AND_ENTRY_INTEGRATION',
        'TRANSPORT_RETRY_CONTAINMENT_AND_SUPERVISOR_DEADLINE','NATIVE_ROLLBACK_AND_OWNED_SHUTDOWN_ACCEPTANCE'])})
  });
}
