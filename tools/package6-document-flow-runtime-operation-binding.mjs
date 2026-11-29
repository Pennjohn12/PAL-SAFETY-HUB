// Inactive composition for already-captured, single-attempt SDK write intent.
// No SDK import, observer installation, data/journal IO or cleanup on import.
import {types} from 'node:util';
import {withPayrollWitness} from '../tests/security-emulator/package6-payroll-commit-witness.mjs';

// The host installs the EXISTING reviewed witness once with journalPorts below,
// then attaches that witness. This is not native provenance or approval. Native
// add() allocates inside its call: its real allocated reference must be captured
// before dispatch by a separately reviewed host hook. Never guess/reallocate it.
// Retried transaction callbacks are likewise unsupported by this one-shot seam.
// One intake seed is separately witnessed/bound before JOURNEY operations here.
export function createDocumentFlowOperationBinding({ledger,journal}) {
  const methods=(value,names)=>Object.fromEntries(names.map(name=>{
    if(!value||types.isProxy(value))throw Error('P6_DOCUMENT_OPERATION_PORT_DENIED');
    const d=Object.getOwnPropertyDescriptor(value,name);
    if(!d||!Object.hasOwn(d,'value')||typeof d.value!=='function')throw Error('P6_DOCUMENT_OPERATION_PORT_DENIED');
    return [name,(...args)=>Reflect.apply(d.value,value,args)];
  }));
  const binding=methods(ledger,['begin','observe','fail','diagnostic']),persistent=methods(journal,['before','after']);
  let observer=null,attached=false,active=null,preparing=false,unsafe=false,closed=false,poisoned=false,completed=0;
  let lastScope=0,lastRequest=0,primary=null,closure=[];
  const deny=()=>Error('P6_DOCUMENT_OPERATION_DENIED');
  function poison(){if(poisoned)return;poisoned=true;try{binding.fail();}catch{}}
  function fail(phase){unsafe=true;primary??=phase;poison();throw deny();}
  function safe(){if(unsafe||closed)return fail('TERMINAL');}
  function exact(value,keys){
    if(!value||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail('SCHEMA');
    return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail('SCHEMA');return [key,d.value];}));
  }
  function array(input,max){
    if(types.isProxy(input)||!Array.isArray(input)||Object.getPrototypeOf(input)!==Array.prototype)return fail('SCHEMA');
    const n=Object.getOwnPropertyDescriptor(input,'length')?.value;
    if(!Number.isInteger(n)||n>max||Reflect.ownKeys(input).length!==n+1)return fail('SCHEMA');
    return Array.from({length:n},(_,i)=>{const d=Object.getOwnPropertyDescriptor(input,String(i));if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail('SCHEMA');return d.value;});
  }
  function field(value,key){
    if(!value||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))return fail('WITNESS_DIAGNOSTIC');
    const d=Object.getOwnPropertyDescriptor(value,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail('WITNESS_DIAGNOSTIC');return d.value;
  }
  function ledgerHealthy(){
    const state=binding.diagnostic();safe();
    if(field(state,'seeded')!==true||field(state,'unsafe')!==false||field(state,'closed')!==false
      ||field(state,'busy')!==false||field(state,'pending')!==0)return fail('LEDGER_LIFECYCLE');
  }
  const journalPorts=Object.freeze({
    before(input){
      safe();const operation=active;
      if(!operation||operation.phase!=='ACTION'||operation.empty||operation.before)return fail('JOURNAL_BEFORE_ORDER');
      const row=exact(input,['kind','paths','requestSha256']),paths=array(row.paths,3);
      if(row.kind!=='JOURNEY_WRITE'||paths.length!==operation.paths.length||paths.some((p,i)=>p!==operation.paths[i]))return fail('REQUEST_PATH_ASSOCIATION');
      operation.before=true; // consume before invoking the real journal port
      try{const token=persistent.before(input);safe();operation.journalToken=token;return token;}
      catch(error){unsafe=true;primary??='JOURNAL_BEFORE';poison();throw error;}
    },
    after(token,digest){
      safe();const operation=active;
      if(!operation||operation.phase!=='ACTION'||!operation.before||operation.after||token!==operation.journalToken)return fail('JOURNAL_AFTER_ORDER');
      operation.after=true; // never retry an uncertain observation
      try{const result=persistent.after(token,digest);safe();return result;}
      catch(error){unsafe=true;primary??='JOURNAL_AFTER';poison();throw error;}
    }
  });
  function attachWitness(witness){
    safe();if(attached||active)return fail('WITNESS_ATTACH_ORDER');attached=true;
    try{observer=Object.freeze(methods(witness,['begin','take','cancel','diagnostic']));safe();}
    catch(error){unsafe=true;primary??='WITNESS_ATTACH';poison();throw error;}
  }
  async function run(input){
    let operation,phase='PREPARE',ownsPreparation=false;
    try{
      safe();if(!attached||active||preparing)return fail('OPERATION_ORDER');
      preparing=true;ownsPreparation=true; // Acquire BEFORE any injected diagnostic call.
      ledgerHealthy();
      // Capture already-observed counters before begin() resets diagnostic to
      // IDLE. Null receipts alone cannot distinguish no dispatch from replay.
      const previous=observer.diagnostic();safe();
      if(field(previous,'unsafe')!==false||!['IDLE','RETURNED'].includes(field(previous,'phase')))return fail('WITNESS_PRESTATE');
      let priorScope=lastScope,priorRequest=lastRequest;
      if(field(previous,'phase')==='RETURNED'){
        const prior=exact(field(previous,'association'),['scope','request','requestWrites','transaction']);
        if(!Number.isSafeInteger(prior.scope)||prior.scope<1||!Number.isSafeInteger(prior.request)||prior.request<1)return fail('WITNESS_PRESTATE');
        priorScope=Math.max(priorScope,prior.scope);priorRequest=Math.max(priorRequest,prior.request);
      }
      const {kind,writes,action}=exact(input,['kind','writes','action']);
      if(!['JOURNEY','EMPTY_COMMIT'].includes(kind)||typeof action!=='function')return fail('SCHEMA');
      const rows=array(writes,3).map(row=>exact(row,['kind','path','value','merge']));
      if((kind==='EMPTY_COMMIT')!==!rows.length)return fail('EMPTY_INTENT');
      const paths=rows.map(row=>row.path);
      if(paths.some(p=>typeof p!=='string')||new Set(paths).size!==paths.length)return fail('PATHS');
      operation={empty:kind==='EMPTY_COMMIT',paths:Object.freeze(paths),phase:'PREPARE',before:false,after:false,journalToken:null,ledgerToken:null};
      active=operation;preparing=false;ownsPreparation=false;
      if(!operation.empty)operation.ledgerToken=binding.begin({kind:'JOURNEY',writes:rows});
      safe();phase='WITNESS';
      const settled=await withPayrollWitness(observer,async()=>{
        safe();operation.phase='ACTION';return action();
      },row=>{
        // Existing helper supplies sanitized code/frame, never retain raw error.
        if(row.phase==='CANCEL')closure.push('WITNESS_CANCEL');else primary??='WITNESS_'+row.phase;
      });
      safe();operation.phase='ASSOCIATE';phase='ASSOCIATE';
      const diagnostic=observer.diagnostic();safe();
      if(field(diagnostic,'phase')!=='RETURNED'||field(diagnostic,'sent')!==true||field(diagnostic,'resolved')!==true||field(diagnostic,'unsafe')!==false)return fail('WITNESS_ASSOCIATION');
      const association=exact(field(diagnostic,'association'),['scope','request','requestWrites','transaction']);
      if(!Number.isSafeInteger(association.scope)||association.scope<=priorScope
        ||!Number.isSafeInteger(association.request)||association.request<=priorRequest
        ||association.requestWrites!==paths.length||typeof association.transaction!=='boolean')return fail('WITNESS_ASSOCIATION');
      if(operation.empty){
        if(settled.receipt!==null||operation.before||operation.after)return fail('EMPTY_RECEIPT');
      }else{
        if(!operation.before||!operation.after)return fail('JOURNAL_ASSOCIATION');
        // The ledger independently validates the full descriptor-safe receipt.
        // Compare ordered paths before giving it the one operation token.
        const receipt=exact(settled.receipt,['commitTime','writes']);
        const received=array(receipt.writes,3).map(row=>exact(row,['path','updateTime','transforms']).path);
        if(received.length!==paths.length||received.some((p,i)=>p!==paths[i]))return fail('RECEIPT_PATH_ASSOCIATION');
        phase='LEDGER';operation.phase=phase;await binding.observe(operation.ledgerToken,settled.receipt);safe();
      }
      ledgerHealthy();safe();lastScope=association.scope;lastRequest=association.request;completed++;
      active=null;return settled.result; // preserve the original action result
    }catch(error){
      unsafe=true;primary??=phase;poison();
      // Primary native/action error is preserved even if witness cancellation
      // also failed. Diagnostics never contain its message, stack or payload.
      throw error;
    }finally{if(ownsPreparation)preparing=false;}
  }
  return Object.freeze({journalPorts,attachWitness,run,
    close(){if(closed)return;closed=true;if(active||preparing){closure.push('CLOSE_DURING_OPERATION');unsafe=true;poison();throw deny();}},
    diagnostic:()=>Object.freeze({attached,active:active!==null,preparing,phase:active?.phase??(preparing?'PREPARE':null),completed,unsafe,closed,primary,
      closure:Object.freeze([...closure]),lastScope,lastRequest,
      nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
      scope:'KNOWN_INTENT_SINGLE_ATTEMPT_ONLY',
      missing:Object.freeze(['NATIVE_AUTOALLOCATED_ADD_PREDISPATCH_REFERENCE','NATIVE_TRANSACTION_ATTEMPT_INTERCEPTION',
        'EXCLUSIVE_NATIVE_WITNESS_AND_JOURNAL_INSTALLATION','ISOLATED_BACKEND_OBJECTS_ACTORS_AND_CLOSURE'])})
  });
}
