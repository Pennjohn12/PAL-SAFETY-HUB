// Inert orchestration of the existing finite intake host/ledger/witness/journal.
// A separately approved owner must load the pinned generated factories and
// qualify backend, root, native IO and shutdown. Import starts nothing.
import {types} from 'node:util';
import {createDocumentServerClientIntakeFixture} from './package6-document-server-client-intake-fixture.mjs';
import {createDocumentIntakeRuntimeJournal} from './package6-document-intake-runtime-journal.mjs';
const denied=()=>Error('P6_INTAKE_RUNTIME_DENIED');
function own(v,k){if(!v||types.isProxy(v))throw denied();const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
function method(v,k){const f=own(v,k);if(typeof f!=='function'||types.isProxy(f))throw denied();return(...args)=>Reflect.apply(f,v,args);}
export function createDocumentIntakeRuntimeController({startedAtMs,db,modules,HttpsError,env,io,factories,assertScope,now,report=()=>{},startupOnly=false}){
  if(typeof startupOnly!=='boolean')throw denied();
  if(typeof assertScope!=='function'||typeof now!=='function')throw denied();
  const fixture=createDocumentServerClientIntakeFixture({startedAtMs}),manifest=fixture.manifest;
  const names=['prepareHost','createLedger','createBinding','createWriter','installWitness'];
  if(!factories||types.isProxy(factories)||Reflect.ownKeys(factories).length!==names.length)throw denied();
  const f=Object.fromEntries(names.map(name=>[name,method(factories,name)]));
  const Timestamp=own(own(modules,'timestamp.js'),'Timestamp'),FieldValue=own(own(modules,'field-value.js'),'FieldValue');
  const Batch=own(own(modules,'write-batch.js'),'WriteBatch'),batchPrototype=own(Batch,'prototype');
  const batchCreate=own(batchPrototype,'create'),batchCommit=own(batchPrototype,'commit'),fromProto=method(Timestamp,'fromProto');
  if([batchCreate,batchCommit].some(fn=>typeof fn!=='function'||types.isProxy(fn)))throw denied();
  let phase='PREPARED',unsafe=false,used=false,closed=false,busy=false,host,ledger,binding,journal,witness,primary=null,closure=[];
  const poison=code=>{unsafe=true;primary??=code;};
  const fail=code=>{poison(code);throw denied();};
  function scope(){
    if(unsafe||closed)fail('TERMINAL');const stamp=now();
    if(!Number.isSafeInteger(stamp)||stamp<startedAtMs||stamp>manifest.notAfterMs||assertScope()!==true)fail('SCOPE');
    if(unsafe||closed)fail('TERMINAL');
  }
  function healthy(){
    scope();for(const value of [host,ledger,binding,journal,witness])if(value){const state=value.diagnostic();if(state.unsafe||state.closed)fail('COMPONENT');}
  }
  async function prepare(){
    let ownsPending=false;
    try{
      scope();if(used||busy||phase!=='PREPARED')fail('PREPARE_ORDER');used=true;busy=true;ownsPending=true;phase='PREPARING';
      report('FACTORIES_PREPARE');host=f.prepareHost({db,modules,HttpsError,qualificationMaxAttempts:1});scope();
      const values=host.valueContract,serverTimestamp=method(FieldValue,'serverTimestamp')();
      if(values.isServerTimestamp(serverTimestamp)!==true)fail('SERVER_TIMESTAMP');
      ledger=f.createLedger({startedAtMs,db,Timestamp,serverTimestamp,isTimestamp:values.isTimestamp,readTimestamp:values.readTimestamp});
      report('JOURNAL_CREATE');const writer=f.createWriter({io});journal=createDocumentIntakeRuntimeJournal({startedAtMs,writer,startupOnly});scope();
      report('HOOKS_INSTALL');binding=f.createBinding({ledger,journal});
      witness=f.installWitness(db,{env,allowed:path=>manifest.seedPaths.includes(path),fromProto,journal:binding.journalPorts});
      binding.attachWitness(witness);host.install({binding});healthy();
      report('ABSENCE_READ');await ledger.verifyAbsent();healthy();report('ABSENCE_CONFIRMED');
      const rows=fixture.seedEntries(Timestamp).map(row=>Object.freeze({kind:'create',path:row.path,value:values.snapshotValue(row.data),merge:false}));
      report('SEED_COMMIT');await binding.run({kind:'INTAKE_SEED',writes:Object.freeze(rows),action:async()=>{
        healthy();const batch=db.batch();if(Object.getPrototypeOf(batch)!==batchPrototype||Object.hasOwn(batch,'create')||Object.hasOwn(batch,'commit')
          ||own(batchPrototype,'create')!==batchCreate||own(batchPrototype,'commit')!==batchCommit)fail('BATCH_IDENTITY');
        for(const row of rows){healthy();const ref=db.doc(row.path);if(Reflect.apply(batchCreate,batch,[ref,row.value])!==batch)fail('BATCH_CREATE_RETURN');}
        healthy();return Reflect.apply(batchCommit,batch,[]);
      }});healthy();
      if(ledger.diagnostic().seedWrites!==3||binding.diagnostic().completed!==1||journal.diagnostic().completed!==1)fail('SEED_ASSOCIATION');
      report('SEED_COMPLETE');phase='READY';return Object.freeze({seeded:3,nativeQualified:false,ownershipCredit:false});
    }catch(error){poison('PREPARE');phase='FAILED';throw error;}finally{if(ownsPending)busy=false;}
  }
  async function validate(){
    let ownsPending=false;
    try{
      healthy();if(busy||phase!=='READY')fail('VALIDATE_ORDER');busy=true;ownsPending=true;
      await ledger.validate();healthy();
      const l=ledger.diagnostic(),b=binding.diagnostic(),j=journal.diagnostic(),h=host.diagnostic();
      if(l.seedWrites!==3||l.applicationWrites!==1||l.trackedPaths!==3||l.pending!==0||b.completed!==2||j.completed!==2||j.pending
        ||h.claimedTransactions!==3||h.allocatedBatches!==4)fail('FINAL_COUNTS');
      phase='VALIDATED';return Object.freeze({seedWrites:3,applicationWrites:1,trackedPaths:3,commits:2,transactions:3,
        nativeQualified:false,ownershipCredit:false,cleanupReady:false});
    }catch(error){poison('VALIDATION');phase='FAILED';throw error;}finally{if(ownsPending)busy=false;}
  }
  function close(){
    if(closed)return;if(busy){poison('CLOSE_PENDING');throw denied();}closed=true;
    for(const [name,component,key]of [['HOST',host,'close'],['BINDING',binding,'close'],['LEDGER',ledger,'close'],['WITNESS',witness,'cancel'],['JOURNAL',journal,'close']])
      if(component)try{component[key]();}catch{closure.push(name);poison('CLOSURE');}
    phase='CLOSED';if(unsafe)throw Object.assign(denied(),{primary,closure:Object.freeze([...closure])});
  }
  return Object.freeze({prepare,validate,close,
    database(){healthy();if(phase!=='READY')fail('DATABASE_PHASE');return db;},
    assertReady(){healthy();if(phase!=='READY')fail('READY_PHASE');return true;},
    diagnostic:()=>Object.freeze({phase,unsafe,used,closed,busy,primary,closure:Object.freeze([...closure]),
      nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,processShutdownProven:false,
      missing:Object.freeze(['QUALIFIED_NATIVE_FACTORY_EXPORTS_AND_CALLABLE_HTTP_CLIENT_COMPOSITION','ISOLATED_BACKEND_AND_RETRY_CONTAINMENT',
        'NATIVE_DURABLE_ROOT_JOURNAL_AND_VERSION_BOUND_CLEANUP','OWNED_DATABASE_TRANSPORT_AND_PROCESS_SHUTDOWN'])})
  });
}
