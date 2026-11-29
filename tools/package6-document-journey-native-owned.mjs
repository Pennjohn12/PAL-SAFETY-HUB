// Concrete actor -> canonical controller composition. No SDK loading/process or
// IO on import; qualified native exports and descriptor-owned IO are supplied by
// the outer isolated owner. These checks do not grant native execution authority.
import {types,isDeepStrictEqual} from 'node:util';
import {createDocumentJourneyActorLedger} from './package6-document-journey-actor-ledger.mjs';
import {installDocumentJourneyActorBinding} from './package6-document-journey-actor-binding.mjs';
import {createDocumentJourneyNativeController} from './package6-document-journey-native-controller.mjs';
const deny=()=>Error('P6_JOURNEY_NATIVE_OWNED_DENIED');
function own(v,k){if(!v||types.isProxy(v))throw deny();const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw deny();return d.value;}
const flags=Object.freeze({executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,processShutdownProven:false});
export function createDocumentJourneyOwnedRuntime(input){
 const {plan,db,modules,startedAtMs,now,assertScope,officeUid,adminUid,employeeUid,actorIo}=input;
 if(!db||types.isProxy(db)||typeof now!=='function'||typeof assertScope!=='function')throw deny();
 const proto=Object.getPrototypeOf(db),doc=own(proto,'doc'),batch=own(proto,'batch');
 const Ref=own(own(modules,'reference/document-reference.js'),'DocumentReference'),refProto=own(Ref,'prototype');
 const Snap=own(own(modules,'document.js'),'DocumentSnapshot'),snapProto=own(Snap,'prototype');
 const QuerySnap=own(own(modules,'document.js'),'QueryDocumentSnapshot'),querySnapProto=own(QuerySnap,'prototype');
 const Stamp=own(own(modules,'timestamp.js'),'Timestamp'),stampProto=own(Stamp,'prototype');
 const Batch=own(own(modules,'write-batch.js'),'WriteBatch'),batchProto=own(Batch,'prototype');
 const getters=Object.fromEntries([[refProto,'path'],[snapProto,'exists'],[snapProto,'updateTime']].map(([v,k])=>{const d=Object.getOwnPropertyDescriptor(v,k);if(!d||typeof d.get!=='function'||types.isProxy(d.get)||d.set)throw deny();return[k,d.get];}));
 const get=own(refProto,'get'),data=own(snapProto,'data'),create=own(batchProto,'create'),commit=own(batchProto,'commit'),writer=own(actorIo,'writer'),verifyActorIo=own(actorIo,'verifyClosed');
 if([doc,batch,get,data,create,commit,verifyActorIo].some(f=>typeof f!=='function'||types.isProxy(f)))throw deny();
 const captures=[[proto,'doc',doc],[proto,'batch',batch],[refProto,'get',get],[snapProto,'data',data],[batchProto,'create',create],[batchProto,'commit',commit]];
 let phase='PREPARED',unsafe=false,used=false,busy=false,closed=false,primary=null,actor,binding,canonical,actorReceipt,actorReads=0,actorReadPasses=0,baseline=null;const closure=[];
 const fail=code=>{unsafe=true;primary??=code;throw deny();};
 function scope(){
  const stamp=now();if(unsafe||closed||!Number.isSafeInteger(stamp)||stamp<startedAtMs||stamp>=startedAtMs+240000||assertScope()!==true||unsafe)fail('SCOPE');
  if(Object.getPrototypeOf(db)!==proto)fail('CLIENT_IDENTITY');
  for(const [v,k,fn]of captures)if(own(v,k)!==fn)fail('METHOD_DRIFT');
  for(const [v,k]of [[refProto,'path'],[snapProto,'exists'],[snapProto,'updateTime']])if(Object.getOwnPropertyDescriptor(v,k)?.get!==getters[k])fail('GETTER_DRIFT');
  return true;
 }
 function reference(path){scope();const ref=Reflect.apply(doc,db,[path]);if(types.isProxy(ref)||Object.getPrototypeOf(ref)!==refProto||own(ref,'_firestore')!==db||Reflect.apply(getters.path,ref,[])!==path)fail('REFERENCE');scope();return ref;}
 function stamp(value){if(!value||types.isProxy(value)||Object.getPrototypeOf(value)!==stampProto)fail('TIMESTAMP');const seconds=own(value,'_seconds'),nanos=own(value,'_nanoseconds');if(!Number.isSafeInteger(seconds)||seconds<0||!Number.isInteger(nanos)||nanos<0||nanos>999999999)fail('TIMESTAMP');return Object.freeze({seconds:String(seconds),...(nanos?{nanos}:{})});}
 async function readRows(paths){
  scope();if(!Array.isArray(paths)||paths.length!==3||++actorReadPasses>3)fail('ACTOR_READ_SCOPE');
  const expected=[officeUid,adminUid,employeeUid].map(uid=>'users/'+uid);if(!isDeepStrictEqual([...paths],expected))fail('ACTOR_READ_SCOPE');
  const rows=[];
  for(const path of expected){
   scope();const ref=reference(path),snap=await Reflect.apply(get,ref,[]);scope();actorReads++;
   if(!snap||types.isProxy(snap)||![snapProto,querySnapProto].includes(Object.getPrototypeOf(snap))||own(snap,'_ref')!==ref)fail('SNAPSHOT');
   if(['data','exists','updateTime','ref'].some(k=>Object.hasOwn(snap,k)))fail('SNAPSHOT_SHADOW');
   const exists=Reflect.apply(getters.exists,snap,[]);if(typeof exists!=='boolean')fail('SNAPSHOT_EXISTS');
   if(!exists){rows.push(Object.freeze({path,exists:false}));continue;}
   const observed=Reflect.apply(data,snap,[]);scope();
   if(!observed||types.isProxy(observed)||![Object.prototype,null].includes(Object.getPrototypeOf(observed)))fail('SNAPSHOT_CONTENT');
   const copied=Object.freeze(Object.fromEntries(Reflect.ownKeys(observed).map(k=>{const v=own(observed,k);if(typeof k!=='string'||!['string','boolean'].includes(typeof v))fail('SNAPSHOT_CONTENT');return[k,v];})));
   rows.push(Object.freeze({path,exists:true,data:copied,updateTime:stamp(Reflect.apply(getters.updateTime,snap,[]))}));
  }
  scope();return Object.freeze(rows);
 }
 async function prepare(){
  if(used||busy)fail('PREPARE_ORDER');used=true;busy=true;
  try{
   scope();phase='ACTOR_PREPARE';
   actor=createDocumentJourneyActorLedger({owner:plan.owner,officeUid,adminUid,employeeUid,startedAtMs,notAfterMs:startedAtMs+240000,
    readRows:async paths=>{const rows=await readRows(paths);if(rows.every(r=>r.exists))baseline=rows;return rows;},writer,assertScope:scope});
   binding=installDocumentJourneyActorBinding({db,ledger:actor,assertScope:scope});
   await actor.verifyAbsent();scope();phase='ACTOR_SEED';
   const write=Reflect.apply(batch,db,[]);
   if(!write||types.isProxy(write)||Object.getPrototypeOf(write)!==batchProto||own(write,'_firestore')!==db||own(write,'_committed')!==false
    ||!Array.isArray(own(write,'_ops'))||own(write,'_ops').length!==0||['create','commit'].some(k=>Object.hasOwn(write,k)))fail('BATCH_IDENTITY');
   for(const row of actor.rows){scope();if(Reflect.apply(create,write,[reference(row.path),row.data])!==write)fail('BATCH_CREATE');}
   scope();await Reflect.apply(commit,write,[]);scope();await actor.validate();scope();
   if(actorReads!==6||actorReadPasses!==2||!baseline)fail('ACTOR_COUNTS');
   binding.close();if(!binding.diagnostic().restored||binding.diagnostic().pending||binding.diagnostic().openStreams)fail('ACTOR_RESTORE');
   actor.close();actorReceipt=Reflect.apply(verifyActorIo,actorIo,[]);scope();
   if(actorReceipt.closed!==true||actorReceipt.exactReadback!==true||actorReceipt.lines!==3)fail('ACTOR_JOURNAL');
   phase='CANONICAL_PREPARE';canonical=createDocumentJourneyNativeController({...input,assertScope:scope});
   await canonical.prepare();scope();phase='READY';return Object.freeze({actorProfileCreates:3,intakeSeedWrites:1,...flags});
  }catch(error){unsafe=true;primary??='PREPARE';phase='FAILED';throw error;}finally{busy=false;}
 }
 async function validate(){if(busy||phase!=='READY')fail('VALIDATE_ORDER');busy=true;try{scope();
  // Final three actor reads run under canonical transport, not the already
  // closed six-read actor phase. No new actor writes or retry allowance.
  const observed=await readRows(actor.paths);scope();if(!isDeepStrictEqual(observed,baseline)||actorReads!==9)fail('ACTOR_FINAL_DRIFT');
  const result=await canonical.validate();scope();phase='VALIDATED';return Object.freeze({actorProfileCreates:3,actorReadStreams:9,actorJournal:actorReceipt,canonical:result,...flags});
 }catch(error){unsafe=true;primary??='VALIDATE';throw error;}finally{busy=false;}}
 function close(){if(closed)return;if(busy)fail('CLOSE_PENDING');
  for(const [name,c]of [['CANONICAL',canonical],['ACTOR_BINDING',binding],['ACTOR_LEDGER',actor]])if(c)try{c.close();}catch{unsafe=true;closure.push(name);}
  closed=true;phase='CLOSED';if(unsafe)throw deny();
 }
 return Object.freeze({prepare,validate,close,database(){scope();if(phase!=='READY')fail('READY');return canonical.database();},assertReady(){scope();if(phase!=='READY')fail('READY');return canonical.assertReady();},
  diagnostic:()=>Object.freeze({phase,used,busy,unsafe,closed,primary,actorReads,actorReadPasses,actor:actor?.diagnostic()??null,actorBinding:binding?.diagnostic()??null,
   canonical:canonical?.diagnostic()??null,transport:canonical?.diagnostic().transport??{pending:binding?.diagnostic().pending??0,openStreams:binding?.diagnostic().openStreams??0},closure:Object.freeze([...closure]),...flags})});
}
