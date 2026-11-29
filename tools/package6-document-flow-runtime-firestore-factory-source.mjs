// INACTIVE SOURCE ONLY. Owned-instance factory capture; never patches prototypes.
// Retained Firestore9.3.1 QuerySnapshot.docs caches actual DocumentSnapshots;
// DocumentSnapshot.ref returns its _ref. No .data(), extra RPC or converter call.
import {types} from 'node:util';
import {installDocumentFlowOwnedAddHook} from './package6-document-flow-runtime-add-hook-source.mjs';
import {installDocumentFlowOwnedUpdateHook} from './package6-document-flow-runtime-update-hook-source.mjs';
const leased=new WeakSet(),failed=new WeakSet(),then=Promise.prototype.then;
const denied=()=>Error('P6_DOCUMENT_FACTORY_DENIED');
const same=(a,b)=>!!a&&!!b&&['value','get','set','enumerable','configurable','writable'].every(k=>a[k]===b[k]);
function object(v){if(!v||!['object','function'].includes(typeof v)||types.isProxy(v))throw denied();return v;}
function own(v,k){object(v);const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
const collections=new Set(['newHireIntakes','sensitiveIntakeVaults','publicIntakeUploadAuthorizations','sensitiveVaultAuditState','sensitiveVaultAuditEvents','sensitiveDownloadApprovals','users','sensitiveFalsePositiveReviews']);
export const DOCUMENT_FACTORY_SOURCE_PINS=Object.freeze({
  query:'307cb474fa7ccb3132b58db4a38ec98143a051d0c6b29e4697f3713e0a934dc6',querySnapshot:'f755198e87b7ddf1e1b8a42573d9f5388907f7706e6f8beef52fd649260ca794',
  document:'849542343f02655368c532dc36e501a9a05822f0576edae179027f68396e018e',firestore:'eb766fec2be344206944fc5dd5014cceb358dd8d70b395f3fc7ce8c38c2e9096',
  queryUtil:'9069ed6501e36e76702dbf23dec065e607f3e2199e74e88576935aaca972b284',
  queryOptions:'7de81152fc011940b4e0cd45c945e4e42aee2e4fec4398260fc7e88ec6ac2c03',fieldFilter:'2f30d5648785819b5e42f893338726876c3709ea1eadacfb3b7046f23f16fcd1',
  path:'7e171c7afd810f1f2d271383f1fc1bc86f90d4db65c54860282adeda7db3d1cb',limitType:'b4fa680d9dc4d8dadea582ab8ffe3b7a1d81426da0df1b9e5715198081da166b'
});
export function installDocumentFlowFirestoreFactories({db,binding,contract}){
  object(db);object(binding);object(contract);if(leased.has(db)||failed.has(db))throw denied();
  const fp=own(contract,'firestorePrototype'),cp=own(contract,'collectionPrototype'),qp=own(contract,'queryPrototype'),rp=own(contract,'referencePrototype');
  const qsp=own(contract,'querySnapshotPrototype'),dsp=own(contract,'documentSnapshotPrototype'),qdsp=own(contract,'queryDocumentSnapshotPrototype');
  const qop=object(own(contract,'queryOptionsPrototype')),rpp=object(own(contract,'resourcePathPrototype')),
    qrpp=object(own(contract,'qualifiedResourcePathPrototype')),
    fpp=object(own(contract,'fieldPathPrototype')),ffp=object(own(contract,'fieldFilterPrototype'));
  const converter=own(contract,'defaultConverter'),sentinel=own(contract,'serverTimestamp');
  // Current P6 qualification is confined to this staging/default database.
  // Read native own data fields, not project/database getters or caller labels.
  // Retain exact descriptors: undefined is the native default-database form.
  const projectId=own(db,'_projectId'),rawDatabaseId=own(db,'_databaseId'),databaseId=rawDatabaseId===undefined?'(default)':rawDatabaseId;
  const scopeDescriptors=['_projectId','_databaseId'].map(key=>[key,Object.getOwnPropertyDescriptor(db,key)]);
  if(projectId!=='pal-safety-hub-staging'||databaseId!=='(default)'||qrpp===rpp||Object.getPrototypeOf(qrpp)!==rpp)throw denied();
  const pins=[];
  function pin(proto,key,kind='value'){object(proto);const d=Object.getOwnPropertyDescriptor(proto,key);if(!d||typeof d[kind]!=='function'||types.isProxy(d[kind]))throw denied();pins.push({proto,key,d});return d[kind];}
  const native={collection:pin(fp,'collection'),doc:pin(fp,'doc'),collectionDoc:pin(cp,'doc'),add:pin(cp,'add'),
    where:pin(qp,'where'),limit:pin(qp,'limit'),get:pin(qp,'get'),docs:pin(qsp,'docs','get'),ref:pin(dsp,'ref','get'),
    update:pin(rp,'update'),create:pin(rp,'create'),path:pin(rp,'path','get'),convert:pin(converter,'toFirestore')};
  if(Object.getPrototypeOf(db)!==fp||Object.getPrototypeOf(cp)!==qp||Object.getPrototypeOf(qdsp)!==dsp)throw denied();
  // Supplied prototype identities are a HOST qualification prerequisite, not
  // proof of native origin. This module records only references actually seen.
  const bindingRun=own(binding,'run'),bindingClose=own(binding,'close'),bindingDiagnostic=own(binding,'diagnostic');
  if([bindingRun,bindingClose,bindingDiagnostic].some(f=>typeof f!=='function'||types.isProxy(f)))throw denied();
  const refs=new WeakMap(),queries=new WeakMap(),patches=[],cores=[],instances=[],states=[];
  let unsafe=false,closed=false,poisoned=false,syncBusy=false,checking=false,pending=0,referenceCount=0,queryCount=0,adds=0,updates=0,primary=null;
  const closure=[];
  function poison(code){unsafe=true;failed.add(db);primary??=code;if(!poisoned){poisoned=true;try{Reflect.apply(bindingClose,binding,[]);}catch{closure.push('BINDING_CLOSE');}}}
  function fail(code){poison(code);throw denied();}
  function safe(){if(unsafe||closed||failed.has(db))fail('TERMINAL');}
  function invariants(){safe();
    if(Object.getPrototypeOf(db)!==fp||Object.getPrototypeOf(cp)!==qp||Object.getPrototypeOf(qdsp)!==dsp)fail('PROTOTYPE_CHAIN_DRIFT');
    if(Object.getPrototypeOf(qrpp)!==rpp||scopeDescriptors.some(([key,d])=>!same(Object.getOwnPropertyDescriptor(db,key),d)))fail('DATABASE_SCOPE_DRIFT');
    for(const {proto,key,d}of pins)if(!same(Object.getOwnPropertyDescriptor(proto,key),d))fail('PROTOTYPE_DRIFT');
    for(const p of patches)if(p.active&&!same(Object.getOwnPropertyDescriptor(p.target,p.key),p.descriptor))fail('SHADOW_DRIFT');
    for(const s of states)if(Object.getPrototypeOf(s.target)!==s.proto||Reflect.ownKeys(s.target).length!==s.entries.length||s.entries.some(([k,d])=>!same(Object.getOwnPropertyDescriptor(s.target,k),d)))fail('QUERY_SCOPE_DRIFT');
    for(const p of instances){
      if(Object.getPrototypeOf(p.target)!==p.proto||own(p.target,'_firestore')!==db)fail('INSTANCE_DRIFT');
      if(p.kind==='reference'){
        if(own(p.target,'_converter')!==converter||own(p.target,'_path')!==p.pathObject||Object.hasOwn(p.target,'path'))fail('REFERENCE_DRIFT');
      }else if(own(p.target,'_queryOptions')!==p.options||own(p.options,'converter')!==converter)fail('QUERY_DRIFT');
    }
    safe();
  }
  function intact(){
    safe();if(checking)fail('CHECK_REENTRY');checking=true;
    try{
      invariants();const d=Reflect.apply(bindingDiagnostic,binding,[]);
      // Diagnostics are injected code, not a harmless read. Revalidate every
      // previously captured descriptor/scope after that callback and before IO.
      invariants();if(own(d,'unsafe')!==false||own(d,'closed')!==false)fail('BINDING_TERMINAL');
    }catch(error){poison('CHECK');throw error;}finally{checking=false;}
  }
  function shadow(target,key,fn){object(target);if(Object.hasOwn(target,key)||!Object.isExtensible(target))fail('SHADOW_COLLISION');
    const descriptor={value:fn,enumerable:false,writable:false,configurable:true};Object.defineProperty(target,key,descriptor);
    const p={target,key,descriptor,active:true};patches.push(p);return p;
  }
  function remove(p){if(!p.active||!same(Object.getOwnPropertyDescriptor(p.target,p.key),p.descriptor))fail('HANDOFF_CONFLICT');
    if(!Reflect.deleteProperty(p.target,p.key))fail('HANDOFF_DELETE');p.active=false;}
  function reinstate(p){if(Object.hasOwn(p.target,p.key)){closure.push('HANDOFF_RESTORE_CONFLICT');poison('HANDOFF_RESTORE');return;}
    Object.defineProperty(p.target,p.key,p.descriptor);p.active=true;}
  function scalar(v){return v===null||typeof v==='boolean'||typeof v==='string'&&v.length<=2048||typeof v==='number'&&Number.isFinite(v);}
  function recordState(target,proto,keys){object(target);const actual=Reflect.ownKeys(target);
    if(Object.getPrototypeOf(target)!==proto||actual.length!==keys.length||keys.some(k=>!actual.includes(k)))fail('QUERY_SCOPE_SHAPE');
    const entries=keys.map(k=>{const d=Object.getOwnPropertyDescriptor(target,k);if(!d||!Object.hasOwn(d,'value'))fail('QUERY_SCOPE_ACCESSOR');return[k,d];});
    states.push({target,proto,entries});return target;
  }
  function dense(array,length){object(array);if(!Array.isArray(array)||own(array,'length')!==length)fail('QUERY_SCOPE_ARRAY');
    return recordState(array,Array.prototype,[...Array.from({length},(_,i)=>String(i)),'length']);
  }
  // Read exact own data descriptors, never execute options/filter/path getters,
  // serializers or clone a native class. These are provenance snapshots only.
  // Native class/method/provider attestation remains a separate host gate.
  function captureScope(query,name,expected){
    const options=recordState(own(query,'_queryOptions'),qop,['parentPath','collectionId','converter','allDescendants','filters','fieldOrders','startAt','endAt','limit','limitType','offset','projection','kindless','requireConsistency']);
    if(own(options,'collectionId')!==name||own(options,'converter')!==converter||own(options,'allDescendants')!==false||own(options,'kindless')!==false||own(options,'requireConsistency')!==true
      ||own(options,'limit')!==expected.limit||own(options,'limitType')!==(expected.limit===undefined?undefined:0)
      ||['startAt','endAt','offset','projection'].some(k=>own(options,k)!==undefined))fail('QUERY_SCOPE');
    const parent=recordState(own(options,'parentPath'),rpp,['segments']);dense(own(parent,'segments'),0);
    dense(own(options,'fieldOrders'),0);const filters=dense(own(options,'filters'),expected.filters.length);
    for(let i=0;i<expected.filters.length;i++){
      const filter=recordState(own(filters,String(i)),ffp,['serializer','field','op','value']),[field,value]=expected.filters[i];object(own(filter,'serializer'));
      if(own(filter,'op')!=='EQUAL'||!Object.is(own(filter,'value'),value))fail('QUERY_FILTER_SCOPE');
      const fieldPath=recordState(own(filter,'field'),fpp,['segments']),segments=dense(own(fieldPath,'segments'),1);
      if(own(segments,'0')!==field)fail('QUERY_FILTER_FIELD');
    }
  }
  function pathOf(ref){object(ref);if(Object.getPrototypeOf(ref)!==rp||own(ref,'_firestore')!==db||own(ref,'_converter')!==converter||Object.hasOwn(ref,'path'))fail('REFERENCE');
    const p=Reflect.apply(native.path,ref,[]);intact();if(typeof p!=='string'||!/^([A-Za-z0-9_-]+)\/[A-Za-z0-9_-]{1,180}$/.test(p)||!collections.has(p.split('/')[0]))fail('REFERENCE_PATH');return p;}
  function sync(action){if(syncBusy)fail('FACTORY_REENTRY');syncBusy=true;try{intact();const result=action();intact();return result;}catch(e){poison('FACTORY');throw e;}finally{syncBusy=false;}}
  const guardedBinding=Object.freeze({
    run(input){intact();const action=own(input,'action');return Reflect.apply(bindingRun,binding,[{kind:own(input,'kind'),writes:own(input,'writes'),action:()=>{intact();return Reflect.apply(action,undefined,[]);}}]);},
    close:()=>Reflect.apply(bindingClose,binding,[]),diagnostic:()=>Reflect.apply(bindingDiagnostic,binding,[])
  });
  const coreContract={collectionPrototype:cp,referencePrototype:rp,firestore:db,defaultConverter:converter,serverTimestamp:sentinel,
    add:native.add,doc:native.collectionDoc,create:native.create,update:native.update,pathGetter:native.path,identityToFirestore:native.convert};
  async function handoff({target,key,patch,other,install,args,onSuccess}){
    let core;pending++;
    try{
      intact();remove(patch);if(other)remove(other);
      core=install();cores.push(core);const result=await Reflect.apply(own(target,key),target,args);
      const d=core.diagnostic();if(d.unsafe||!d.restored||d.completed!==1)fail('CORE_UNCERTAIN');
      safe();reinstate(patch);if(other)reinstate(other);intact();return onSuccess(result);
    }catch(error){poison('CORE');throw error;}
    finally{
      // Do not overwrite a core's pending shadow or somebody else's descriptor.
      // Known pending core uncertainty remains installed and forbids further use.
      if(core&&core.diagnostic().active||core&&core.diagnostic().busy)closure.push('CORE_PENDING');
      else{if(!patch.active)reinstate(patch);if(other&&!other.active)reinstate(other);}
      pending--;
    }
  }
  function captureReference(ref,fromQuery=false){
    const p=pathOf(ref),pathObject=own(ref,'_path'),pathPrototype=fromQuery?qrpp:rpp;
    if(Object.getPrototypeOf(pathObject)!==pathPrototype)fail('REFERENCE_PATH_KIND');
    // Firestore.snapshot_ creates a QualifiedResourcePath for query results;
    // withConverter preserves it. Public doc/add factories remain unqualified.
    // Equal relative names from another project/database are never equivalent.
    const known=refs.get(ref);if(known){if(known!==p)fail('REFERENCE_MOVED');return ref;}
    recordState(pathObject,pathPrototype,fromQuery?['segments','projectId','databaseId']:['segments']);
    if(fromQuery&&(own(pathObject,'projectId')!==projectId||own(pathObject,'databaseId')!==databaseId))fail('REFERENCE_DATABASE_SCOPE');
    const segments=dense(own(pathObject,'segments'),2);
    if(own(segments,'0')+'/'+own(segments,'1')!==p)fail('REFERENCE_PATH_SCOPE');
    refs.set(ref,p);referenceCount++;
    instances.push({kind:'reference',target:ref,proto:rp,path:p,pathObject});
    // Direct create is allowed only inside the separate add core before this
    // reference escapes. Transactions use their own captured native methods.
    shadow(ref,'create',function(){return fail('DIRECT_CREATE_UNSUPPORTED');});
    for(const key of ['set','delete'])shadow(ref,key,function(){return fail('DIRECT_WRITE_UNSUPPORTED');});
    if(p.startsWith('sensitiveDownloadApprovals/')){
      let used=false,patch;
      patch=shadow(ref,'update',function(...args){
        intact();if(this!==ref||used||args.length!==1)fail('UPDATE_ORDER');used=true;
        return handoff({target:ref,key:'update',patch,args,install:()=>installDocumentFlowOwnedUpdateHook({reference:ref,binding:guardedBinding,contract:coreContract}),
          onSuccess:result=>{updates++;return result;}});
      });
    }else shadow(ref,'update',function(){return fail('DIRECT_UPDATE_UNSUPPORTED');});
    return ref;
  }
  function captureSnapshot(snapshot,name,limit){
    object(snapshot);if(Object.getPrototypeOf(snapshot)!==qsp||Object.hasOwn(snapshot,'docs'))fail('QUERY_SNAPSHOT');
    const docs=Reflect.apply(native.docs,snapshot,[]);intact();object(docs);
    if(!Array.isArray(docs)||Object.getPrototypeOf(docs)!==Array.prototype||docs.length>limit||Reflect.ownKeys(docs).length!==docs.length+1)fail('QUERY_DOCS');
    for(let i=0;i<docs.length;i++){
      const item=own(docs,String(i));object(item);const proto=Object.getPrototypeOf(item);
      if((proto!==qdsp&&proto!==dsp)||Object.hasOwn(item,'ref'))fail('DOCUMENT_SNAPSHOT');
      const ref=Reflect.apply(native.ref,item,[]);intact();if(!pathOf(ref).startsWith(name+'/'))fail('QUERY_RESULT_SCOPE');captureReference(ref,true);
    }
    return snapshot; // exact original QuerySnapshot, docs and ref objects
  }
  function captureQuery(query,name,depth=0,expected={filters:[],limit:undefined}){
    object(query);if(queries.has(query))fail('REUSED_QUERY');
    const proto=Object.getPrototypeOf(query);
    if(![cp,qp].includes(proto)||own(query,'_firestore')!==db||own(own(query,'_queryOptions'),'converter')!==converter||depth>5)fail('QUERY');
    captureScope(query,name,expected);
    queries.set(query,name);queryCount++;
    instances.push({kind:'query',target:query,proto,options:own(query,'_queryOptions')});
    shadow(query,'where',function(...args){return sync(()=>{
      if(this!==query||args.length!==3||!['state','intakeId','path','requesterUid'].includes(args[0])||args[1]!=='=='||!scalar(args[2])||depth>=4)fail('WHERE_SHAPE');
      return captureQuery(Reflect.apply(native.where,this,args),name,depth+1,{filters:[...expected.filters,[args[0],args[2]]],limit:expected.limit});
    });});
    shadow(query,'limit',function(...args){return sync(()=>{
      if(this!==query||args.length!==1||![1,25].includes(args[0]))fail('LIMIT_SHAPE');return captureQuery(Reflect.apply(native.limit,this,args),name,depth+1,{filters:expected.filters,limit:args[0]});
    });});
    shadow(query,'get',async function(...args){
      intact();if(this!==query||args.length||![1,25].includes(expected.limit)||!['sensitiveDownloadApprovals','sensitiveFalsePositiveReviews'].includes(name))fail('GET_SHAPE');pending++;
      try{const promise=Reflect.apply(native.get,this,[]);if(!types.isPromise(promise)||types.isProxy(promise)||Object.getPrototypeOf(promise)!==Promise.prototype||Object.hasOwn(promise,'constructor'))fail('QUERY_PROMISE');
        const result=await Reflect.apply(then,promise,[v=>v]);return sync(()=>captureSnapshot(result,name,expected.limit));
      }catch(error){poison('QUERY_GET');throw error;}finally{pending--;}
    });
    if(proto===cp){
      let docPatch,addPatch,used=false;
      docPatch=shadow(query,'doc',function(...args){return sync(()=>{
        if(this!==query||args.length>1||args.length===1&&(typeof args[0]!=='string'||!/^[A-Za-z0-9_-]{1,180}$/.test(args[0])))fail('DOC_SHAPE');
        return captureReference(Reflect.apply(native.collectionDoc,this,args));
      });});
      addPatch=shadow(query,'add',function(...args){
        intact();if(this!==query||used||name!=='sensitiveDownloadApprovals'||args.length!==1)fail('ADD_ORDER');used=true;
        return handoff({target:query,key:'add',patch:addPatch,other:docPatch,args,install:()=>installDocumentFlowOwnedAddHook({collection:query,binding:guardedBinding,contract:coreContract}),
          onSuccess:ref=>{adds++;return sync(()=>captureReference(ref));}});
      });
    }
    return query;
  }
  leased.add(db);
  try{
    shadow(db,'collection',function(...args){return sync(()=>{if(this!==db||args.length!==1||!collections.has(args[0]))fail('COLLECTION_SHAPE');return captureQuery(Reflect.apply(native.collection,this,args),args[0]);});});
    shadow(db,'doc',function(...args){return sync(()=>{if(this!==db||args.length!==1||typeof args[0]!=='string')fail('DOC_SHAPE');return captureReference(Reflect.apply(native.doc,this,args));});});
  }catch(error){poison('INSTALL');throw error;}
  return Object.freeze({
    resolveReference(ref){intact();const p=refs.get(ref);if(!p||pathOf(ref)!==p)fail('UNOBSERVED_REFERENCE');return Object.freeze({path:p,defaultConverter:true});},
    close(){if(closed)return;if(pending||syncBusy||checking){poison('CLOSE_PENDING');throw denied();}closed=true;},
    diagnostic:()=>Object.freeze({unsafe:unsafe||failed.has(db),closed,pending,referenceCount,queryCount,adds,updates,primary,closure:Object.freeze([...closure]),
      terminalGuardsRetained:true,referenceProvenanceOnly:true,nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
      missing:Object.freeze(['ATTESTED_NATIVE_CLASSES_METHODS_CACHE_AND_SINGLETONS','EXCLUSIVE_PROCESS_AND_TRANSPORT_CLOSURE','ISOLATED_BACKEND_DURABLE_OWNERSHIP'])})
  });
}
