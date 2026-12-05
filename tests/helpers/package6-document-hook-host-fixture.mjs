// Actual application host + actual capture/witness/journal/ledger modules, with
// deliberately SYNTHETIC Firestore/Auth/Storage/scanner/public-factory ports.
// No SDK imports, native request, durable fsync, network or cleanup authority.
import assert from 'node:assert/strict';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {isDeepStrictEqual,types} from 'node:util';
const root=process.env.PAL_REPO_ROOT;assert.ok(root,'PAL_REPO_ROOT required');
const load=name=>import(pathToFileURL(path.join(root,name)));
const {createDocumentReviewFixture}=await load('tests/helpers/package6-document-review-fixture.mjs');
const {loadDocumentHost}=await load('tests/helpers/package6-document-server-fixture.mjs');
const {buildDocumentInitiationSource}=await load('tools/package6-document-initiation-source.mjs');
const {prepareDocumentFlowJourneyPlan,requireDocumentFlowJourneyPlan,exactDocumentFlowRecord}=await load('tools/package6-document-flow-runtime-plan.mjs');
const {planUploadFlowExpectedRecord}=await load('tools/package6-upload-flow-runtime-plan.mjs');
const {createDocumentFlowJourneyJournal}=await load('tools/package6-document-flow-runtime-journal.mjs');
const {buildDocumentFlowLedgerAdaptationSource}=await load('tools/package6-document-flow-runtime-ledger-adaptation.mjs');
const {createDocumentFlowOperationBinding}=await load('tools/package6-document-flow-runtime-operation-binding.mjs');
const {buildDocumentFlowWitnessSource,captureDocumentCommitRequest,captureDocumentCommitResponse,documentCommitJournalReturn}=await load('tools/package6-document-flow-runtime-witness-source.mjs');
const {installDocumentFlowOwnedAddHook}=await load('tools/package6-document-flow-runtime-add-hook-source.mjs');
const {installDocumentFlowOwnedUpdateHook}=await load('tools/package6-document-flow-runtime-update-hook-source.mjs');
const {createDocumentTransactionValueContract}=await load('tools/package6-document-flow-runtime-transaction-hook-source.mjs');
const {installDocumentFlowFirestoreEntry}=await load('tools/package6-document-flow-runtime-firestore-entry-source.mjs');
const ledgerSource=buildDocumentFlowLedgerAdaptationSource().source;
const createLedger=new Function('assert','isDeepStrictEqual','types','requireDocumentFlowJourneyPlan','exactDocumentFlowRecord','planUploadFlowExpectedRecord',
  ledgerSource.replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,'')+';return createDocumentFlowRuntimeLedger;')
  (assert,isDeepStrictEqual,types,requireDocumentFlowJourneyPlan,exactDocumentFlowRecord,planUploadFlowExpectedRecord);
const witnessSource=buildDocumentFlowWitnessSource().source;
const installWitness=new Function('assert','captureDocumentCommitRequest','captureDocumentCommitResponse','documentCommitJournalReturn',
  witnessSource.replace("import assert from 'node:assert/strict';",'').replace(/^export /gm,'')+';return installDocumentFlowCommitWitness;')
  (assert,captureDocumentCommitRequest,captureDocumentCommitResponse,documentCommitJournalReturn);

export async function createDocumentHookHostFixture({failConsumeAck=false,mutateConsumeReceipt=false}={}){
  const plan=prepareDocumentFlowJourneyPlan({owner:'p6document-'+'e'.repeat(32),sourceBucket:'synthetic-source-bucket',scanBucket:'synthetic-scan-bucket'});
  const f=createDocumentReviewFixture({intakeId:plan.intakeId}),OldStamp=f.options.Timestamp;
  class Timestamp{
    constructor(seconds,nanoseconds=0){this._seconds=seconds;this._nanoseconds=nanoseconds;}
    get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}
    toMillis(){return this._seconds*1000+this._nanoseconds/1000000;}toDate(){return new Date(this.toMillis());}
    static fromMillis(ms){const seconds=Math.floor(ms/1000);return new Timestamp(seconds,Math.round((ms-seconds*1000)*1000000));}
    static fromDate(date){return this.fromMillis(date.getTime());}
  }
  class ServerTimestamp{}class DeleteSentinel{}
  const SERVER=new ServerTimestamp(),DELETE=new DeleteSentinel();
  const values=createDocumentTransactionValueContract({Timestamp,serverTimestamp:SERVER,deleteSentinel:DELETE});
  const convert=value=>value instanceof OldStamp?Timestamp.fromMillis(value.toMillis()):Array.isArray(value)?value.map(convert):
    value&&typeof value==='object'?Object.fromEntries(Object.entries(value).map(([k,v])=>[k,convert(v)])):value;
  const records=f.rows;for(const [p,row]of records)records.set(p,convert(row));
  const intake=records.get(plan.intakePath);records.delete(plan.intakePath);records.delete(plan.vaultPath);
  const versions=new Map(),history=[],lines=[],events=[],addHooks=[],updateHooks=[],transactions=[];
  const references=new WeakMap(),txOwned=new WeakSet();let revision=1,approvalSequence=0,txSequence=0,rpcs=0,publicCalls=0,writeResultSequence=0;
  const converter={toFirestore:data=>data};
  const database='projects/pal-safety-hub-staging/databases/(default)',prefix=database+'/documents/';
  const proto=t=>({seconds:String(t.seconds),nanos:t.nanoseconds});
  const fromProto=t=>new Timestamp(Number(t.seconds??0),t.nanos??0);
  const epoch=Math.floor(Date.now()/1000),time=()=>new Timestamp(epoch,revision++);
  const encode=value=>{
    if(value instanceof Timestamp)return {timestampValue:proto(value)};
    if(value===null)return {nullValue:'NULL_VALUE'};if(typeof value==='string')return {stringValue:value};
    if(typeof value==='boolean')return {booleanValue:value};if(typeof value==='number')return Number.isSafeInteger(value)?{integerValue:value}:{doubleValue:value};
    if(Array.isArray(value))return {arrayValue:{values:value.map(encode)}};
    return {mapValue:{fields:Object.fromEntries(Object.entries(value).map(([k,v])=>[k,encode(v)]))}};
  };
  const decode=value=>{
    if('timestampValue'in value)return fromProto(value.timestampValue);if('nullValue'in value)return null;
    if('stringValue'in value)return value.stringValue;if('booleanValue'in value)return value.booleanValue;
    if('integerValue'in value)return Number(value.integerValue);if('doubleValue'in value)return value.doubleValue;
    if('arrayValue'in value)return (value.arrayValue.values??[]).map(decode);
    return Object.fromEntries(Object.entries(value.mapValue.fields??{}).map(([k,v])=>[k,decode(v)]));
  };
  function requestFor(changes,transaction){return {database,...(transaction?{transaction}:{}),writes:changes.map(({kind,path:p,value,merge})=>{
    const fields={},transforms=[];
    for(const [key,item]of Object.entries(value)){if(item===SERVER)transforms.push({fieldPath:key,setToServerValue:'REQUEST_TIME'});else if(item!==DELETE)fields[key]=encode(item);}
    return {update:{name:prefix+p,fields},...(kind==='create'?{currentDocument:{exists:false}}:kind==='update'?{currentDocument:{exists:true}}:{}),
      ...((kind==='update'||merge)?{updateMask:{fieldPaths:Object.keys(value).filter(k=>value[k]!==SERVER)}}:{}),...(transforms.length?{updateTransforms:transforms}:{})};
  })};}
  const journal=createDocumentFlowJourneyJournal(plan,{openSync:()=>7,writeSync(fd,bytes){assert.equal(fd,7);lines.push(bytes.toString());events.push('journal-write');return bytes.length;},fsyncSync(){events.push('journal-fsync');},closeSync(){}});
  let binding,ledger,entry;
  function snap(p){return {id:p.split('/').at(-1),ref:makeRef(p),exists:records.has(p),data:()=>records.get(p),updateTime:versions.get(p)};}
  class Ref{
    constructor(p){this._firestore=db;this._converter=converter;this._path={relativeName:p};references.set(this,p);}
    get path(){return this._path.relativeName;}get id(){return this.path.split('/').at(-1);}
    async get(){return snap(this.path);}
    create(data){const value=this._converter.toFirestore(data);return db.request('commit',requestFor([{kind:'create',path:this.path,value,merge:false}])).then(()=>Object.freeze({modelWriteResult:++writeResultSequence}));}
    update(data){return db.request('commit',requestFor([{kind:'update',path:this.path,value:data,merge:false}])).then(()=>Object.freeze({modelWriteResult:++writeResultSequence}));}
  }
  function makeRef(p){
    const ref=new Ref(p);
    if(binding&&p.startsWith('sensitiveDownloadApprovals/'))updateHooks.push(installDocumentFlowOwnedUpdateHook({reference:ref,binding,contract:{
      referencePrototype:Ref.prototype,firestore:db,defaultConverter:converter,serverTimestamp:SERVER,update:Ref.prototype.update,
      pathGetter:Object.getOwnPropertyDescriptor(Ref.prototype,'path').get,identityToFirestore:converter.toFirestore}}));
    return ref;
  }
  class Collection{
    constructor(name){this._name=name;this._firestore=db;this._queryOptions={converter};}
    doc(id){return makeRef(this._name+'/'+(id??(this._name==='sensitiveDownloadApprovals'?'approval-model-'+(++approvalSequence):'grant-source-01')));}
    add(data){this._queryOptions.converter.toFirestore(data);const ref=this.doc();return ref.create(data).then(()=>ref);}
  }
  function collection(name){
    const raw=new Collection(name);
    const query=(filters=[],maximum=25)=>({where(field,operator,value){assert.equal(operator,'==');return query([...filters,[field,value]],maximum);},limit:n=>query(filters,n),
      async get(){return {docs:[...records].filter(([p,row])=>p.startsWith(name+'/')&&filters.every(([k,v])=>row[k]===v)).slice(0,maximum).map(([p])=>snap(p))};}});
    // Explicit public-factory MODEL. It supplies an exclusive add instance only
    // when add is invoked; normal query/doc calls do not cross its allocation
    // guard. Actual native factory routing is NOT qualified by this facade.
    return {...query(),doc:id=>raw.doc(id),add(data){
      assert.equal(name,'sensitiveDownloadApprovals');addHooks.push(installDocumentFlowOwnedAddHook({collection:raw,binding,contract:{collectionPrototype:Collection.prototype,
        referencePrototype:Ref.prototype,firestore:db,defaultConverter:converter,add:Collection.prototype.add,doc:Collection.prototype.doc,
        create:Ref.prototype.create,pathGetter:Object.getOwnPropertyDescriptor(Ref.prototype,'path').get,identityToFirestore:converter.toFirestore}}));return raw.add(data);
    }};
  }
  class Tx{
    constructor(){this.pending=[];this.reads=0;this.id=++txSequence;this._writeBatch={};txOwned.add(this);}
    async get(ref){assert.equal(this.pending.length,0);this.reads++;return snap(ref.path);}
    create(ref,data){this.pending.push({kind:'create',path:ref.path,value:converter.toFirestore(data),merge:false});return this;}
    set(ref,data,options){this.pending.push({kind:'set',path:ref.path,value:converter.toFirestore(data),merge:options?.merge===true});return this;}
    update(ref,data){this.pending.push({kind:'update',path:ref.path,value:data,merge:false});return this;}
    delete(){throw Error('MODEL_DELETE_FORBIDDEN');}
    async commit(){if(!this.reads&&!this.pending.length)return;await db.request('commit',requestFor(this.pending,this.reads?Buffer.from([1,this.id]):undefined));}
    async rollback(){events.push('model-rollback');}
    async runTransactionOnce(callback){try{const result=await callback(this);await this.commit();return result;}catch(error){await this.rollback();throw error;}}
  }
  class Db{
    constructor(){this.projectId=plan.project;}
    doc(p){return makeRef(p);}collection(name){return collection(name);}
    runTransaction(callback,options){assert.equal(options.maxAttempts,1);publicCalls++;const tx=new Tx();transactions.push(tx);return tx.runTransactionOnce(callback);}
    async request(method,request){
      assert.equal(method,'commit');assert.equal(request.database,database);rpcs++;events.push('model-rpc');
      const stamp=time(),writeResults=[];
      for(const write of request.writes){
        const p=write.update.name.slice(prefix.length);if(write.currentDocument?.exists===false)assert.equal(records.has(p),false);
        if(write.currentDocument?.exists===true)assert.equal(records.has(p),true);
        const out=write.updateMask?{...(records.get(p)??{})}:{};
        for(const field of write.updateMask?.fieldPaths??[])if(!Object.hasOwn(write.update.fields,field))delete out[field];
        for(const [field,value]of Object.entries(write.update.fields))out[field]=decode(value);
        const transformResults=[];for(const t of write.updateTransforms??[]){out[t.fieldPath]=stamp;transformResults.push({timestampValue:proto(stamp)});}
        records.set(p,out);versions.set(p,stamp);writeResults.push({updateTime:proto(stamp),transformResults});
      }
      history.push(request.writes.map(write=>({path:write.update.name.slice(prefix.length),fields:Object.keys(write.update.fields)})));
      const consume=request.writes.some(write=>write.update.fields.state?.stringValue==='consumed');
      if(consume&&failConsumeAck)throw Error('P6_MODEL_CONSUME_ACK_LOST');
      return request.writes.length?{commitTime:proto(stamp),writeResults:consume&&mutateConsumeReceipt?[]:writeResults}:{writeResults:[]};
    }
  }
  const db=new Db();
  ledger=createLedger({plan,db,isServerTimestamp:values.isServerTimestamp,isDelete:values.isDelete,isTimestamp:values.isTimestamp,readTimestamp:values.readTimestamp,earliestMillis:Date.now()-10000});
  // Separate synthetic intake seed, not app writes/native seed proof. It is
  // established before the application witness is installed and counted apart.
  const seed=ledger.begin({kind:'INTAKE_SEED',writes:[{kind:'create',path:plan.intakePath,value:intake,merge:false}]});
  const seedResponse=await db.request('commit',requestFor([{kind:'create',path:plan.intakePath,value:intake,merge:false}]));
  await ledger.observe(seed,{commitTime:fromProto(seedResponse.commitTime),writes:[{path:plan.intakePath,updateTime:fromProto(seedResponse.writeResults[0].updateTime),transforms:[]}]});
  binding=createDocumentFlowOperationBinding({ledger,journal});
  const env={GCLOUD_PROJECT:plan.project,GOOGLE_CLOUD_PROJECT:plan.project,FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',PAL_APPROVED_P6_UPLOAD_FLOW:'CONTROL_ROOM_ONE_RUN'};
  const witness=installWitness(db,{env,allowed:p=>[plan.intakePath,plan.vaultPath,'sensitiveVaultAuditState/head'].includes(p)||/^(publicIntakeUploadAuthorizations|sensitiveDownloadApprovals|sensitiveVaultAuditEvents)\//.test(p),fromProto,journal:binding.journalPorts});
  binding.attachWitness(witness);
  const txMethods=Object.fromEntries(['create','set','update','delete','commit','rollback','runTransactionOnce'].map(k=>[k,Tx.prototype[k]]));
  entry=installDocumentFlowFirestoreEntry({db,qualificationMaxAttempts:1,contract:{firestorePrototype:Db.prototype,runTransaction:Db.prototype.runTransaction,
    optionsFor:tx=>({methods:txMethods,binding,valueContract:values,resolveReference:ref=>references.has(ref)?{path:references.get(ref),defaultConverter:true}:null,
      admit:actual=>actual===tx&&txOwned.has(actual)&&Object.getPrototypeOf(actual)===Tx.prototype})}});
  f.options.getFirestore=()=>db;f.options.Timestamp=Timestamp;f.options.FieldValue={serverTimestamp:()=>SERVER,delete:()=>DELETE};
  const built=buildDocumentInitiationSource();f.routes=loadDocumentHost(built)(f.options);
  const issue=()=>f.routes.createPublicIntakeUploadV2({data:{...f.request.data,folder:'payrollIdUploads',name:plan.file.name,type:plan.file.label,contentType:plan.file.contentType,size:plan.file.size}});
  const scan=async authorizationId=>{
    const grant=records.get('publicIntakeUploadAuthorizations/'+authorizationId);let reply;
    await f.routes.recordInitialScanResultV1({method:'POST',rawHeaders:['Authorization','Bearer c3ludGhldGlj.aGVhZGVy.c2lnbmF0dXJl'],body:{result:'clean',authorizationId,intakeId:plan.intakeId,
      folder:'payrollIdUploads',scanObjectPath:grant.scanObjectPath,scanObjectGeneration:grant.scanObjectGeneration,sha256:grant.objectIdentity.sha256,
      clamVersion:'synthetic only',scannedAt:new Date().toISOString(),originalIdentity:grant.objectIdentity}},
      {status:code=>({json:body=>{reply={code,body};return reply;}})});return reply;
  };
  return {f,plan,built,ledger,journal,binding,witness,entry,values,db,records,history,lines,events,addHooks,updateHooks,transactions,issue,scan,
    counters:()=>({rpcs,publicCalls}),scope:Object.freeze({modelOnly:true,nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,publicFactoryModelOnly:true}),
    close(){for(const hook of [...addHooks,...updateHooks])hook.close();entry.close();binding.close();ledger.close();journal.close();}};
}
