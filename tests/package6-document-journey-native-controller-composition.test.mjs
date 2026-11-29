// Actual current-lock host/factory/witness/ledger/journals under the new owner.
// DB/read-stream/Auth/Storage/process ports remain models. In particular this
// old fixture bypasses requestStream; it CANNOT qualify native transport.
import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import path from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
import {buildDocumentJourneyNativeHostFactoriesSource} from '../tools/package6-document-journey-native-host-factories-source.mjs';
import {loadDocumentHost} from './helpers/package6-document-server-fixture.mjs';
import {runDocumentJourneyDirectHandlers,createDocumentJourneyModeledPorts} from '../tools/package6-document-journey-native-direct-runner.mjs';
const root=process.env.PAL_REPO_ROOT;assert.ok(root);
const built=buildDocumentJourneyNativeHostFactoriesSource(),urls=new Map();
function link(name){if(urls.has(name))return urls.get(name);const source=built.files[name].replace(/from '([^']+)'/g,(m,s)=>{if(s.startsWith('node:'))return m;const target=path.posix.normalize(path.posix.join('tools',s)),n=path.posix.basename(target);return `from '${target.startsWith('tools/')&&built.files[n]?link(n):pathToFileURL(path.join(root,target)).href}'`;});const url='data:text/javascript;base64,'+Buffer.from(source).toString('base64');urls.set(name,url);return url;}
const factoryUrl=link(built.manifest.factoryEntry);
const parent=new URL('./package6-document-lock-runtime-source.test.mjs',import.meta.url),text=fs.readFileSync(parent,'utf8');assert.equal(createHash('sha256').update(text).digest('hex'),'39b20da989e03e12b445b768069e695c99fbc544c7b8987f2a723f38e8ac5d10');
const prefix=text.slice(0,text.indexOf("test('same-version assembly")),start=text.indexOf('  // Reuse the existing fixture construction'),end=text.indexOf('  const x=await fixture()');assert.ok(start>0&&end>start);
let construction=prefix+'\nexport async function getSource(){\n'+text.slice(start,end).replace("const {fixture}=await import(","const {source:assembledSource}=await import(").replace("prefix+'\\nexport {fixture};'","prefix+'\\nexport {source};'")+'\nreturn assembledSource;\n}';
construction=construction.replaceAll(',import.meta.url);',','+JSON.stringify(parent.href)+');').replace(/from '([^']+)'/g,(m,s)=>s.startsWith('.')?`from '${new URL(s,parent).href}'`:m);
const {getSource}=await import('data:text/javascript;base64,'+Buffer.from(construction).toString('base64'));let source=await getSource();
function once(a,b){assert.equal(source.split(a).length,2,'unique '+a.slice(0,60));source=source.replace(a,()=>b);}
source=`import {createDocumentJourneyNativeController} from '${new URL('../tools/package6-document-journey-native-controller.mjs',import.meta.url).href}';\nimport {createDocumentJourneyNativeFactories} from '${factoryUrl}';\n`+source;
once('prepareDocumentFlowJourneyPlan(', 'createDocumentJourneyNativeFactories().preparePlan(');
once('    static fromMillis(ms){','    static fromProto(t){return new Timestamp(Number(t.seconds??0),t.nanos??0);}\n    static fromMillis(ms){');
once('const proto=t=>({seconds:String(t.seconds),nanos:t.nanoseconds});','const proto=t=>({seconds:String(t.seconds),...(t.nanoseconds?{nanos:t.nanoseconds}:{})});');
const journalStart=source.indexOf('  const journal=createDocumentFlowJourneyJournal('),journalEnd=source.indexOf('  let binding,ledger,entry;',journalStart);assert.ok(journalStart>0&&journalEnd>journalStart);source=source.slice(0,journalStart)+'  let journal;\n'+source.slice(journalEnd);
once('class WriteBatch{constructor(firestore){this._firestore=firestore;this._serializer=new Serializer(firestore);this._ops=[];this._committed=false;}}',`class WriteBatch{constructor(firestore){this._firestore=firestore;this._serializer=new Serializer(firestore);this._ops=[];this._committed=false;}
create(ref,value){this._ops.push({kind:'create',path:ref.path,value,merge:false});return this;}
async commit(){this._committed=true;return this._firestore.request('commit',requestFor(this._ops),'seed-native-shape',undefined);}}`);
once("constructor(){this.projectId=plan.project;this._projectId=plan.project;this._databaseId=undefined;}","constructor(){this.projectId=plan.project;this._projectId=plan.project;this._databaseId='(default)';this._settings={servicePath:'127.0.0.1',port:8095,ssl:false,preferRest:false,maxIdleChannels:0,credentials:{client_email:'synthetic-firestore-host@example.invalid'},grpcOptions:{'grpc.enable_retries':0}};}");
once('const assembly=prepareDocumentFlowFirestoreHost({db,modules,qualificationMaxAttempts:1});values=assembly.valueContract;','let assembly;');
const a=source.indexOf('  ledger=createLedger('),b=source.indexOf('  f.options.getFirestore=',a);assert.ok(a>0&&b>a);
source=source.slice(0,a)+`
  const nativeFactories=createDocumentJourneyNativeFactories(),seedLines=[];
  let factory,witness,controller;
  const modeledTransport={install(){},assertCurrent:()=>true,close(){},diagnostic:()=>({pending:0,openStreams:0,closed:true})};
  const factories={...nativeFactories,
    prepareHost(input){assembly=nativeFactories.prepareHost(input);values=assembly.valueContract;return {...assembly,install(p){const installed=assembly.install(p);factory=installed.factory;entry=installed.entry;return installed;}};},
    createLedger(input){ledger=nativeFactories.createLedger(input);return ledger;},
    createJournal(...args){journal=nativeFactories.createJournal(...args);return journal;},
    createBinding(input){binding=nativeFactories.createBinding(input);return binding;},
    installWitness(...args){witness=nativeFactories.installWitness(...args);return witness;},
    createTransport:()=>modeledTransport};
  const memoryIo=target=>({openSync:()=>7,writeSync(fd,bytes){target.push(bytes.toString());return bytes.length;},fsyncSync(){},closeSync(){}});
  const env={GCLOUD_PROJECT:plan.project,GOOGLE_CLOUD_PROJECT:plan.project,FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',PAL_APPROVED_P6_UPLOAD_FLOW:'CONTROL_ROOM_ONE_RUN'};
  f.options.getFirestore=()=>db;
  controller=createDocumentJourneyNativeController({plan,db,modules,factories,env,startedAtMs:Date.now()-1000,now:()=>Date.now(),assertScope:()=>true,
    seedData:{...intake,payrollIdUploadCount:0,w4Completed:false},seedIo:memoryIo(seedLines),journeyIo:memoryIo(lines),routeDependencies:f.options,
    officeUid:f.identity.uid,adminUid:'synthetic-admin-2',employeeUid:'synthetic-employee-3'});
  await controller.prepare();
`+source.slice(b);
once('  return {assembly,modules,classes:', '  return {controller,seedLines,assembly,modules,classes:');
once('f.options.getFirestore=()=>db;f.options.Timestamp=Timestamp;','f.options.Timestamp=Timestamp;');
const {createDocumentHookHostFixture:fixture}=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64')).catch(e=>{e.stack=e.stack?.replace(/data:text\/javascript;base64,[^\s)]+/g,'[generated]');throw e;});
test('new controller drives actual current-lock13stage host and canonical31write ledger with separate seed journal',async()=>{
 const x=await fixture().catch(error=>{error.stack=error.stack?.replace(/data:text\/javascript;base64,[^\s)]+/g,'[generated]');throw error;}),{f,plan}=x,purpose='Synthetic payroll identity review';let grant,pending,failure;
 const status=()=>f.routes.getSensitiveIntakeVaultV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,purpose}}),queue=()=>f.routes.listSensitiveVaultApprovalsV1({auth:f.adminAuth(),data:{purpose}}),request=()=>f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,path:grant.path,purpose}});
 try{
  const runtime={...x.controller,hostDependencies:()=>f.options,diagnostic:()=>({runtime:{canonical:x.controller.diagnostic()}})};
  const output=await runDocumentJourneyDirectHandlers({runtime,plan,fixture:f,assertScope:()=>true,loadDocumentHost});
  const r=output.result;assert.equal(output.stages.length,13);assert.equal(output.denials.length,3);assert.equal(r.applicationWrites,31);assert.equal(r.seedWrites,1);assert.equal(r.trackedPaths,13);assert.equal(r.auditPaths,8);assert.equal(r.nativeQualified,false);
  assert.equal(x.seedLines.length,3);assert.equal(JSON.parse(x.seedLines[1]).kind,'PLANNED_INTAKE_CREATE');assert.equal(x.journal.diagnostic().plannedWrites,31);assert.equal(f.objectEntries().length,2);assert.equal(f.counts().deleteAttempts,0);
 }catch(error){failure=error;console.error(x.controller.diagnostic(),x.ledger.diagnostic(),x.binding.diagnostic(),x.journal.diagnostic(),x.witness.diagnostic());}finally{try{x.controller.close();}catch(error){failure??=error;}}
 if(failure){failure.stack=failure.stack?.replace(/data:text\/javascript;base64,[^\s)]+/g,'[generated]');throw failure;}
 assert.equal(x.controller.diagnostic().closed,true);assert.equal(x.assembly.diagnostic().batchRestored,true);
});

test('direct model ports remap all three Auth identities without native writes',async()=>{const p=await createDocumentJourneyModeledPorts({intakeId:'p6document-'+'b'.repeat(32)});assert.equal(p.fixture.reviewerAuth().uid,p.officeUid);for(const uid of [p.officeUid,p.adminUid,p.employeeUid])assert.equal(p.fixture.users.get(uid).email,uid+'@example.invalid');assert.equal(p.routeDependencies,p.fixture.options);assert.equal(p.nativeQualified,false);});
