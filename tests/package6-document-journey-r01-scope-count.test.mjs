// Offline source-fragment composition only. No SDK import, native IO, backend,
// root mutation or retry. Every integrity traversal is a counted mock leaf.
import fs from 'node:fs';import test from 'node:test';import assert from 'node:assert/strict';import {createHash} from 'node:crypto';
import {createDocumentJourneyBackendGuard} from '../tools/package6-document-journey-backend-guard.mjs';
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r01';
const pins=JSON.parse(fs.readFileSync(root+'/approved-plan.json','utf8')).files;
const repo=new URL('../',import.meta.url);
function read(name){const file=new URL('tools/'+name,repo),bytes=fs.readFileSync(file),pin=pins.find(p=>p.path.replaceAll('\\','/')===decodeURIComponent(file.pathname).replace(/^\/([A-Za-z]:)/,'$1'));assert.ok(pin);assert.equal(createHash('sha256').update(bytes).digest('hex'),pin.sha256);return bytes.toString('utf8');}
function generated(name){const manifest=JSON.parse(fs.readFileSync(root+'/generated-manifest.json','utf8'));const pin=manifest.files.find(p=>p.path.endsWith('/'+name));assert.ok(pin);const bytes=fs.readFileSync(pin.path);assert.equal(createHash('sha256').update(bytes).digest('hex'),pin.sha256);return bytes.toString('utf8');}
function fragment(source,start,end){const a=source.indexOf(start),b=source.indexOf(end,a+start.length);assert.ok(a>=0&&b>a);return source.slice(a,b).trim();}
function compile(source,name,context){return new Function('context',`with(context){${source};return ${name};}`)(context);}
const own=(o,k)=>Object.getOwnPropertyDescriptor(o,k).value,fail=code=>{throw Error(code);};
test('R01 exact synchronous controller health performs four separate source postflights',()=>{
 let walks=0;const log=[],scopeSource=fragment(generated('journey-native-client.mjs'),'  function scope(){','  async function prepare(){');
 const httpPorts={},providers={prepare(){},assertCurrent(){},ports(){walks++;log.push('source-postflight');return httpPorts;}};
 const env={GCLOUD_PROJECT:'pal-safety-hub-staging',GOOGLE_CLOUD_PROJECT:'pal-safety-hub-staging',FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',PAL_APPROVED_P6_UPLOAD_FLOW:'CONTROL_ROOM_ONE_RUN'};
 const nativeScope=compile(scopeSource,'scope',{unsafe:false,closed:false,now:()=>1000,startedAtMs:1000,assertScope:()=>true,fail,EXPECTED:env,env,ABSENT:[],own,methods:{},installed:true,providersReady:true,
  providers,prepareProviders:providers.prepare,assertProviders:providers.assertCurrent,readProviders:providers.ports,httpPorts,db:null,primary:null});
 const proto={},db=Object.create(proto),refProto={},snapProto={},getters={};
 for(const [p,k]of [[refProto,'path'],[snapProto,'exists'],[snapProto,'updateTime']]){getters[k]=()=>null;Object.defineProperty(p,k,{get:getters[k]});}
 const ownedScope=compile(fragment(read('package6-document-journey-native-owned.mjs'),' function scope(){',' function reference('),'scope',
  {unsafe:false,closed:false,now:()=>1000,startedAtMs:1000,assertScope:nativeScope,fail,db,proto,captures:[],refProto,snapProto,getters,own});
 const controllerContext={unsafe:false,closed:false,now:()=>1000,startedAtMs:1000,assertScope:ownedScope,fail,transport:null,host:null,ledger:null,journal:null,seedJournal:null,binding:null};
 const controller=read('package6-document-journey-native-controller.mjs');
 const controllerScope=compile(fragment(controller,' function scope(){',' function health(){'),'scope',controllerContext);
 controllerContext.scope=controllerScope;
 const grpcOptions={'grpc.enable_retries':0},settings={servicePath:'127.0.0.1',port:8095,ssl:false,preferRest:false,maxIdleChannels:0,credentials:{client_email:'synthetic-firestore-host@example.invalid'},grpcOptions};
 Object.assign(db,{_settings:settings,_projectId:'pal-safety-hub-staging',_databaseId:'(default)'});
 const backend=createDocumentJourneyBackendGuard({db,routeDependencies:{getFirestore(){nativeScope();return db;}},intakeId:'p6document-'+'a'.repeat(32),officeUid:'synthetic-office-1',adminUid:'synthetic-admin-2',employeeUid:'synthetic-employee-3'});
 const state=compile(fragment(generated('package6-document-journey-transport.generated.mjs'),'function state(){','function method('),'state',
  {unsafe:false,closed:false,fail,now:()=>1000,startedAtMs:1000,manifest:{notAfterMs:241000},assertScope:controllerScope,backendGuard:backend,backendCurrent:backend.assertCurrent,backendRequest:backend.assertRequest,own,db,settings,grpcOptions,names:[]});
 controllerContext.transport={assertCurrent(){state();return true;}};
 const health=compile(fragment(controller,' function health(){',' function encode('),'health',controllerContext);
 walks=0;log.length=0;health();assert.equal(walks,4);assert.equal(log.length,4);
 // The owned assertReady path adds its own scope before controller.assertReady.
 walks=0;ownedScope();health();assert.equal(walks,5);
 // Repeating the boundary after a microtask must perform all checks again;
 // this experiment intentionally introduces no cache/optimization.
 return Promise.resolve().then(()=>{walks=0;ownedScope();health();assert.equal(walks,5);});
});
