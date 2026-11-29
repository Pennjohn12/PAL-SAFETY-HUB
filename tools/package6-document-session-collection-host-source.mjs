// Generate ONLY. Never import the returned bootstrap during source preparation.
// No SDK loading, hooks, native process, timer, filesystem writes or network.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const hash=b=>createHash('sha256').update(b).digest('hex');
const ioName='package6-document-journey-native-source-io.mjs';
export function buildDocumentSessionCollectionHostSource(){
 const io=fs.readFileSync(new URL('./'+ioName,import.meta.url),'utf8');
 const entry='package6-document-session-collection-admission.generated.mjs';
 const source=`// INACTIVE admission export. No automatic main or SDK imports.
import process from 'node:process';
import Module from 'node:module';
import fs from 'node:fs';
import timers from 'node:timers';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {createDocumentJourneyNativeSourceIo} from './${ioName}';
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-session-collection-host-r01';
const node='C:/Users/JVPAN/AppData/Local/Packages/OpenAI.Codex_2p2nqsd0c76g0/LocalCache/Local/PAL-Security-Tools/node-v22.23.2/node-v22.23.2-win-x64/node.exe';
const nodeHash='0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4';
const admission=root+'/candidate/${entry}';
const entry=root+'/candidate/package6-document-session-collection-runner.generated.mjs';
const environmentKeys=['SystemRoot','WINDIR','TEMP','TMP','PATH','COMSPEC'];
const deny=()=>Error('P6_SESSION_COLLECTION_HOST_DENIED');
const isProxy=types.isProxy,resolvePath=path.win32.resolve,nativeHash=createHash,nativeFileUrl=fileURLToPath;
function object(v){if(!v||isProxy(v)||!['object','function'].includes(typeof v))throw deny();return v;}
function own(v,k){object(v);const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw deny();return d.value;}
function exact(v,keys){object(v);if(![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)throw deny();return Object.fromEntries(keys.map(k=>[k,own(v,k)]));}
const canonical=v=>typeof v==='string'?Reflect.apply(resolvePath,path.win32,[v]).toLowerCase():null;
const hash=b=>nativeHash('sha256').update(b).digest('hex');
const captures=[];
function capture(v,k){const value=own(v,k),d=Object.getOwnPropertyDescriptor(v,k);captures.push([v,k,d]);return value;}
// Capture actual builtins in the future fresh child, before any SDK import.
const originalFs=fs,wallClock=globalThis.Date,monotonicClock=capture(process,'hrtime');
for(const [v,k]of [[wallClock,'now'],[monotonicClock,'bigint'],[timers,'setTimeout'],[timers,'clearTimeout'],[Module,'registerHooks'],[process,'cwd'],[types,'isProxy'],[path.win32,'resolve']]){
 if(typeof capture(v,k)!=='function')throw deny();
}
const cwd=capture(process,'cwd'),cache=capture(Module,'_cache'),extensions=capture(Module,'_extensions');
const loaderSlots=[[Module,'_load'],[Module,'_resolveFilename'],[extensions,'.js'],[extensions,'.json']].map(([owner,key])=>{
 const value=own(owner,key);if(typeof value!=='function')throw deny();return {owner,key,descriptor:Object.getOwnPropertyDescriptor(owner,key)};
});
for(const key of ['readFileSync','lstatSync','realpathSync'])capture(fs,key);
capture(fs.realpathSync,'native');
for(const key of ['execPath','version','platform','arch','argv','execArgv','env'])capture(process,key);
const env=capture(process,'env'),argv=capture(process,'argv'),execArgv=capture(process,'execArgv');
const environmentPrototype=Object.getPrototypeOf(env);
let used=false,unsafe=false,expected=null,io=null,loader=null,loaderMethods=null,installAttempted=false,installInvoked=false,installed=false,closeAttempted=false,loaderClosed=false,busy=false,checking=false;
function fail(){unsafe=true;throw deny();}
function descriptors(){
 if(unsafe||globalThis.Date!==wallClock||createHash!==nativeHash||fileURLToPath!==nativeFileUrl)throw deny();
 for(const [v,k,d]of captures){const a=Object.getOwnPropertyDescriptor(v,k);if(!a||!['value','writable','enumerable','configurable'].every(p=>a[p]===d[p]))fail();}
}
function originalLoaderSlots(){for(const s of loaderSlots){const d=Object.getOwnPropertyDescriptor(s.owner,s.key);if(!d||!['value','writable','enumerable','configurable'].every(k=>d[k]===s.descriptor[k]))fail();}}
function environmentShape(){
 if(Object.getPrototypeOf(env)!==environmentPrototype)fail();
 // Node's environment has a platform-specific intermediate prototype. No
 // inherited environment setting may enter through normal SDK lookup.
 let p=Object.getPrototypeOf(env),depth=0;
 const intrinsicKeys=['constructor','__defineGetter__','__defineSetter__','hasOwnProperty','__lookupGetter__','__lookupSetter__','isPrototypeOf','propertyIsEnumerable','toString','valueOf','__proto__','toLocaleString'];
 while(p!==null){object(p);if(++depth>4)fail();for(const key of Reflect.ownKeys(p))if(!intrinsicKeys.includes(key))fail();p=Object.getPrototypeOf(p);}
}
function loaderCurrent(){
 if(!installed){originalLoaderSlots();return;}
 for(const [key,fn]of Object.entries(loaderMethods))if(own(loader,key)!==fn)fail();
 if(loaderClosed){originalLoaderSlots();const d=Reflect.apply(loaderMethods.diagnostic,loader,[]);if(own(d,'phase')!=='CLOSED'||own(d,'unsafe')!==false||own(d,'restoredHookCount')!==4)fail();}
 else if(Reflect.apply(loaderMethods.assertCurrent,loader,[])!==true)fail();
}
function checkedArray(a,values,paths=false){if(!Array.isArray(a)||Object.getPrototypeOf(a)!==Array.prototype||Reflect.ownKeys(a).length!==values.length+1||a.length!==values.length)fail();for(let i=0;i<values.length;i++){const value=own(a,String(i));if(paths?canonical(value)!==canonical(values[i]):value!==values[i])fail();}}
function plainFile(file,pin){
 const s=io.lstatSync(file);if(!s.isFile()||s.isSymbolicLink()||s.size<1||s.size>134217728)fail();
 if(canonical(io.realpathSync(file))!==canonical(file))fail();const bytes=io.readFileSync(file);
 if(!Buffer.isBuffer(bytes)||bytes.length!==s.size||hash(bytes)!==pin)fail();
}
function assertCaptured(){
 if(checking)fail();checking=true;
 try{
  descriptors();if(!expected||process.platform!=='win32'||process.arch!=='x64'||process.version!=='v22.23.2'||canonical(process.execPath)!==canonical(node)||canonical(Reflect.apply(cwd,process,[]))!==canonical(root)||canonical(nativeFileUrl(import.meta.url))!==canonical(admission))fail();
  checkedArray(argv,[node,entry],true);checkedArray(execArgv,[]);
  environmentShape();if(Reflect.ownKeys(env).length!==environmentKeys.length)fail();
  for(const key of environmentKeys)if(own(env,key)!==expected.environment[key])fail();
  plainFile(node,nodeHash);plainFile(entry,expected.runnerSha256);plainFile(admission,expected.admissionSha256);descriptors();loaderCurrent();descriptors();return true;
 }catch{fail();}finally{checking=false;}
}
export function admitDocumentSessionCollectionHost(input){
 if(used)fail();used=true;
 try{
  const data=exact(input,['runnerSha256','admissionSha256','environment']);for(const key of ['runnerSha256','admissionSha256'])if(typeof data[key]!=='string'||!/^([a-f0-9]{64})$/.test(data[key]))fail();
  const environment=exact(data.environment,environmentKeys);
  for(const value of Object.values(environment))if(typeof value!=='string'||!value||value.length>32768)fail();
  if(canonical(environment.TEMP)!==canonical(root+'/temp')||canonical(environment.TMP)!==canonical(root+'/temp'))fail();
  expected=Object.freeze({runnerSha256:data.runnerSha256,admissionSha256:data.admissionSha256,environment:Object.freeze({...environment})});
  descriptors();if(Reflect.ownKeys(object(cache)).length!==0)fail();
  io=createDocumentJourneyNativeSourceIo({nativeFs:originalFs}).io;assertCaptured();
  return Object.freeze({assertCaptured,sourceIo:io,moduleApi:Module,clockInputs:Object.freeze({wallClock,monotonicClock,timers}),
   installLoader(value){
    if(installAttempted||busy)fail();installAttempted=true;assertCaptured();loader=object(value);
    loaderMethods=Object.fromEntries(['install','assertCurrent','diagnostic','close'].map(k=>{const fn=own(loader,k);if(typeof fn!=='function'||isProxy(fn))fail();return [k,fn];}));
    busy=true;try{installInvoked=true;Reflect.apply(loaderMethods.install,loader,[]);installed=true;assertCaptured();}catch{fail();}finally{busy=false;}
   },
   closeLoader(){
    if(!installInvoked||closeAttempted||busy)fail();closeAttempted=true;busy=true;
    try{Reflect.apply(loaderMethods.close,loader,[]);loaderClosed=true;assertCaptured();}catch{fail();}finally{busy=false;}
   },
   diagnostic:()=>Object.freeze({unsafe,sourceAdmissionChecked:true,cjsCacheInitiallyEmpty:true,freshEsmCacheProven:false,externalApprovalProven:false,
    denyAllNetworkInstalled:false,ownedProcessProven:false,executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
 }catch{fail();}
}
`;
 return Object.freeze({files:Object.freeze({[entry]:source,[ioName]:io}),manifest:Object.freeze({entry,sourceBytes:Buffer.byteLength(source),sourceSha256:hash(source),sourceIoSha256:hash(io),scope:'FRESH_CHILD_COLLECTION_ADMISSION_SOURCE_ONLY',
  requires:Object.freeze(['EXACT_SUPERVISOR_PLAN_AND_GO_APPROVAL','FRESH_ESM_CACHE_AND_OWNED_CHILD','DENY_ALL_NETWORK_BEFORE_SDK','CURRENT_SHARED_LOADER_AND_MANIFEST','COLLECTION_ONLY_NO_AUTH_CONSTRUCTION_OR_TRANSPORT','OWNED_HOOK_CLOCK_PROCESS_SHUTDOWN']),
  executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
}
