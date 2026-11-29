// Generated bootstrap source evaluated ONLY with synthetic builtin modules.
// No real process admission, filesystem read, timer, hook or SDK invocation.
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {types} from 'node:util';
import {createHash} from 'node:crypto';
import {buildDocumentSessionCollectionHostSource as build} from '../tools/package6-document-session-collection-host-source.mjs';
const built=build(),source=built.files[built.manifest.entry],denied={message:'P6_SESSION_COLLECTION_HOST_DENIED'};
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-session-collection-host-r01';
const node='C:/Users/JVPAN/AppData/Local/Packages/OpenAI.Codex_2p2nqsd0c76g0/LocalCache/Local/PAL-Security-Tools/node-v22.23.2/node-v22.23.2-win-x64/node.exe';
const admission=root+'/candidate/'+built.manifest.entry,entry=root+'/candidate/package6-document-session-collection-runner.generated.mjs';
const nodeBytes=Buffer.from('synthetic-node-bytes'),entryBytes=Buffer.from('synthetic runner, not an executable'),admissionBytes=Buffer.from(source);
const hash=b=>createHash('sha256').update(b).digest('hex');
async function fixture(){
 let ioCalls=0,timerCalls=0,hookCalls=0;
 const environment={SystemRoot:'C:/Windows',WINDIR:'C:/Windows',TEMP:root+'/temp',TMP:root+'/temp',PATH:'synthetic-path',COMSPEC:'C:/Windows/System32/cmd.exe'};
 const process={platform:'win32',arch:'x64',version:'v22.23.2',execPath:node,argv:[node,entry],execArgv:[],env:{...environment},cwd:()=>root,hrtime:Object.assign(()=>{},{bigint:()=>0n})};
 const Module={_cache:{},_extensions:{'.js'(){},'.json'(){}},_load(){},_resolveFilename(){},registerHooks(){hookCalls++;throw Error('must not register');}};
 const timers={setTimeout(){timerCalls++;throw Error('must not schedule');},clearTimeout(){timerCalls++;}};
 const files=new Map([[node,nodeBytes],[entry,entryBytes],[admission,admissionBytes]]);
 const fs={lstatSync(p){ioCalls++;return {size:files.get(p)?.length??0,isFile:()=>true,isSymbolicLink:()=>false};},readFileSync(p){ioCalls++;return files.get(p);},realpathSync(p){ioCalls++;return p;}};
 fs.realpathSync.native=fs.realpathSync;
 const DateModel={now:()=>1000};const context=vm.createContext({Object,Array,Buffer,Date:DateModel});
 const fakeHash=()=>{let bytes;return {update(b){bytes=b;return this;},digest(){return bytes.equals(nodeBytes)?'0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4':hash(bytes);}};};
 const modules={'node:process':{default:process},'node:module':{default:Module},'node:fs':{default:fs},'node:timers':{default:timers},'node:path':{default:path},'node:url':{fileURLToPath},'node:crypto':{createHash:fakeHash},'node:util':{types},
  './package6-document-journey-native-source-io.mjs':{createDocumentJourneyNativeSourceIo({nativeFs}){assert.equal(nativeFs,fs);return {io:nativeFs};}}};
 const m=new vm.SourceTextModule(source,{context,identifier:pathToFileURL(admission).href,initializeImportMeta(meta){meta.url=pathToFileURL(admission).href;}});
 await m.link(async spec=>{assert.ok(modules[spec],'unexpected import '+spec);const values=modules[spec];return new vm.SyntheticModule(Object.keys(values),function(){for(const [k,v]of Object.entries(values))this.setExport(k,v);},{context});});
 await m.evaluate();
 return {admit:m.namespace.admitDocumentSessionCollectionHost,input:{runnerSha256:hash(entryBytes),admissionSha256:hash(admissionBytes),environment},process,Module,fs,timers,files,DateModel,context,
  get ioCalls(){return ioCalls;},get timerCalls(){return timerCalls;},get hookCalls(){return hookCalls;}};
}
test('source emits no main and synthetic admission returns original capabilities without native claims',async()=>{
 const f=await fixture();assert.equal(f.ioCalls,0);const a=f.admit(f.input);assert.equal(a.assertCaptured(),true);
 assert.equal(a.clockInputs.wallClock,f.DateModel);assert.equal(a.clockInputs.monotonicClock,f.process.hrtime);assert.equal(a.clockInputs.timers,f.timers);assert.equal(a.moduleApi,f.Module);
 assert.equal(f.timerCalls,0);assert.equal(f.hookCalls,0);assert.equal(a.diagnostic().nativeQualified,false);assert.equal(a.diagnostic().freshEsmCacheProven,false);
 assert.equal(source.includes('main()'),false);assert.equal(source.includes('await import('),false);
});
test('wrong process version architecture executable cwd or argv deny admission',async()=>{
 for(const [key,value]of [['version','v24.0.0'],['arch','arm64'],['platform','linux'],['execPath','C:/wrong/node.exe'],['cwd',()=>root+'/other'],['argv',[node,entry,'extra']],['execArgv',['--import=evil']]]){
  const f=await fixture();f.process[key]=value;assert.throws(()=>f.admit(f.input),denied);assert.equal(f.hookCalls,0);
 }
});
test('empty prohibited environment variables still deny and expected environment cannot add authority',async()=>{
 for(const name of ['NODE_OPTIONS','GOOGLE_APPLICATION_CREDENTIALS','HTTPS_PROXY','STORAGE_EMULATOR_HOST']){
  const f=await fixture();f.process.env[name]='';assert.throws(()=>f.admit(f.input),denied);
  const g=await fixture();g.input.environment[name]='';g.process.env[name]='';assert.throws(()=>g.admit(g.input),denied);
 }
});
test('environment accessor does not run and unexpected or drifting values deny',async()=>{
 const f=await fixture();let calls=0;Object.defineProperty(f.process.env,'PATH',{get(){calls++;return 'synthetic-path';},configurable:true});
 assert.throws(()=>f.admit(f.input),denied);assert.equal(calls,0);
 const g=await fixture();const a=g.admit(g.input);g.process.env.TEMP='C:/elsewhere';assert.throws(()=>a.assertCaptured(),denied);
});
test('preloaded CJS modules and even hidden cache entries deny before SDK qualification',async()=>{
 const f=await fixture();Object.defineProperty(f.Module._cache,'hidden',{value:{},enumerable:false});assert.throws(()=>f.admit(f.input),denied);assert.equal(f.hookCalls,0);
});
test('pinned executable entry bytes and path aliases must all match',async()=>{
 for(const target of [node,entry,admission]){const f=await fixture();f.files.set(target,Buffer.from('changed'));assert.throws(()=>f.admit(f.input),denied);}
 const f=await fixture();f.input.runnerSha256='0'.repeat(64);assert.throws(()=>f.admit(f.input),denied);
});
test('inherited environment values and prototype drift cannot enter through SDK normal lookup',async()=>{
 const f=await fixture();Object.setPrototypeOf(f.process.env,{HTTPS_PROXY:''});assert.throws(()=>f.admit(f.input),denied);
 const g=await fixture();const a=g.admit(g.input);Object.setPrototypeOf(g.process.env,{});assert.throws(()=>a.assertCaptured(),denied);
});
test('original loader slots are verified before the one guarded installation and restored on close',async()=>{
 const f=await fixture();const a=f.admit(f.input),original=f.Module._load;let phase='PREPARED';const hook=()=>{};
 const loader={install(){f.Module._load=hook;phase='ACTIVE';},assertCurrent(){assert.equal(f.Module._load,hook);return true;},diagnostic:()=>({phase,unsafe:false,restoredHookCount:phase==='CLOSED'?4:0}),close(){f.Module._load=original;phase='CLOSED';}};
 a.installLoader(loader);assert.equal(a.assertCaptured(),true);a.closeLoader();assert.equal(a.assertCaptured(),true);assert.equal(f.Module._load,original);
 assert.throws(()=>a.installLoader(loader),denied);
});
test('pre-install loader mutation cannot be adopted as a new baseline',async()=>{
 for(const slot of ['_load','_resolveFilename','.js','.json']){
  const f=await fixture();const a=f.admit(f.input);if(slot.startsWith('.'))f.Module._extensions[slot]=()=>{};else f.Module[slot]=()=>{};
  let calls=0;assert.throws(()=>a.installLoader({install(){calls++;},assertCurrent(){return true;},close(){},diagnostic(){}}),denied);assert.equal(calls,0);
 }
});
test('captured clock timer Module and filesystem identities cannot drift after collection',async()=>{
 for(const which of ['clock','timer','module','filesystem']){
  const f=await fixture();const a=f.admit(f.input);
  if(which==='clock')f.DateModel.now=()=>2000;else if(which==='timer')f.timers.setTimeout=()=>{};else if(which==='module')f.Module.registerHooks=()=>{};else f.fs.readFileSync=()=>Buffer.from('private');
  assert.throws(()=>a.assertCaptured(),denied);assert.equal(f.timerCalls,0);assert.equal(f.hookCalls,0);
 }
});
test('same cache object may be populated only after admission; replacement cache cannot masquerade as fresh',async()=>{
 const f=await fixture();const a=f.admit(f.input);f.Module._cache['retained-model']={};assert.equal(a.assertCaptured(),true);
 f.Module._cache={};assert.throws(()=>a.assertCaptured(),denied);
});
test('input proxy/accessors and repeated admission cannot manufacture a fresh process',async()=>{
 const f=await fixture();let calls=0;assert.throws(()=>f.admit(new Proxy({}, {getPrototypeOf(){calls++;}})),denied);assert.equal(calls,0);
 const g=await fixture();g.admit(g.input);assert.throws(()=>g.admit(g.input),denied);
});
test('ordinary Windows path separators remain equivalent without accepting a different entry',async()=>{
 const f=await fixture();f.process.argv[0]=node.replaceAll('/',String.fromCharCode(92));f.process.argv[1]=entry.replaceAll('/',String.fromCharCode(92));
 assert.equal(f.admit(f.input).assertCaptured(),true);
 const g=await fixture();g.process.argv[1]=entry+'.different';assert.throws(()=>g.admit(g.input),denied);
});
test('caught reentrant admission assertion cannot turn poisoned host into success',async()=>{
 const f=await fixture(),a=f.admit(f.input),original=f.Module._load,hook=()=>{};
 const loader={install(){f.Module._load=hook;},assertCurrent(){try{a.assertCaptured();}catch{}return true;},diagnostic:()=>({phase:'ACTIVE',unsafe:false,restoredHookCount:0}),close(){f.Module._load=original;}};
 assert.throws(()=>a.installLoader(loader),denied);assert.equal(a.diagnostic().unsafe,true);assert.throws(()=>a.assertCaptured(),denied);
});
test('partial install permits one captured cleanup attempt without clearing unsafe failure',async()=>{
 const f=await fixture(),a=f.admit(f.input),original=f.Module._load;let closes=0;
 const loader={install(){f.Module._load=()=>{};throw Error('partial');},assertCurrent(){return true;},diagnostic:()=>({phase:'CLOSED',unsafe:false,restoredHookCount:4}),close(){closes++;f.Module._load=original;}};
 assert.throws(()=>a.installLoader(loader),denied);assert.notEqual(f.Module._load,original);
 assert.throws(()=>a.closeLoader(),denied);assert.equal(closes,1);assert.equal(f.Module._load,original);assert.equal(a.diagnostic().unsafe,true);
 assert.throws(()=>a.closeLoader(),denied);assert.equal(closes,1);
});
