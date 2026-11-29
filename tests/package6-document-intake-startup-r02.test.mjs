import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createStartupReporter,runStartupLifecycle,summarizeStartupFailure,startupGenerated,STARTUP,startupJournal} from '../tools/package6-document-intake-startup-r02.mjs';
import {buildStartupSupervisor} from '../tools/package6-document-intake-startup-plan-r02.mjs';
import {createDocumentIntakeRuntimeJournal} from '../tools/package6-document-intake-runtime-journal.mjs';
import {createDocumentServerClientIntakeFixture} from '../tools/package6-document-server-client-intake-fixture.mjs';
import {createDocumentServerClientCallableBridge} from '../tools/package6-document-server-client-callable-bridge.mjs';
import {buildDocumentInitiationSource} from '../tools/package6-document-initiation-source.mjs';
import {createDocumentServerFixture} from './helpers/package6-document-server-fixture.mjs';
function ports(){const stages=[],calls=[];const p={report:s=>stages.push(s)};
 for(const n of ['verify','startBackend','admitBackend','startServer','admitServer','closeServer','closeBackend','proveStopped'])p[n]=async()=>{calls.push(n);return{};};return {p,stages,calls};}
test('startup terminates at the deliberate post-admission failure, not the full matrix',async()=>{
 const x=ports(),r=await runStartupLifecycle(x.p);assert.equal(r.passed,true);assert.equal(r.fullMatrixRun,false);
 assert.deepEqual(x.calls,['verify','startBackend','admitBackend','startServer','admitServer','closeServer','closeBackend','proveStopped']);
 assert.equal(r.primary,'P6_INTAKE_STARTUP_EXPECTED_PROBE');assert.equal(x.stages.at(-1),'STOPPED');
});
test('a genuine startup failure retains its classification and cannot acquire expected-failure or startup credit',async()=>{
 const x=ports();x.p.startServer=async()=>{throw Error('P6_INTAKE_NATIVE_CLIENT_DENIED');};
 const r=await runStartupLifecycle(x.p);assert.equal(r.passed,false);assert.equal(r.startupReady,false);assert.equal(r.expectedFailureReported,false);
 assert.equal(r.primary,'P6_INTAKE_NATIVE_CLIENT_DENIED');assert.equal(x.calls.includes('admitServer'),false);assert.equal(x.stages.at(-1),'FAILED');
});
test('unproved native closure does not restore containment or claim backend shutdown',async()=>{
 const x=ports();x.p.closeServer=async()=>{throw Error('private SDK details');};const r=await runStartupLifecycle(x.p);
 assert.equal(r.passed,false);assert.deepEqual(r.closure,['SERVER']);assert.equal(x.calls.includes('closeBackend'),false);assert.equal(x.calls.includes('proveStopped'),false);
});
test('fixed phase evidence is bounded and never admits raw error or payload data',()=>{
 const rows=[];let now=10;const r=createStartupReporter({startedAtMs:10,now:()=>now,write:s=>rows.push(s)});
 r.report('SERVER_START');now=15;r.report('ABSENCE_READ');assert.deepEqual(JSON.parse(rows[1]),{sequence:2,stage:'ABSENCE_READ',elapsedMs:5});
 assert.throws(()=>r.report('https://secret.invalid/token'));assert.equal(rows.length,2);
 r.report('FAILED');assert.throws(()=>r.report('SERVER_READY'));
 let got=false;assert.equal(summarizeStartupFailure({get message(){got=true;return 'secret';}}),'UNCLASSIFIED');assert.equal(got,false);
 assert.equal(summarizeStartupFailure(new Proxy({}, {getOwnPropertyDescriptor(){throw Error('trap');}})),'UNCLASSIFIED');
 assert.equal(summarizeStartupFailure(Error('secret account body')),'UNCLASSIFIED');
});
test('startup package preserves source siblings and uses only the new three-line journal root',()=>{
 const g=startupGenerated({startedAtMs:1800000000000,nonce:'a'.repeat(32),expectedParentProcessId:100,planSha256:'b'.repeat(64)});
 assert.equal(Object.keys(g.files).length,9);assert.equal(g.manifest.clientExecuted,false);assert.equal(g.manifest.client,null);
 for(const [n,s]of Object.entries(g.files)){new vm.Script(s.replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,''));
  assert.equal(n.startsWith('client-'),false);assert.equal(s.includes('pal-p6-document-intake-runtime-r01/OWNED_PATHS.ndjson'),false);}
 assert.ok(g.files['package6-document-intake-runtime-journal-writer.generated.mjs'].includes(STARTUP.root+'/OWNED_PATHS.ndjson'));
});
test('same descriptor-owned journal verifies exactly the startup header and seed receipt without deletes',()=>{
 const data=[];let closed=false;const stat=()=>({dev:1,ino:3,size:Buffer.concat(data).length,isFile:()=>true,isSymbolicLink:()=>false});
 const native={openSync:(name,flags,mode)=>{assert.equal(name,STARTUP.root+'/OWNED_PATHS.ndjson');assert.equal(flags,'wx');assert.equal(mode,0o600);return 7;},
  writeSync:(fd,b)=>{assert.equal(fd,7);data.push(Buffer.from(b));return b.length;},fsyncSync:()=>{},fstatSync:stat,
  closeSync:fd=>{assert.equal(fd,7);closed=true;},lstatSync:stat,readFileSync:()=>Buffer.concat(data)};
 const j=startupJournal(native),fd=j.io.openSync(STARTUP.root+'/OWNED_PATHS.ndjson','wx',0o600);
 for(const row of ['header\n','planned\n','observed\n']){j.io.writeSync(fd,Buffer.from(row));j.io.fsyncSync(fd);}j.io.closeSync(fd);
 assert.equal(closed,true);assert.equal(j.verifyClosed().lines,3);assert.throws(()=>j.verifyClosed());
});

test('startup journal rejects an extra line before native IO and an application commit before persistence',()=>{
 const data=[];const native={openSync:()=>7,writeSync:(fd,b)=>{data.push(Buffer.from(b));return b.length;},fsyncSync:()=>{},
  fstatSync:()=>({}),closeSync:()=>{},lstatSync:()=>({}),readFileSync:()=>Buffer.concat(data)};
 const j=startupJournal(native),fd=j.io.openSync(STARTUP.root+'/OWNED_PATHS.ndjson','wx',0o600);
 for(const row of ['header\n','planned\n','observed\n']){j.io.writeSync(fd,Buffer.from(row));j.io.fsyncSync(fd);}
 assert.throws(()=>j.io.writeSync(fd,Buffer.from('extra\n')));assert.equal(data.length,3);
 const lines=[],startedAtMs=1800000000000,manifest=createDocumentServerClientIntakeFixture({startedAtMs}).manifest;
 const journal=createDocumentIntakeRuntimeJournal({startedAtMs,startupOnly:true,
  writer:{create:s=>{lines.push(s);return true;},append:s=>{lines.push(s);return true;},close(){}}});
 const header=JSON.parse(lines[0]);assert.equal(header.plannedWrites,3);assert.equal(header.applicationWritePath,null);
 const token=journal.before({kind:'JOURNEY_WRITE',paths:[...manifest.seedPaths],requestSha256:'a'.repeat(64)});
 journal.after(token,'b'.repeat(64));assert.equal(lines.length,3);
 assert.throws(()=>journal.before({kind:'JOURNEY_WRITE',paths:[manifest.applicationWritePath],requestSha256:'a'.repeat(64)}));
 assert.equal(lines.length,3);
});

test('startup bridge rejects every dispatch before request getters or application wrappers and closes only when untouched',async()=>{
 const f=createDocumentServerFixture();let wrappersEntered=0;f.enable();
 const prepare=startupOnly=>createDocumentServerClientCallableBridge({startupOnly,bundle:buildDocumentInitiationSource(),
  hostPorts:{...f.options,onCall:()=>()=>{wrappersEntered++;}},cases:[{id:'read',route:'getPublicIntakeV2',data:f.request.data}]});
 const clean=prepare(true);clean.close();assert.equal(clean.diagnostic().closed,true);assert.equal(clean.diagnostic().completed,0);
 const defaultMode=prepare(false);assert.throws(()=>defaultMode.close());
 const blocked=prepare(true);await assert.rejects(blocked.dispatch(new Proxy({},{get(){throw Error('MUST_NOT_READ');}}),{}));
 assert.equal(wrappersEntered,0);assert.equal(f.mutations.length,0);assert.equal(blocked.diagnostic().requestsConsumed,0);
 assert.throws(()=>blocked.close());
});

test('composed startup mode seeds only three records and closes the unused actual HTTP/runtime chain without full-case credit',async()=>{
 const file=new URL('./package6-document-intake-runtime-server-bootstrap.test.mjs',import.meta.url);
 let source=fs.readFileSync(file,'utf8').split('\ntest(')[0].replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(file.href));
 source=source.replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>`from '${new URL('../tools/'+name,import.meta.url).href}'`);
 const anchor='now:Date.now,assertScope:()=>allowed});';assert.equal(source.split(anchor).length,2);
 source=source.replace(anchor,'now:Date.now,assertScope:()=>allowed,startupOnly:true});');
 const {prepare}=await import('data:text/javascript;base64,'+Buffer.from(source+'\nexport {prepare};').toString('base64'));
 const s=await prepare();assert.equal(s.calls(),0);assert.equal(s.x.lines.length,3);
 const header=JSON.parse(s.x.lines[0]);assert.equal(header.plannedWrites,3);assert.equal(header.applicationWritePath,null);
 await s.server.close();const d=s.bootstrap.diagnostic();assert.equal(d.phase,'CLOSED');assert.equal(d.native.terminated,true);
 assert.equal(d.network.restored,true);assert.equal(d.native.nativeQualified,false);assert.equal(s.x.descriptorCloses(),1);
 assert.deepEqual(s.x.nativeCounts(),{constructions:1,terminations:1});
});
test('supervisor derives the existing owned Job, removes client release and requires exact startup and closure result',()=>{
 const source=buildStartupSupervisor();assert.ok(source.includes('Assert-P6OwnedListenerSet'));
  assert.ok(source.includes("$Executor -cne 'JR'"));assert.ok(source.includes("PAL_APPROVED_P6_DOCUMENT_INTAKE='JR_ONE_RUN'"));
  // Existing internal upload-source contract marker remains byte-compatible;
  // it does not delegate execution to Duke or confer cloud authority.
  assert.ok(source.includes("PAL_APPROVED_P6_UPLOAD_FLOW='CONTROL_ROOM_ONE_RUN'"));
 assert.ok(source.includes('Assert-P6StoppedListenerSet'));assert.ok(source.includes('STARTUP_BEFORE_FAILURE_PROBE'));
 assert.ok(source.includes("$h.result.primary -cne 'P6_INTAKE_STARTUP_EXPECTED_PROBE'"));assert.ok(source.includes('$h.journalReadback.lines -ne 3'));
 assert.equal(source.includes('CLIENT_NODE'),false);assert.equal(source.includes('client-waiting.json'),false);assert.equal(source.includes('intake-complete.json'),false);
 assert.equal(source.includes('Remove-Item'),false);assert.ok(source.includes('$plan.fixture.updates -ne 0'));
});
test('source reporter stages stay finite and failure output exists before the host reports failure',()=>{
 const s=fs.readFileSync(new URL('../tools/package6-document-intake-startup-host-r02.mjs',import.meta.url),'utf8');
 new vm.SourceTextModule(s);assert.ok(s.indexOf("writeNew(C.root+'/host-result.json'")<s.indexOf("if(!result.passed)fail"));
 assert.ok(s.includes("report('GENERATE')"));assert.ok(s.includes('()=>{unsafe=true;}'));assert.equal(s.includes('startClient'),false);
});

test('coherent native provider check removes redundant postflights without caching admission across calls',async()=>{
 const file=new URL('./package6-document-intake-runtime-native-client.test.mjs',import.meta.url),raw=fs.readFileSync(file,'utf8');
 let prefix=raw.slice(0,raw.indexOf('\nconst {createDocumentHookHostFixture:fixture}=await import('))
   .replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(file.href));
 prefix+=`\nsource=source.replace('let db,nativeConstructions=0','let loaderChecks=0,denyLoader=false;let db,nativeConstructions=0');
 source=source.replace("assertCurrent(){assert.notEqual(loaderPhase,'CLOSED');return true;}","assertCurrent(){loaderChecks++;if(denyLoader)throw Error('MODEL_LOADER_DRIFT');assert.notEqual(loaderPhase,'CLOSED');return true;}");
 source=source.replace('ports:()=>http,assertCurrent:()=>true','ports:()=>{loader.assertCurrent();return http;},assertCurrent:()=>{loader.assertCurrent();return true;}');
 source=source.replace('nativeEnv:env,','nativeEnv:env,loaderChecks:()=>loaderChecks,denyLoader:()=>{denyLoader=true;},');
 const {createDocumentHookHostFixture:fixture}=await import(url(source));export{fixture};`;
 const {fixture}=await import('data:text/javascript;base64,'+Buffer.from(prefix).toString('base64'));
 const x=await fixture(),before=x.loaderChecks();x.controller.assertReady();assert.equal(x.loaderChecks()-before,3);
 const next=x.loaderChecks();x.controller.assertReady();assert.equal(x.loaderChecks()-next,3);
 x.denyLoader();assert.throws(()=>x.controller.assertReady(),/MODEL_LOADER_DRIFT/);
});
