// New source/injected integration only. No SDK/native entry, filesystem journal,
// child process, listener, permission or test backend is exercised.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {EventEmitter} from 'node:events';
import {fileURLToPath} from 'node:url';
import {prepareIntakeLocalGenerated,runIntakeLocalLifecycle,createIntakeJournalIo,INTAKE_LOCAL} from '../tools/package6-document-intake-runtime-local-scope.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
const prepared=prepareIntakeLocalGenerated({startedAtMs:1800000000000,nonce:'a'.repeat(32),expectedParentProcessId:100,planSha256:'b'.repeat(64)});

test('whole generated package shares factory identity and the client cannot enter native wrapper before exact owned GO',async()=>{
  assert.equal(Object.keys(prepared.files).length,13);
  for(const [name,s]of Object.entries(prepared.files)){
    new vm.Script(s.replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,''));
    if(name.startsWith('package6-'))for(const [,spec]of s.matchAll(/from (?:'([^']+)'|"([^"]+)")/g)){
      if(spec?.startsWith('./'))assert.ok(Object.hasOwn(prepared.files,spec.slice(2)));
    }
  }
  assert.ok(prepared.manifest.externalHelpers.includes(INTAKE_LOCAL.repo+'/tests/security-emulator/package6-payroll-commit-witness.mjs'));
  const source=prepared.files['client-main.mjs'].replace("import process from 'node:process';",'')
    .replace("await import('./client-native-wrapper.mjs')",'await importWrapper()')
    .replace('main().catch(()=>{process.exitCode=1;});','return {main};');
  function setup(){
    const stdin=Object.assign(new EventEmitter(),{setEncoding(){},resume(){},pause(){}});
    const p=Object.assign(new EventEmitter(),{argv:['node','client-main.mjs'],pid:101,ppid:100,connected:true,stdin,exitCode:null});
    let imported=0,runs=0,unsafe=false;
    const wrapper={runDocumentServerClientNativeWrapper:async input=>{runs++;assert.equal(input.expectedProcessId,101);
      assert.equal(input.assertOwnedProcess({nonce:'a'.repeat(32),startedAtMs:1800000000000,processId:101,parentProcessId:100}),true);},
      nativeWrapperDiagnostic:()=>({unsafe,invoked:true,writeAttempted:true,writeAcknowledged:true,callbacks:1,writePending:false})};
    const entry=new Function('process','importWrapper',source)(p,async()=>{imported++;return wrapper;});
    return {p,entry,imported:()=>imported,runs:()=>runs,poison:()=>{unsafe=true;}};
  }
  const good=setup(),pending=good.entry.main();assert.equal(good.imported(),0);
  good.p.stdin.emit('data','GO '+'b'.repeat(64)+' 101\n');await pending;
  assert.equal(good.imported(),1);assert.equal(good.runs(),1);assert.equal(good.p.exitCode,0);
  good.poison();good.p.emit('beforeExit');assert.equal(good.p.exitCode,1);
  const bad=setup(),failed=bad.entry.main();bad.p.stdin.emit('data','GO '+'b'.repeat(64)+' 999\n');
  await assert.rejects(failed);assert.equal(bad.imported(),0);assert.equal(bad.runs(),0);
});

test('complete real server source fixture obeys backend and client admission then closes before backend',async()=>{
  const file=new URL('./package6-document-intake-runtime-server-bootstrap.test.mjs',import.meta.url),raw=fs.readFileSync(file,'utf8');
  assert.equal(hash(raw),'7eed5cf34cd8cdc2d5640294b2fe6dc633dccb31739647d3142705610d74a78f');
  const prefix=raw.split('\ntest(')[0].replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(file.href))
    .replace(/from '(\.\.\/[^']+)'/g,(_,name)=>'from '+JSON.stringify(new URL(name,file).href));
  const previousRoot=process.env.PAL_REPO_ROOT;process.env.PAL_REPO_ROOT=fileURLToPath(new URL('../',import.meta.url));
  let prepare;
  try{({prepare}=await import('data:text/javascript;base64,'+Buffer.from(prefix+'\nexport {prepare};').toString('base64')));}
  finally{if(previousRoot===undefined)delete process.env.PAL_REPO_ROOT;else process.env.PAL_REPO_ROOT=previousRoot;}
  const events=[];let server,backendAdmitted=false,clientAdmitted=false,released=false;
  const p={
    verify:async()=>{events.push('verify');},
    startBackend:async()=>{events.push('backend-start');return{};},
    admitBackend:async()=>{backendAdmitted=true;events.push('backend-admit');},
    startServer:async()=>{assert.equal(backendAdmitted,true);events.push('server-start');server=await prepare();return server;},
    startClient:async()=>{events.push('client-start');return{};},
    admitClient:async()=>{clientAdmitted=true;events.push('client-admit');},
    releaseClient:async()=>{assert.equal(clientAdmitted,true);released=true;events.push('release');},
    collectClient:async()=>{assert.equal(released,true);events.push('collect');const r=await server.run();assert.equal(r.matched,8);return r;},
    recheck:async()=>{events.push('recheck');},validate:async()=>{events.push('validate');await server.server.validate();},
    quiesceClient:async()=>{events.push('quiesce');},closeServer:async()=>{events.push('server-close');await server.server.close();},
    closeBackend:async()=>{assert.equal(server.bootstrap.diagnostic().phase,'CLOSED');events.push('backend-close');},
    proveStopped:async()=>{events.push('stopped-model');}
  };
  const r=await runIntakeLocalLifecycle(p);assert.equal(r.nativeQualified,false);
  assert.deepEqual(events,['verify','backend-start','backend-admit','server-start','client-start','client-admit','release','collect',
    'verify','recheck','validate','quiesce','server-close','backend-close','stopped-model']);
});

test('uncertain client or server closure leaves backend to the existing whole Job shutdown',async()=>{
  const calls=[],p={};
  for(const name of ['verify','startBackend','admitBackend','startServer','startClient','admitClient','releaseClient','collectClient','recheck','validate',
    'quiesceClient','closeServer','closeBackend','proveStopped'])p[name]=async()=>{calls.push(name);return{};};
  p.collectClient=async()=>{throw Error('late request');};p.quiesceClient=async()=>{calls.push('quiesceClient');throw Error('not closed');};
  await assert.rejects(runIntakeLocalLifecycle(p),/CLIENT_JOB_STOP_REQUIRED/);
  assert.equal(calls.includes('closeServer'),false);assert.equal(calls.includes('closeBackend'),false);
  calls.length=0;p.quiesceClient=async()=>{};p.closeServer=async()=>{calls.push('closeServer');throw Error('unproved terminate');};
  await assert.rejects(runIntakeLocalLifecycle(p),/SERVER_JOB_STOP_REQUIRED/);assert.equal(calls.includes('closeBackend'),false);
});

test('actual generated journal writer joins descriptor-owned close and byte-exact readback without cleanup credit',()=>{
  const s=prepared.files['package6-document-intake-runtime-journal-writer.generated.mjs'];
  const factory=new Function(s.replace(/^export /gm,'')+'\nreturn createDocumentIntakeJournalWriter;')();
  function model(){
    let bytes=Buffer.alloc(0),inode=123,closed=false,syncs=0;
    const stat=()=>({isFile:()=>true,isSymbolicLink:()=>false,dev:1,ino:inode,size:bytes.length});
    const native={openSync:()=>9,writeSync:(fd,b)=>{assert.equal(fd,9);bytes=Buffer.concat([bytes,b]);return b.length;},
      fsyncSync:fd=>{assert.equal(fd,9);syncs++;},fstatSync:fd=>{assert.equal(fd,9);return stat();},
      closeSync:fd=>{assert.equal(fd,9);closed=true;},lstatSync:()=>stat(),readFileSync:()=>Buffer.from(bytes)};
    const capture=createIntakeJournalIo(native),writer=factory({file:INTAKE_LOCAL.root+'/OWNED_PATHS.ndjson',io:capture.io});
    writer.create(JSON.stringify({version:1,scope:'P6_DOCUMENT_INTAKE_PLANNED_ONLY'})+'\n');
    for(let i=0;i<4;i++)writer.append(JSON.stringify({version:1,kind:i%2?'OBSERVED_INTAKE_COMMIT':'PLANNED_INTAKE_COMMIT'})+'\n');
    writer.close();assert.equal(closed,true);assert.equal(syncs,5);
    return {capture,changeId:()=>{inode++;},changeBytes:()=>{bytes[5]^=1;},replaceRead:()=>{native.readFileSync=()=>{throw Error('foreign read invoked');};}};
  }
  const good=model(),r=good.capture.verifyClosed();assert.equal(r.lines,5);assert.equal(r.exactReadback,true);assert.equal(r.cleanupReady,false);
  const replaced=model();replaced.changeId();assert.throws(()=>replaced.capture.verifyClosed());
  const changed=model();changed.changeBytes();assert.throws(()=>changed.capture.verifyClosed());
  const drifted=model();drifted.replaceRead();assert.throws(()=>drifted.capture.verifyClosed(),/JOURNAL_IO/);
});
test('native close or read failure never produces a closed-file receipt or permits a readback retry',()=>{
  function model(failClose){
    let readCalls=0,closeCalls=0,failRead=true;const buffers=[];
    const stat=()=>({isFile:()=>true,isSymbolicLink:()=>false,dev:1,ino:123,size:Buffer.concat(buffers).length});
    const capture=createIntakeJournalIo({openSync:()=>9,writeSync:(fd,b)=>{buffers.push(Buffer.from(b));return b.length;},fsyncSync(){},
      fstatSync:stat,closeSync(){closeCalls++;if(failClose)throw Error('close uncertain');},lstatSync:stat,
      readFileSync(){readCalls++;if(failRead)throw Error('read uncertain');return Buffer.concat(buffers);}});
    const io=capture.io;io.openSync(INTAKE_LOCAL.root+'/OWNED_PATHS.ndjson','wx',0o600);
    for(let i=0;i<5;i++){io.writeSync(9,Buffer.from('synthetic\n'));io.fsyncSync(9);}
    return {capture,io,readCalls:()=>readCalls,closeCalls:()=>closeCalls,allowRead:()=>{failRead=false;}};
  }
  const close=model(true);assert.throws(()=>close.io.closeSync(9),/JOURNAL_CLOSE/);
  assert.throws(()=>close.capture.verifyClosed());assert.equal(close.readCalls(),0);assert.equal(close.closeCalls(),1);
  const read=model(false);read.io.closeSync(9);assert.throws(()=>read.capture.verifyClosed());
  read.allowRead();assert.throws(()=>read.capture.verifyClosed());assert.equal(read.readCalls(),1);
});

