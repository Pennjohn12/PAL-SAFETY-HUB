import test from 'node:test';
import assert from 'node:assert/strict';
import {createDocumentJourneyJournalIo} from '../tools/package6-document-journey-native-journal-io.mjs';
import {buildDocumentJourneyNativeHostFactoriesSource} from '../tools/package6-document-journey-native-host-factories-source.mjs';
const built=buildDocumentJourneyNativeHostFactoriesSource(),urls=new Map();
function link(name){if(urls.has(name))return urls.get(name);const base=new URL('../tools/'+name,import.meta.url);
 const source=built.files[name].replace(/from '([^']+)'/g,(m,s)=>{if(!s.startsWith('.'))return m;const target=new URL(s,base),file=target.pathname.split('/').at(-1);return `from '${s.startsWith('./')&&Object.hasOwn(built.files,file)?link(file):target.href}'`;});
 const url='data:text/javascript;base64,'+Buffer.from(source).toString('base64');urls.set(name,url);return url;}
const plans=await import(link('package6-document-flow-runtime-plan.mjs')),journals=await import(link('package6-document-flow-runtime-journal.mjs'));
function fixture(kind,change=()=>{}){
 let data=Buffer.alloc(0),ino=42,closed=0,syncs=0,opens=0;const stat=()=>({dev:1,ino,size:data.length,isFile:()=>true,isSymbolicLink:()=>false});
 const native={openSync(path,flags,mode){opens++;assert.match(path,/pal-p6-document-journey-runtime-r01\/(OWNED_PATHS|OWNED_JOURNEY_PATHS)\.ndjson$/);assert.equal(flags,'wx');assert.equal(mode,0o600);return 7;},
  writeSync(fd,bytes){assert.equal(fd,7);data=Buffer.concat([data,bytes]);return bytes.length;},fsyncSync(fd){assert.equal(fd,7);syncs++;},fstatSync:stat,
  closeSync(fd){assert.equal(fd,7);closed++;},lstatSync:stat,readFileSync:()=>Buffer.from(data)};
 change(native);const owner=createDocumentJourneyJournalIo(native,{kind});return {native,owner,counts:()=>({opens,closed,syncs}),replaceInode(){ino++;},corrupt(){data=Buffer.from('x'.repeat(data.length));}};
}
for(const kind of ['seed','journey'])test(`actual ${kind} journal uses bounded descriptor IO and exact closed readback`,()=>{
 const f=fixture(kind),input={owner:'p6document-'+'a'.repeat(32),sourceBucket:'synthetic-source-bucket',scanBucket:'synthetic-scan-bucket'};
 const plan=kind==='seed'?plans.prepareDocumentFlowRuntimePlan(input):plans.prepareDocumentFlowJourneyPlan(input);
 const journal=kind==='seed'?journals.createDocumentFlowJournal(plan,f.owner.io):journals.createDocumentFlowJourneyJournal(plan,f.owner.io);
 const token=journal.before({kind:kind==='seed'?'INTAKE_CREATE':'JOURNEY_WRITE',paths:[plan.intakePath],requestSha256:'a'.repeat(64)});
 journal.after(token,'b'.repeat(64));journal.close();
 const result=f.owner.verifyClosed();assert.equal(result.lines,3);assert.equal(result.exactReadback,true);assert.equal(result.nativeQualified,false);assert.deepEqual(f.counts(),{opens:1,closed:1,syncs:3});
});
test('wrong journal path or mode cannot open and partial writes never retry',()=>{
 const wrong=fixture('seed');assert.throws(()=>wrong.owner.io.openSync('other','wx',0o600));assert.equal(wrong.counts().opens,0);
 const f=fixture('seed',n=>{const write=n.writeSync;n.writeSync=(fd,bytes)=>{write(fd,bytes.subarray(0,1));return 1;};});
 const fd=f.owner.io.openSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r01/OWNED_PATHS.ndjson','wx',0o600);
 assert.throws(()=>f.owner.io.writeSync(fd,Buffer.from('{}\n')));assert.throws(()=>f.owner.close());assert.deepEqual(f.counts(),{opens:1,closed:1,syncs:0});assert.throws(()=>f.owner.verifyClosed());
});
test('unsynced bytes cannot close successfully; descriptor still closes once',()=>{
 const f=fixture('seed'),fd=f.owner.io.openSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r01/OWNED_PATHS.ndjson','wx',0o600);
 f.owner.io.writeSync(fd,Buffer.from('{}\n'));assert.throws(()=>f.owner.close());assert.equal(f.counts().closed,1);assert.throws(()=>f.owner.close());assert.equal(f.counts().closed,1);
});
test('captured close survives native port drift or failure after descriptor allocation',()=>{
 for(const cause of ['drift','stat']){
  const f=fixture('seed',n=>{if(cause==='stat')n.fstatSync=()=>{throw Error('stat');};});
  const open=()=>f.owner.io.openSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r01/OWNED_PATHS.ndjson','wx',0o600);
  if(cause==='stat')assert.throws(open);else{open();f.native.closeSync=()=>{throw Error('replacement must not execute');};}
  assert.throws(()=>f.owner.close());assert.equal(f.counts().closed,1);
 }
});
test('replaced inode or same-size altered closed bytes cannot earn readback',()=>{
 for(const change of ['replaceInode','corrupt']){
  const f=fixture('seed'),fd=f.owner.io.openSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r01/OWNED_PATHS.ndjson','wx',0o600);
  f.owner.io.writeSync(fd,Buffer.from('{}\n'));f.owner.io.fsyncSync(fd);f.owner.close();f[change]();assert.throws(()=>f.owner.verifyClosed());
 }
});
test('reentrant native write poisons owner, never flushes or repeats write',()=>{
 let f;f=fixture('seed',n=>{n.writeSync=()=>{assert.throws(()=>f.owner.close());return 3;};});
 const fd=f.owner.io.openSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r01/OWNED_PATHS.ndjson','wx',0o600);
 assert.throws(()=>f.owner.io.writeSync(fd,Buffer.from('{}\n')));assert.throws(()=>f.owner.close());assert.deepEqual(f.counts(),{opens:1,closed:1,syncs:0});
});

test('close before open is terminal and cannot permit late descriptor creation',()=>{
 const f=fixture('seed');f.owner.close();f.owner.close();assert.equal(f.owner.diagnostic().closed,true);
 assert.throws(()=>f.owner.io.openSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r01/OWNED_PATHS.ndjson','wx',0o600));
 assert.equal(f.counts().opens,0);
});

test('close during native open poisons without closing an uncaptured descriptor',()=>{
 let f;f=fixture('seed',n=>{const open=n.openSync;n.openSync=(...args)=>{assert.throws(()=>f.owner.close());assert.equal(f.counts().closed,0);return open(...args);};});
 assert.throws(()=>f.owner.io.openSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r01/OWNED_PATHS.ndjson','wx',0o600));
 assert.throws(()=>f.owner.close());assert.equal(f.counts().closed,1);
 assert.throws(()=>f.owner.close());assert.equal(f.counts().closed,1);
});
