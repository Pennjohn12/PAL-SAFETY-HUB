import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import {createHash} from 'node:crypto';
import {buildDocumentJourneyBigIntIoSource} from '../tools/package6-document-journey-bigint-io-source.mjs';
import {buildDocumentJourneyNativeHostFactoriesSource} from '../tools/package6-document-journey-native-host-factories-source.mjs';
import {createDocumentJourneyR02Metrics} from '../tools/package6-document-journey-r02-metrics.mjs';
const built=buildDocumentJourneyBigIntIoSource();
const load=s=>import('data:text/javascript;base64,'+Buffer.from(s).toString('base64'));
const {createDocumentJourneyActorIo}=await load(built.files['package6-document-journey-actor-io.mjs']);
const {createDocumentJourneyJournalIo}=await load(built.files['package6-document-journey-native-journal-io.mjs']);
const large=18014398510134855n,adjacent=large+1n;
function fixture(options={}){
 let data=Buffer.alloc(0),ino=options.ino??large,dev=1n,closed=0,opens=0,statCalls=0,sizeOverride,symlink=false;
 class Stat{constructor(){this.dev=dev;this.ino=ino;this.size=sizeOverride===undefined?BigInt(data.length):sizeOverride;}isFile(){return true;}isSymbolicLink(){return symlink;}}
 const stat=(target,spec)=>{assert.deepEqual(spec,{bigint:true});assert.equal(Object.isFrozen(spec),true);statCalls++;if(options.statError)throw Error('stat error');return new Stat();};
 const native={openSync(file,flags,mode){assert.ok(file.startsWith(built.manifest.root+'/'));assert.equal(flags,'wx');assert.equal(mode,0o600);opens++;if(options.exclusiveError)throw Error('EEXIST');return 7;},
  writeSync(fd,b){assert.equal(fd,7);data=Buffer.concat([data,b]);return options.shortWrite?b.length-1:b.length;},fsyncSync(fd){assert.equal(fd,7);if(options.fsyncError)throw Error('sync failed');},fstatSync:stat,lstatSync:stat,
  closeSync(fd){assert.equal(fd,7);closed++;if(options.closeError)throw Error('close error');},readFileSync:()=>options.corruptRead?Buffer.alloc(data.length):Buffer.from(data)};
 return {native,counts:()=>({closed,opens,statCalls,bytes:data.length}),inode:v=>ino=v,device:v=>dev=v,size:v=>sizeOverride=v,symlink:v=>symlink=v};
}
function seeded(kind,f){
 if(kind==='actor'){const io=createDocumentJourneyActorIo(f.native);io.writer.create('{"kind":"plan"}\n');io.writer.append('{"kind":"request"}\n');io.writer.append('{"kind":"response"}\n');return {close:io.writer.close,verify:io.verifyClosed,diagnostic:io.diagnostic};}
 const io=createDocumentJourneyJournalIo(f.native,{kind}),fd=io.io.openSync(built.manifest.root+'/'+(kind==='seed'?'OWNED_PATHS':'OWNED_JOURNEY_PATHS')+'.ndjson','wx',0o600);
 io.io.writeSync(fd,Buffer.from('{"kind":"plan"}\n'));io.io.fsyncSync(fd);return {close:io.close,verify:io.verifyClosed,diagnostic:io.diagnostic};
}
test('source successor preserves both original pins and denies changed input',()=>{
 for(const [name,pin]of Object.entries(built.manifest.inputPins))assert.equal(createHash('sha256').update(fs.readFileSync(new URL('../tools/'+name,import.meta.url))).digest('hex'),pin);
 assert.throws(()=>buildDocumentJourneyBigIntIoSource(()=>Buffer.from('changed')),/SOURCE_PIN/);
 assert.equal(built.manifest.executionReady,false);assert.equal(built.manifest.nativeQualified,false);
});
for(const kind of ['actor','seed','journey']){
 test(`${kind} accepts exact large native identity and verifies bounded closed bytes`,()=>{const f=fixture(),io=seeded(kind,f);io.close();const result=io.verify();assert.equal(result.exactReadback,true);assert.equal(f.counts().closed,1);assert.ok(f.counts().statCalls>=3);});
 test(`${kind} rejects adjacent large inode despite identical rounded Number`,()=>{assert.equal(Number(large),Number(adjacent));const f=fixture(),io=seeded(kind,f);io.close();f.inode(adjacent);assert.throws(()=>io.verify(),/DENIED/);assert.equal(f.counts().closed,1);});
 test(`${kind} rejects wrong device and symlink at readback`,()=>{for(const fault of ['device','symlink']){const f=fixture(),io=seeded(kind,f);io.close();if(fault==='device')f.device(2n);else f.symlink(true);assert.throws(()=>io.verify(),/DENIED/);}});
}
test('invalid identity types and bounds reject without relaxing Number acceptance',()=>{
 for(const field of ['ino','dev','size'])for(const value of [1,NaN,'1',null,-1n]){const f=fixture();if(field==='ino')f.inode(value);if(field==='dev')f.device(value);if(field==='size')f.size(value);
  const io=createDocumentJourneyJournalIo(f.native,{kind:'seed'});assert.throws(()=>io.io.openSync(built.manifest.root+'/OWNED_PATHS.ndjson','wx',0o600),/DENIED/);assert.throws(()=>io.close(),/DENIED/);assert.equal(f.counts().closed,1);
 }
 for(const kind of ['actor','seed','journey']){const f=fixture(),io=seeded(kind,f);f.size((kind==='actor'?12288n:131072n)+1n);assert.throws(()=>io.close(),/DENIED/);assert.equal(f.counts().closed,1);}
 const zero=fixture();zero.inode(0n);const io=createDocumentJourneyJournalIo(zero.native,{kind:'seed'});assert.throws(()=>io.io.openSync(built.manifest.root+'/OWNED_PATHS.ndjson','wx',0o600));assert.throws(()=>io.close());assert.equal(zero.counts().closed,1);
});
test('exact unchanged maximum byte sizes remain accepted with device zero and large inode',()=>{
 const a=fixture();a.device(0n);const actor=createDocumentJourneyActorIo(a.native),line='x'.repeat(4095)+'\n';actor.writer.create(line);actor.writer.append(line);actor.writer.append(line);actor.writer.close();assert.equal(actor.verifyClosed().bytes,12288);
 for(const kind of ['seed','journey']){const f=fixture();f.device(0n);const owner=createDocumentJourneyJournalIo(f.native,{kind}),fd=owner.io.openSync(built.manifest.root+'/'+(kind==='seed'?'OWNED_PATHS':'OWNED_JOURNEY_PATHS')+'.ndjson','wx',0o600),row=Buffer.from('x'.repeat(16383)+'\n');
  for(let i=0;i<8;i++){owner.io.writeSync(fd,row);owner.io.fsyncSync(fd);}owner.close();assert.equal(owner.verifyClosed().bytes,131072);
 }
});
test('fstat failure after allocation always retains exact descriptor for one close attempt',()=>{
 const f=fixture({statError:true}),io=createDocumentJourneyJournalIo(f.native,{kind:'seed'});assert.throws(()=>io.io.openSync(built.manifest.root+'/OWNED_PATHS.ndjson','wx',0o600));assert.equal(f.counts().opens,1);assert.throws(()=>io.close());assert.equal(f.counts().closed,1);assert.throws(()=>io.close());assert.equal(f.counts().closed,1);
});
test('actor native stat and close failures cannot claim closed readback',()=>{for(const options of [{statError:true},{closeError:true}]){const f=fixture(options),io=seeded('actor',f);assert.throws(()=>io.close());assert.equal(f.counts().closed,1);assert.throws(()=>io.verify());}});
test('exclusive collisions never invent a descriptor and write/fsync failures close only captured fd',()=>{
 for(const actor of [true,false])for(const options of [{exclusiveError:true},{shortWrite:true},{fsyncError:true}]){const f=fixture(options),io=actor?createDocumentJourneyActorIo(f.native):createDocumentJourneyJournalIo(f.native,{kind:'seed'});
  assert.throws(()=>{if(actor)io.writer.create('{"kind":"plan"}\n');else{const fd=io.io.openSync(built.manifest.root+'/OWNED_PATHS.ndjson','wx',0o600);io.io.writeSync(fd,Buffer.from('{"kind":"plan"}\n'));io.io.fsyncSync(fd);}});
  assert.throws(()=>actor?io.writer.close():io.close());assert.equal(f.counts().closed,options.exclusiveError?0:1);
 }
});
test('same-size corrupted readback remains denied for both successor adapters',()=>{for(const kind of ['actor','seed','journey']){const f=fixture({corruptRead:true}),io=seeded(kind,f);io.close();assert.throws(()=>io.verify());}});
test('retained R02 metrics pass BigInt stat options and exact object through without JSON identity conversion',()=>{
 const stat={dev:1n,ino:large,size:0n},options=Object.freeze({bigint:true}),rows=[];let seen;
 const native={lstatSync(path,spec){seen=spec;return stat;},readFileSync(){return Buffer.alloc(0);},realpathSync(){return 'modeled';}};
 const metrics=createDocumentJourneyR02Metrics({native,nowNs:()=>1n,phase:()=> 'START',emit:text=>rows.push(JSON.parse(text))});
 assert.equal(metrics.io.lstatSync('not-reported',options),stat);assert.equal(seen,options);metrics.close();assert.ok(rows.length);assert.ok(!JSON.stringify(rows).includes(String(large)));
});
test('actual generated foundation and journey journals compose with fixed successor IO',async()=>{
 const prior=buildDocumentJourneyNativeHostFactoriesSource(),files={...prior.files},urls=new Map();
 files['package6-document-flow-runtime-plan.mjs']=files['package6-document-flow-runtime-plan.mjs'].replace('pal-p6-document-journey-runtime-r01','pal-p6-document-journey-runtime-r03');
 function link(name){if(urls.has(name))return urls.get(name);const source=files[name].replace(/from '([^']+)'/g,(all,s)=>{if(!s.startsWith('.'))return all;const base=new URL('../tools/'+name,import.meta.url),url=new URL(s,base),file=url.pathname.split('/').at(-1);return `from '${s.startsWith('./')&&files[file]?link(file):url.href}'`;});const url='data:text/javascript;base64,'+Buffer.from(source).toString('base64');urls.set(name,url);return url;}
 const plans=await import(link('package6-document-flow-runtime-plan.mjs')),journals=await import(link('package6-document-flow-runtime-journal.mjs'));
 for(const kind of ['seed','journey']){const f=fixture(),io=createDocumentJourneyJournalIo(f.native,{kind}),input={owner:'p6document-'+'a'.repeat(32),sourceBucket:'synthetic-source',scanBucket:'synthetic-scan'};
  const plan=kind==='seed'?plans.prepareDocumentFlowRuntimePlan(input):plans.prepareDocumentFlowJourneyPlan(input),journal=kind==='seed'?journals.createDocumentFlowJournal(plan,io.io):journals.createDocumentFlowJourneyJournal(plan,io.io);
  const token=journal.before({kind:kind==='seed'?'INTAKE_CREATE':'JOURNEY_WRITE',paths:[plan.intakePath],requestSha256:'a'.repeat(64)});journal.after(token,'b'.repeat(64));journal.close();assert.equal(io.verifyClosed().lines,3);assert.equal(f.counts().closed,1);
 }
});
