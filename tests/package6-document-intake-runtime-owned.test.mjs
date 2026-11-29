// Actual generated factories/controller/transport hooks against the existing
// memory backend with explicit modeled stream/RPC ports; no native execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const parent=new URL('./package6-document-intake-runtime-factory-source.test.mjs',import.meta.url),text=fs.readFileSync(parent,'utf8');
assert.equal(createHash('sha256').update(text).digest('hex'),'d78ff707c5dc69db6e979288192b8308fbf0aad4b9e54b3a1f6c8e63b9bf001b');
const cut=text.indexOf('\nconst {createDocumentHookHostFixture:fixture}=await import(');assert.ok(cut>0);
let prefix=text.slice(0,cut).replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(parent.href));
prefix=prefix.replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>`from '${new URL('../tools/'+name,import.meta.url).href}'`);
const url=s=>'data:text/javascript;base64,'+Buffer.from(s).toString('base64');
const prepared=await import(url(prefix+'\nexport {source};'));
const once=(s,a,b)=>{assert.equal(s.split(a).length,2,a.slice(0,80));return s.replace(a,()=>b);};
let source=prepared.source;
source=once(source,'import {createDocumentIntakeRuntimeController}', 'import {createDocumentIntakeOwnedRuntime as createDocumentIntakeRuntimeController}');
source=once(source,'package6-document-intake-runtime-controller.mjs','package6-document-intake-runtime-owned.mjs');
source="import {EventEmitter} from 'node:events';\n"+source;
source=once(source,'onController=()=>{}','onController=()=>{},holdFinalStream=false');
source=once(source,'  class Db{',`  let modelStreamCount=0;
  async function readModel(path,tag){
    const stream=await db.requestStream('batchGetDocuments',false,{path},tag??'read-'+(++modelStreamCount));
    if(!(holdFinalStream&&path===contract.manifest.seedPaths[2]&&modelStreamCount>10))stream.emit('end');
    return stream.snapshot;
  }
  class Db{
    _settings={grpcOptions:{'grpc.enable_retries':0}};
    createCallOptions(){return {otherArgs:{headers:{'google-cloud-resource-prefix':database}}};}
    async _retry(name,tag,fn){return fn();}
    async requestStream(name,bidi,request,tag){this.createCallOptions(name);return this._retry(name,tag,async()=>{
      const stream=new EventEmitter();stream.snapshot=snap(request.path);return stream;
    });}
`);
source=once(source,'async get(){return snap(this.path);}','async get(){return readModel(this.path);}');
source=once(source,'return snap(ref.path);','return readModel(ref.path,this._requestTag);');
source=once(source,'    async request(method,request){','    async request(method,request){this.createCallOptions(method);');
const {createDocumentHookHostFixture:fixture}=await import(url(source));
async function cases(x){x.f.enable();for(const row of x.contract.cases){let reply;try{reply={data:await x.f.routes[row.route]({data:row.data})};}catch(error){reply={code:'functions/'+error.code};}x.contract.assertOutcome(row.id,reply);}}

test('full generated intake runtime owns all18 read streams and22 options without extra dispatch or open streams',async()=>{
  const x=await fixture();await cases(x);const report=await x.controller.validate();
  assert.equal(report.observedReadStreams,18);assert.equal(report.observedCallOptions,22);
  const d=x.controller.diagnostic();assert.equal(d.transport.openStreams,0);assert.equal(d.transport.blockedRetries,0);
  assert.equal(x.lines.length,5);assert.equal(x.records.size,3);x.close();assert.equal(x.descriptorCloses(),1);
  assert.equal(x.controller.diagnostic().transport.closed,true);assert.equal(x.controller.diagnostic().processShutdownProven,false);
});

test('final snapshot content alone cannot accept an unclosed native-shaped read stream',async()=>{
  const x=await fixture({holdFinalStream:true});await cases(x);await assert.rejects(x.controller.validate());
  assert.ok(x.controller.diagnostic().transport.openStreams>0);assert.throws(()=>x.close());
  assert.equal(x.controller.diagnostic().transport.closed,false);assert.equal(x.descriptorCloses(),1);
});

test('same generated runtime and transport complete the actual callable HTTP client receipt path',async()=>{
  const file=new URL('./package6-document-intake-runtime-http.test.mjs',import.meta.url),body=fs.readFileSync(file,'utf8');
  assert.equal(createHash('sha256').update(body).digest('hex'),'58ad7c5a21b2889649591ec6525e2bc3bb7cdffbb2e9df4765d0288a66fdfdf2');
  const start=body.indexOf('\nconst parent='),setup=body.indexOf('\nasync function setup('),end=body.indexOf('\ntest(');
  assert.ok(start>0&&setup>start&&end>setup);
  let composite=body.slice(0,start)+`\nconst {createDocumentHookHostFixture:fixture}=await import(${JSON.stringify(url(source))});`+body.slice(setup,end)+'\nexport {setup};';
  composite=composite.replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>`from '${new URL('../tools/'+name,import.meta.url).href}'`);
  const {setup:prepare}=await import(url(composite)),s=await prepare();
  assert.equal((await s.run()).matched,8);const report=await s.server.validate();
  assert.equal(report.database.observedReadStreams,18);assert.equal(report.database.observedCallOptions,22);
  assert.equal(s.x.lines.length,5);await s.server.close();
  assert.equal(s.x.controller.diagnostic().transport.closed,true);assert.equal(s.x.descriptorCloses(),1);
  assert.deepEqual(s.events,['listen','client-disposed','http-close']);assert.equal(s.server.diagnostic().processShutdownProven,false);
});
