// One composed memory transport, actual application and runtime. No SDK,
// native listener, socket, process, database or filesystem mutation.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {EventEmitter} from 'node:events';
import {buildDocumentInitiationSource} from '../tools/package6-document-initiation-source.mjs';
import {createDocumentIntakeRuntimeHttp} from '../tools/package6-document-intake-runtime-http.mjs';
import {runDocumentServerClientCallableClient} from '../tools/package6-document-server-client-callable-client.mjs';
import {createDocumentServerClientIntakeFixture} from '../tools/package6-document-server-client-intake-fixture.mjs';
const parent=new URL('./package6-document-intake-runtime-controller.test.mjs',import.meta.url),text=fs.readFileSync(parent,'utf8');
assert.equal(createHash('sha256').update(text).digest('hex'),'bd477af7da0fb0294eac400e02f48dc2c0c080ce572c5feca19caeeb397fc58c');
const cut=text.indexOf('\nasync function run(x,row)');assert.ok(cut>0);
let prefix=text.slice(0,cut).replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(parent.href));
prefix=prefix.replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>`from '${new URL('../tools/'+name,import.meta.url).href}'`);
const {fixture}=await import('data:text/javascript;base64,'+Buffer.from(prefix+'\nexport {fixture};').toString('base64'));

async function setup({loseAfterUpdate=false,invalidFinalClock=false}={}){
  const x=await fixture();x.f.enable();const startedAtMs=x.contract.manifest.startedAtMs;
  const contract=createDocumentServerClientIntakeFixture({startedAtMs}),middleware=[],events=[],apps=[];
  let allowed=true,calls=0;
  const express=()=>({disable(){},set(){},use:fn=>middleware.push(fn)});express.raw=()=>()=>{};
  class Listener extends EventEmitter{
    listen(options){events.push('listen');assert.deepEqual(options,{host:'127.0.0.1',port:8099,exclusive:true});queueMicrotask(()=>this.emit('listening'));}
    address(){return{address:'127.0.0.1',port:8099,family:'IPv4'};}
    close(cb){events.push('http-close');cb();}closeIdleConnections(){}closeAllConnections(){}
  }
  class Response extends EventEmitter{
    constructor(resolve){super();this.resolve=resolve;this.parts=[];this.statusCode=200;}
    write(value){this.parts.push(value);return true;}
    end(value){if(value)this.parts.push(value);this.emit('finish');this.resolve({status:this.statusCode,body:JSON.parse(this.parts.join(''))});return this;}
    destroy(){this.emit('close');}
  }
  // Deliberately an injected envelope, not Firebase protocol qualification.
  const onCall=(config,handler)=>async(req,res)=>{
    try{const data=await handler({data:req.body.data});res.statusCode=200;res.end(JSON.stringify({data}));}
    catch(error){res.statusCode=error.code==='permission-denied'?403:error.code==='deadline-exceeded'?504:500;
      res.end(JSON.stringify({error:{code:'functions/'+error.code,message:error.message}}));}
  };
  const server=createDocumentIntakeRuntimeHttp({startedAtMs,runtime:x.controller,bundle:buildDocumentInitiationSource(),
    hostPorts:{...x.f.options,onCall},express,createServer:()=>new Listener(),assertScope:()=>allowed,
    now:()=>invalidFinalClock&&x.controller.diagnostic().phase==='VALIDATED'?NaN:Date.now()});
  await server.start();
  const sdk={getApps:()=>apps,initializeApp(options,name){const app={options,name};apps.push(app);return app;},
    deleteApp:async app=>{apps.splice(apps.indexOf(app),1);events.push('client-disposed');},
    getFunctions:(app,region)=>({app,region}),connectFunctionsEmulator(service,host,port){assert.equal(host,'127.0.0.1');assert.equal(port,8099);},
    httpsCallable(service,route){return async data=>{
      calls++;const body=Buffer.from(JSON.stringify({data}));
      const result=await new Promise(resolve=>{
        const req={method:'POST',url:'/pal-safety-hub-staging/us-central1/'+route,body,
          socket:{remoteAddress:'127.0.0.1',localAddress:'127.0.0.1',localPort:8099},
          headers:{host:'127.0.0.1:8099','content-type':'application/json','content-length':String(body.length)},destroy(){}};
        middleware[1](req,new Response(resolve));
      });
      if(loseAfterUpdate&&calls===2)allowed=false;
      if(result.body.error)throw Object.assign(Error(result.body.error.message),{code:result.body.error.code});
      return result.body;
    };}};
  return{x,contract,server,events,apps,calls:()=>calls,run:()=>runDocumentServerClientCallableClient({sdk,contract,
    takeServerReceipt:server.takeServerReceipt,assertScope:()=>allowed,now:Date.now})};
}

test('actual eight-case intake connects callable, HTTP receipts, client driver and complete runtime before closure',async()=>{
  const s=await setup(),report=await s.run();assert.equal(report.matched,8);assert.equal(report.appDisposed,true);
  const result=await s.server.validate();assert.equal(result.serverReceipts,8);assert.equal(result.database.applicationWrites,1);
  s.contract.assertFinalSnapshots([...s.x.records].map(([path,data])=>({path,data})),v=>v instanceof s.x.Timestamp);
  assert.equal(s.x.lines.length,5);assert.equal(s.x.events.filter(x=>x==='model-rollback-request').length,2);
  await s.server.close();assert.equal(s.x.descriptorCloses(),1);assert.equal(s.server.diagnostic().unsafe,false);
  assert.deepEqual(s.events,['listen','client-disposed','http-close']);assert.equal(s.server.diagnostic().processShutdownProven,false);
});

test('authority loss after committed HTTP response cannot qualify a receipt or send the next case',async()=>{
  const s=await setup({loseAfterUpdate:true});await assert.rejects(s.run());assert.equal(s.calls(),2);
  assert.equal(s.apps.length,0);assert.equal(s.x.lines.length,5);assert.equal(s.x.ledger.diagnostic().applicationWrites,1);
  await assert.rejects(s.server.validate());await assert.rejects(s.server.close());assert.equal(s.x.descriptorCloses(),1);
  assert.equal(s.server.diagnostic().pairedReceipts,1);assert.equal(s.server.diagnostic().cleanupReady,false);
});

test('invalid final clock cannot turn completed database validation into an accepted HTTP result',async()=>{
  const s=await setup({invalidFinalClock:true});await s.run();await assert.rejects(s.server.validate());
  assert.equal(s.x.controller.diagnostic().phase,'VALIDATED');assert.equal(s.server.diagnostic().phase,'FAILED');
  await assert.rejects(s.server.close());assert.equal(s.x.descriptorCloses(),1);
});
