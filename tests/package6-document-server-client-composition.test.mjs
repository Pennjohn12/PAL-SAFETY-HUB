// Model composition only: no real SDK, listener, socket, emulator or cloud.
import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {buildDocumentInitiationSource} from '../tools/package6-document-initiation-source.mjs';
import {createDocumentServerFixture} from './helpers/package6-document-server-fixture.mjs';
import {createDocumentServerClientCallableBridge} from '../tools/package6-document-server-client-callable-bridge.mjs';
import {createDocumentServerClientIntakeFixture} from '../tools/package6-document-server-client-intake-fixture.mjs';
import {createDocumentServerClientHttpHost} from '../tools/package6-document-server-client-http-host.mjs';
import {runDocumentServerClientCallableClient} from '../tools/package6-document-server-client-callable-client.mjs';

test('all new seams compose with the actual44 application and finite eight-case contract using injected transport/SDK only',async()=>{
  const f=createDocumentServerFixture(),contract=createDocumentServerClientIntakeFixture({startedAtMs:Date.now()});
  f.rows.clear();for(const {path,data}of contract.seedEntries(f.options.Timestamp))f.rows.set(path,data);f.enable();
  const wrapper=(config,handler)=>async(req,res)=>{
    try{const data=await handler({data:req.body.data});res.statusCode=200;res.end(JSON.stringify({modelData:data}));}
    catch(error){res.statusCode=error.code==='deadline-exceeded'?504:403;res.end(JSON.stringify({modelCode:'functions/'+error.code,modelMessage:error.message}));}
  };
  const bridge=createDocumentServerClientCallableBridge({bundle:buildDocumentInitiationSource(),hostPorts:{...f.options,onCall:wrapper},cases:contract.cases});
  const middleware=[],express=()=>({disable(){},set(){},use(fn){middleware.push(fn);}});express.raw=()=>()=>{};
  class Server extends EventEmitter{
    listen(){queueMicrotask(()=>this.emit('listening'));}address(){return {address:'127.0.0.1',port:8099,family:'IPv4'};}
    close(fn){fn();}closeIdleConnections(){}closeAllConnections(){}
  }
  const http=createDocumentServerClientHttpHost({express,createServer:()=>new Server(),bridge,cases:contract.cases,assertScope:()=>true});
  const apps=[];
  const sdk={getApps:()=>apps,initializeApp(options,name){const app={options,name};apps.push(app);return app;},
    async deleteApp(app){apps.splice(apps.indexOf(app),1);},getFunctions:app=>({app}),connectFunctionsEmulator(fn,host,port){assert.equal(host,'127.0.0.1');assert.equal(port,8099);},
    httpsCallable(fn,route){return data=>new Promise((resolve,reject)=>{
      const raw=Buffer.from(JSON.stringify({data}));
      const req={body:raw,method:'POST',url:bridge.paths[route],socket:{remoteAddress:'127.0.0.1',localAddress:'127.0.0.1',localPort:8099},
        headers:{host:'127.0.0.1:8099','content-type':'application/json','content-length':String(raw.length)},destroy(){reject(Error('model-request-destroyed'));}};
      class Response extends EventEmitter{
        write(){throw Error('model-unexpected-chunk');}
        end(value){this.emit('finish');const row=JSON.parse(value);if(row.modelCode)reject(Object.assign(Error(row.modelMessage),{code:row.modelCode}));else resolve({data:row.modelData});}
        destroy(){this.emit('close');reject(Error('model-response-destroyed'));}
      }
      middleware[1](req,new Response());
    });}
  };
  await http.start();
  const result=await runDocumentServerClientCallableClient({sdk,contract,takeServerReceipt:http.takeServerReceipt,assertScope:()=>true});
  assert.equal(result.matched,8);assert.equal(result.appDisposed,true);assert.equal(result.nativeQualified,false);
  contract.assertFinalSnapshots([...f.rows].map(([path,data])=>({path,data})),value=>value instanceof f.options.Timestamp);
  assert.equal(f.mutations.length,1);assert.equal(bridge.diagnostic().completed,8);
  bridge.close();await http.stop();assert.equal(http.diagnostic().state,'CLOSED');assert.equal(contract.diagnostic().complete,true);
});
