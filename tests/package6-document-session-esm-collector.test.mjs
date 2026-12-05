// Actual owned collector/attachment code linked ONLY to fake module/HTTP ports.
// VM synthetic namespaces model exports; retained SDK is read as text, never
// imported/evaluated. No real module hooks, timers, HTTP or native SDK execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {EventEmitter,once} from 'node:events';
import {PassThrough} from 'node:stream';
import {verifyRetainedSourceIdentity} from '../tools/package6-retained-source-identity.mjs';
import {createDocumentSessionTransportAssociation} from '../tools/package6-document-session-transport-association-source.mjs';
const sourcePath=new URL('../tools/package6-document-session-esm-source-guard.mjs',import.meta.url);
const retained=JSON.parse(fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r04/retained-source.json','utf8'));
const root=retained.root,folder='.pnpm/node-fetch@3.3.2/node_modules/node-fetch/src/';
const asUrl=relative=>pathToFileURL(path.win32.join(root,relative)).href;
const entry=asUrl(folder+'index.js');
const denied={message:'P6_DOCUMENT_SESSION_ESM_SOURCE_DENIED'};
const uri='https://storage.googleapis.com/upload/synthetic?upload_id=synthetic-session';
const target='https://storage.googleapis.com/upload/storage/v1/b/synthetic-source/o?uploadType=resumable';
const requestBody='{"metadata":{"palSecurityStatus":"quarantine"}}';
const packagePaths={
  'data-uri-to-buffer':'.pnpm/data-uri-to-buffer@4.0.1/node_modules/data-uri-to-buffer/dist/index.js',
  'fetch-blob':'.pnpm/fetch-blob@3.2.0/node_modules/fetch-blob/index.js',
  'fetch-blob/file.js':'.pnpm/fetch-blob@3.2.0/node_modules/fetch-blob/file.js',
  'fetch-blob/from.js':'.pnpm/fetch-blob@3.2.0/node_modules/fetch-blob/from.js',
  'formdata-polyfill/esm.min.js':'.pnpm/formdata-polyfill@4.0.10/node_modules/formdata-polyfill/esm.min.js',
  'node-domexception':'.pnpm/node-domexception@1.0.0/node_modules/node-domexception/index.js'
};
async function fixture(options={}){
  const f={registered:0,deregistered:0,imports:0,sends:0,canceled:0,visited:new Set(),models:[]};
  class Request extends EventEmitter {write(){return true;}end(){this.emit('finish');return this;}destroy(error){this.emit('error',error);this.emit('close');return this;}}
  class Incoming extends EventEmitter {constructor(){super();this.statusCode=200;this.rawHeaders=['Location',uri];}}
  class Body {get body(){return this.stream;}get bodyUsed(){return false;}}
  class Response extends Body {get status(){return 200;}get url(){return target;}get headers(){throw Error('must-not-read-header-proxy');}get redirected(){return false;}}
  f.Response=Response;
  const https={request(address,config){assert.equal(address,target);assert.equal(config.method,'POST');f.sends++;return new Request();}};
  const originalRequest=https.request;
  const fetch=async(url,config)=>{
    const request=https.request(url.href??url,{method:config.method});
    const response=await new Promise(resolve=>{
      request.on('response',incoming=>{
        const response=new Response();response.stream=new PassThrough();f.response=response;
        incoming.emit('end');incoming.emit('close');request.emit('close');resolve(response);
      });request.write(Buffer.from(config.body));request.end();queueMicrotask(()=>request.emit('response',new Incoming()));
    });
    const closed=once(response.stream,'close');response.stream.end();response.stream.resume();await closed;return response;
  };
  class Hook {
    constructor(callbacks){this.resolve=callbacks.resolve;this.load=callbacks.load;Object.freeze(this);}
    deregister(){assert.equal(this,f.hook);f.deregistered++;if(options.deregisterFailure)throw Error('private hook detail');}
  }
  const moduleApi={_cache:Object.create(null),prototype:{},registerHooks(callbacks){f.registered++;f.hook=new Hook(callbacks);return f.hook;}};
  const loader={
    load(filename,parent,isMain){assert.equal(this,moduleApi);assert.equal(parent,null);assert.equal(isMain,false);const exports={};moduleApi._cache[filename]=Object.assign(Object.create(moduleApi.prototype),{filename,loaded:true,exports});return exports;},
    assertCurrent(){return true;}
  };
  const sdkNamespace=new vm.SyntheticModule(['default','Response'],function(){this.setExport('default',fetch);this.setExport('Response',options.badResponse?function Wrong(){}:Response);});
  await sdkNamespace.link(()=>{throw Error('synthetic namespace cannot import');});await sdkNamespace.evaluate();
  async function linkModule(values){const m=new vm.SyntheticModule(Object.keys(values),function(){for(const [key,value]of Object.entries(values))this.setExport(key,value);});await m.link(()=>{});await m.evaluate();return m;}
  function resolve(spec,from,to,format){
    const result=f.hook.resolve(spec,{parentURL:from,conditions:['node','import'],importAttributes:{}},()=>({url:to,format}));assert.equal(result.url,to);
  }
  function walk(url){
    if(f.visited.has(url))return;f.visited.add(url);
    const format=url.startsWith('node:')?'builtin':url.endsWith('/streams.cjs')||url.includes('/node-domexception/')?'commonjs':'module';
    const bytes=format==='builtin'?null:fs.readFileSync(fileURLToPath(url));
    if(options.skipLoad&&url.endsWith('/headers.js'))return;
    const source=format==='commonjs'?null:bytes;
    f.hook.load(url,{format,conditions:['node','import'],importAttributes:{}},()=>({format,source}));
    if(format!=='module')return;
    // Exact retained static import syntax, text only; no SDK statement executed.
    for(const match of bytes.toString('utf8').matchAll(/^\s*import\s+(?:(?:[^'";]+?)\s+from\s+)?(['"])([^'"]+)\1\s*;?/gm)){
      const spec=match[2];const builtin=spec.startsWith('node:')||['fs','path','stream','buffer','util'].includes(spec);
      const child=builtin?(spec.startsWith('node:')?spec:'node:'+spec):spec.startsWith('.')?new URL(spec,url).href:asUrl(packagePaths[spec]);
      const childFormat=builtin?'builtin':child.endsWith('/streams.cjs')||child.includes('/node-domexception/')?'commonjs':'module';
      resolve(spec,url,child,childFormat);walk(child);
    }
  }
  let gateResolve;
  const gate=options.pending?new Promise(resolve=>{gateResolve=resolve;}):null;
  const code=new vm.SourceTextModule(fs.readFileSync(sourcePath,'utf8'),{identifier:sourcePath.href,initializeImportMeta(meta){meta.url=sourcePath.href;},
    async importModuleDynamically(specifier){
      f.imports++;assert.equal(specifier,entry);if(gate)await gate;if(options.importFailure)throw Error('private import detail');
      resolve(specifier,sourcePath.href,entry,'module');walk(entry);return sdkNamespace;
    }});
  await code.link(async spec=>{
    if(spec==='node:module')return linkModule({default:moduleApi});
    if(spec==='node:https')return linkModule({default:https});
    if(spec==='node:http')return linkModule({ClientRequest:Request,IncomingMessage:Incoming});
    if(spec.endsWith('/package6-retained-source-identity.mjs'))return linkModule({verifyRetainedSourceIdentity});
    if(spec.endsWith('/package6-document-session-transport-association-source.mjs'))return linkModule({createDocumentSessionTransportAssociation});
    assert.ok(spec.startsWith('node:'));return linkModule(await import(spec));
  });await code.evaluate();
  const guard=code.namespace.prepareDocumentSessionEsmSourceGuard({retained,loader,moduleApi});guard.preloadCjs();
  Object.assign(f,{guard,moduleApi,https,originalRequest,release:gateResolve});
  f.lifecycle={now:()=>0,schedule:()=>Object.freeze({}),cancel:()=>{f.canceled++;},deadlineMs:50,maxBodyBytes:1024};
  f.attach=lease=>lease.attachTransport({url:target,body:requestBody,lifecycle:f.lifecycle});
  return f;
}

test('actual owned collector connects the complete source graph to existing transport and closes its own hook',async()=>{
  const f=await fixture(),lease=await f.guard.collectExports();assert.equal(lease.assertCurrent(),true);
  assert.equal(f.guard.diagnostic().loadedFiles,19);const transport=f.attach(lease),url=new URL(target);
  const config={method:'POST',body:requestBody,redirect:'error',signal:transport.signal,compress:false,size:1024,responseType:'unknown'};
  const response=await transport.fetch(url,config);assert.equal(response,f.response);
  Object.assign(response,{config:{...config,url},data:''});transport.observeGaxiosResponse(response);transport.observeFileReturn([uri]);transport.close();lease.close();
  assert.equal(f.https.request,f.originalRequest);assert.equal(f.registered,1);assert.equal(f.deregistered,1);assert.equal(f.imports,1);assert.equal(f.sends,1);assert.equal(f.canceled,1);
  const d=f.guard.diagnostic();assert.equal(d.collected,true);assert.equal(d.closed,true);assert.equal(d.hookClosed,true);assert.equal(d.hookInstalled,false);
  for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady','exportProvenance','allocationProvenance'])assert.equal(d[key],false);
  assert.equal(JSON.stringify(d).includes(uri),false);
});

test('captured export drift denies attachment without invoking changed getters and still retires only the owned hook',async()=>{
  const f=await fixture(),lease=await f.guard.collectExports();let calls=0;
  Object.defineProperty(f.Response.prototype,'status',{get(){calls++;return 200;},configurable:true});
  assert.throws(()=>f.attach(lease),denied);assert.equal(calls,0);assert.equal(f.sends,0);assert.throws(()=>lease.close(),denied);assert.equal(f.deregistered,1);assert.equal(f.guard.diagnostic().unsafe,true);
});

test('import failure is sanitized, consumes collection and closes the owned hook without retry',async()=>{
  const f=await fixture({importFailure:true});await assert.rejects(f.guard.collectExports(),denied);
  await assert.rejects(f.guard.collectExports(),denied);assert.equal(f.imports,1);assert.equal(f.registered,1);assert.equal(f.deregistered,1);assert.equal(f.guard.diagnostic().collected,false);
});

test('incomplete observed graph cannot qualify a returned namespace',async()=>{
  const f=await fixture({skipLoad:true});await assert.rejects(f.guard.collectExports(),denied);assert.equal(f.guard.diagnostic().collected,false);assert.equal(f.deregistered,1);assert.equal(f.sends,0);
});

test('namespace constructors must preserve the actual source-supported Response and Body inheritance',async()=>{
  const f=await fixture({badResponse:true});await assert.rejects(f.guard.collectExports(),denied);assert.equal(f.deregistered,1);assert.equal(f.sends,0);
});

test('changed registration function is rejected before registering or importing',async()=>{
  const f=await fixture();f.moduleApi.registerHooks=()=>{throw Error('must not run');};await assert.rejects(f.guard.collectExports(),denied);assert.equal(f.registered,0);assert.equal(f.imports,0);
});

test('failed deregistration remains a separate uncertain closure and is never retried',async()=>{
  const f=await fixture({deregisterFailure:true}),lease=await f.guard.collectExports();assert.throws(()=>lease.close(),denied);assert.throws(()=>lease.close(),denied);
  assert.equal(f.deregistered,1);const d=f.guard.diagnostic();assert.equal(d.closed,false);assert.equal(d.hookInstalled,true);assert.equal(d.unsafe,true);assert.deepEqual([...d.collectorClosure],['HOOK_DEREGISTER_FAILED']);
  assert.throws(()=>f.attach(lease),denied);assert.equal(f.sends,0);
});

test('pending import cannot be declared closed or replaced; late result retains failure and owned close',async()=>{
  const f=await fixture({pending:true}),pending=f.guard.collectExports();assert.equal(f.guard.diagnostic().collectorPending,true);
  assert.throws(()=>f.guard.close(),denied);await assert.rejects(f.guard.collectExports(),denied);f.release();await assert.rejects(pending,denied);
  assert.equal(f.imports,1);assert.equal(f.deregistered,1);assert.equal(f.guard.diagnostic().collected,false);
});

test('invalid attachment consumes its attempt and cannot be replaced with an apparently healthy transport',async()=>{
  const f=await fixture(),lease=await f.guard.collectExports();
  assert.throws(()=>lease.attachTransport({url:target,body:requestBody,lifecycle:{...f.lifecycle,bodyPrototype:{}}}),denied);
  assert.throws(()=>f.attach(lease),denied);assert.equal(f.sends,0);assert.equal(f.guard.diagnostic().attachmentAttempted,true);
  assert.throws(()=>lease.close(),denied);assert.equal(f.deregistered,1);
});

test('failed transport closure remains failed even after the owned source hook closes',async()=>{
  const f=await fixture(),lease=await f.guard.collectExports(),transport=f.attach(lease);
  assert.throws(()=>transport.close(),{message:'P6_DOCUMENT_SESSION_TRANSPORT_DENIED'});assert.equal(transport.diagnostic().closed,true);
  assert.throws(()=>lease.close(),denied);assert.equal(f.guard.diagnostic().unsafe,true);assert.equal(f.guard.diagnostic().primary,'TRANSPORT_FAILED');
  assert.equal(f.deregistered,1);assert.equal(f.guard.diagnostic().closed,true);assert.equal(f.sends,0);
});
test('settled failed import can finalize source closure without erasing unsafe failure',async()=>{
 const f=await fixture({importFailure:true});await assert.rejects(f.guard.collectExports(),denied);
 assert.throws(()=>f.guard.close(),denied);assert.equal(f.guard.diagnostic().closed,true);assert.equal(f.guard.diagnostic().unsafe,true);assert.equal(f.guard.diagnostic().hookInstalled,false);assert.equal(f.deregistered,1);
});
test('source close cannot bypass an admitted lease owned hook',async()=>{
 const f=await fixture(),lease=await f.guard.collectExports();assert.throws(()=>f.guard.close(),denied);
 assert.equal(f.guard.diagnostic().closed,false);assert.equal(f.guard.diagnostic().hookInstalled,true);
 assert.throws(()=>lease.close(),denied);assert.equal(f.deregistered,1);assert.equal(f.guard.diagnostic().hookInstalled,false);assert.equal(f.guard.diagnostic().unsafe,true);
});
