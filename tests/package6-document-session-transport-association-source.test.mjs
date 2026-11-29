// New owned-event/identity boundary with memory ports only; no dependency
// evaluation, native HTTP, SDK or previous full-journey suite invocation.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {EventEmitter, once} from 'node:events';
import {PassThrough} from 'node:stream';
import {createDocumentSessionTransportAssociation as prepare} from '../tools/package6-document-session-transport-association-source.mjs';
const url='https://storage.googleapis.com/upload/storage/v1/b/synthetic-source/o?uploadType=resumable';
const uri='https://storage.googleapis.com/upload/synthetic?upload_id=private-session';
const body='{"metadata":{"palSecurityStatus":"quarantine"}}';
const denied={message:'P6_DOCUMENT_SESSION_TRANSPORT_DENIED'};
const hash=b=>createHash('sha256').update(b).digest('hex');
test('pinned outgoing source confirms end(chunk) bypasses public write while retained fetch pipelines its body',()=>{
  const outgoing=process.binding('natives')['_http_outgoing'];
  assert.equal(hash(outgoing),'08ede2bcbf102741bbd09dd275f813683af7cc8d2b37237ae9602d33c0cd0762');
  const end=outgoing.slice(outgoing.indexOf('OutgoingMessage.prototype.end = function end'));
  assert.ok(end.includes('write_(this, chunk, encoding, null, true);'));
  const source=fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/node-fetch@3.3.2/node_modules/node-fetch/src/body.js','utf8');
  assert.equal(hash(source),'d020a3939fb74cc090b9f1bbbc9c911ca08bb63ea4ddf7f7e51fd7a9c727809d');assert.ok(source.includes('await pipeline(body, dest);'));
});
class Incoming extends EventEmitter {constructor(){super();this.statusCode=200;this.rawHeaders=['Date','fixture-only','Location',uri];}}
class BodyShape {get body(){return this.stream;}}
class ResponseShape extends BodyShape {get headers(){throw Error('UNKNOWN_HEADER_GETTER_MUST_NOT_RUN');}}
function lifecycle(){
  const state={now:0,callback:null,handle:Object.freeze({}),scheduled:0,canceled:0};
  const ports={bodyPrototype:BodyShape.prototype,now:()=>state.now,
    schedule:(callback,ms)=>{assert.equal(ms,50);state.scheduled++;state.callback=callback;return state.handle;},
    cancel:handle=>{assert.equal(handle,state.handle);state.canceled++;},deadlineMs:50,maxBodyBytes:1024};
  return {state,ports};
}
class Request extends EventEmitter {
  write(...args){(this.forwardedWrites??=[]).push(args);this.onNativeWrite?.(...args);return this.backpressure??true;}
  end(...args){this.forwardedEnd=args;if(!this.omitFinish)this.emit('finish');return this;}
  destroy(error){this.destroyed=true;this.emit('error',error);if(this.incoming){this.incoming.emit('aborted');this.incoming.emit('close');}this.emit('close');return this;}
}
function fixture(options={}){
  const f={sends:0,reads:0,events:[],last:null};
  const transport={request(address,config){f.sends++;assert.equal(address,url);assert.equal(config.method,'POST');f.last=new Request();Object.assign(f.last,options.requestState??{});return f.last;}};
  const original=Object.getOwnPropertyDescriptor(transport,'request');
  const fetch=async(target,config)=>{
    const request=transport.request(typeof target==='string'?target:target.href,{method:config.method});
    const response=await new Promise((resolve,reject)=>{
      request.on('error',reject);
      request.on('response',incoming=>{
        if(request.destroyed)return;
        f.events.push('fetch-response');f.reads++;
        if(options.mutateAfterCapture)incoming.rawHeaders[3]+='-changed';
        const result=new ResponseShape();result.stream=new PassThrough();f.nativeResult=result;f.body=result.stream;
        if(options.complete!==false){incoming.emit('end');incoming.emit('close');request.emit('close');}
        resolve(result);
      });
      if(options.writeRequest)options.writeRequest(request,config);
      else {request.write(Buffer.from(config.body));request.end();}
      queueMicrotask(()=>{
        const incoming=new Incoming();request.incoming=incoming;f.incoming=incoming;
        options.beforeResponse?.(incoming);
        request.emit('response',incoming);
      });
    });
    if(!options.bodyPending){const closed=once(response.stream,'close');response.stream.end();response.stream.resume();await closed;}
    if(options.secondSend)transport.request(url,{method:'POST'});
    if(options.returnGate)await options.returnGate;
    return response;
  };
  f.transport=transport;f.original=original;
  f.clock=lifecycle();options.alterClock?.(f.clock);f.lifecycle=f.clock.ports;
  f.guard=prepare({transport,fetch,url,body,requestPrototype:Request.prototype,incomingPrototype:Incoming.prototype,responsePrototype:ResponseShape.prototype,lifecycle:f.lifecycle});
  f.target=new URL(url);f.config={method:'POST',body,redirect:'error',signal:f.guard.signal,compress:false,size:1024,responseType:'unknown'};
  f.run=()=>f.guard.fetch(f.target,f.config);
  f.gaxios=result=>{Object.assign(result,{config:{...f.config,url:f.target},data:''});return f.guard.observeGaxiosResponse(result);};
  f.complete=()=>{f.incoming.emit('end');f.incoming.emit('close');f.last.emit('close');};
  return f;
}

test('pinned retained source supports send-before-listener capture and unchanged fetch/Gaxios response identity',()=>{
  const base='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/';
  const index=fs.readFileSync(base+'node-fetch@3.3.2/node_modules/node-fetch/src/index.js','utf8');
  assert.equal(hash(index),'e0a76062a308610126191bb288925470a2fb84fbbe5c913b444165d64fd9c4b5');
  const sent=index.indexOf('const request_ = send(parsedURL.toString(), options);'),listener=index.indexOf("request_.on('response', response_ => {");
  assert.ok(sent>0&&listener>sent);assert.ok(index.indexOf('fromRawHeaders(response_.rawHeaders)',listener)>listener);
  const gaxios=fs.readFileSync(base+'gaxios@7.3.1/node_modules/gaxios/build/cjs/src/gaxios.js','utf8');
  assert.equal(hash(gaxios),'dd3f86c42823271c5424faec676cfd1e29b0bf4d8f56c8dfc002abd6ac7ca89c');
  assert.ok(gaxios.includes('const res = (await fetchImpl(config.url, preparedOpts));'));
  assert.ok(gaxios.includes('return Object.assign(res, { config, data });'));
});

test('one POST binds original raw event to the same Response and File URI without native getter access',async()=>{
  const f=fixture(),result=await f.run();assert.equal(result,f.nativeResult);
  const projected=f.gaxios(result);assert.deepEqual(projected,{status:200,locationHeaders:[{name:'Location',value:uri}]});
  const returned=[uri];assert.equal(f.guard.observeFileReturn(returned),returned);
  assert.equal(f.sends,1);assert.equal(f.reads,1);f.guard.close();
  assert.deepEqual(Object.getOwnPropertyDescriptor(f.transport,'request'),f.original);
  const d=f.guard.diagnostic();assert.equal(d.modelAssociationMatched,true);assert.equal(d.ownedListeners,0);
  assert.equal(d.requestClosed,true);assert.equal(d.incomingEnded,true);assert.equal(d.incomingClosed,true);
  for(const k of ['nativeQualified','executionReady','ownershipCredit','cleanupReady','nativeProvenanceProven','responseBodyClosureProven'])assert.equal(d[k],false);
  assert.equal(JSON.stringify(d).includes(uri),false);assert.equal(JSON.stringify(d).includes(body),false);
});

test('request write and end chunks preserve exact bytes, original arguments, callback and backpressure',async()=>{
  const first=Buffer.from(body).subarray(0,12),rest=Buffer.from(body).subarray(12),callback=()=>{};let returned;
  const f=fixture({requestState:{backpressure:false},writeRequest(request){
    returned=request.write(first,'utf8',callback);assert.equal(request.end(rest),request);
  }});
  const response=await f.run();assert.equal(returned,false);assert.equal(f.last.forwardedWrites[0][0],first);assert.equal(f.last.forwardedWrites[0][2],callback);assert.equal(f.last.forwardedEnd[0],rest);
  f.gaxios(response);f.guard.observeFileReturn([uri]);f.guard.close();const d=f.guard.diagnostic();
  assert.equal(d.requestWrites,2);assert.equal(d.requestBytes,Buffer.byteLength(body));assert.equal(d.requestEndCalls,1);assert.equal(d.requestFinished,true);assert.equal(d.modelRequestBytesMatched,true);
  assert.equal(d.requestBodyWireProven,false);assert.equal(Object.hasOwn(f.last,'write'),false);assert.equal(Object.hasOwn(f.last,'end'),false);
});

test('wrong, excessive, partial, unknown or wrongly encoded body is rejected before that chunk reaches request methods',async()=>{
  for(const send of [r=>r.write(Buffer.from('wrong')),r=>r.end(Buffer.from(body+'excess')),r=>r.end(),r=>r.write(new Uint8Array([1])),r=>r.write(body,'hex')]){
    const f=fixture({writeRequest:send});await assert.rejects(f.run(),denied);assert.equal(f.last.forwardedWrites,undefined);assert.equal(f.last.forwardedEnd,undefined);assert.equal(f.sends,1);assert.equal(f.guard.diagnostic().modelRequestBytesMatched,false);assert.throws(()=>f.guard.close(),denied);
  }
});

test('a second end or write after end never dispatches another body operation',async()=>{
  for(const send of [r=>r.end(),r=>r.write('second')]){
    const f=fixture({writeRequest(r){r.write(Buffer.from(body));r.end();send(r);}});await assert.rejects(f.run(),denied);
    assert.equal(f.last.forwardedWrites.length,1);assert.equal(f.guard.diagnostic().requestEndCalls,1);assert.equal(f.sends,1);assert.throws(()=>f.guard.close(),denied);
  }
});

test('post-forward buffer mutation and nested body calls retain failure without a successful association',async()=>{
  for(const mode of ['mutation','reentry']){
    const f=fixture({requestState:{onNativeWrite(chunk){if(mode==='mutation')chunk[0]^=1;else assert.throws(()=>this.write(Buffer.from(body)),denied);}}});
    await assert.rejects(f.run(),denied);assert.equal(f.last.forwardedWrites.length,1);assert.equal(f.guard.diagnostic().modelRequestBytesMatched,false);assert.throws(()=>f.guard.close(),denied);
  }
});

test('buffer mutation after write or after finish cannot inherit the original byte match',async()=>{
  for(const phase of ['before-end','after-finish']){
    let bytes;
    const f=fixture({writeRequest(request){bytes=Buffer.from(body);request.write(bytes);if(phase==='before-end')bytes[0]^=1;request.end();}});
    if(phase==='before-end')await assert.rejects(f.run(),denied);
    else {const response=await f.run();bytes[0]^=1;assert.throws(()=>f.gaxios(response),denied);}
    assert.equal(f.guard.diagnostic().modelRequestBytesMatched,false);assert.equal(f.sends,1);assert.throws(()=>f.guard.close(),denied);
  }
});

test('missing, early or repeated finish cannot substitute for one complete original request body',async()=>{
  const missing=fixture({requestState:{omitFinish:true}}),response=await missing.run();assert.throws(()=>missing.gaxios(response),denied);assert.throws(()=>missing.guard.close(),denied);
  for(const send of [r=>r.emit('finish'),r=>{r.write(Buffer.from(body));r.end();r.emit('finish');}]){
    const f=fixture({writeRequest:send});await assert.rejects(f.run(),denied);assert.equal(f.guard.diagnostic().modelRequestBytesMatched,false);assert.throws(()=>f.guard.close(),denied);
  }
});

test('body hook replacement is retained as uncertain closure and never overwritten',async()=>{
  const f=fixture(),response=await f.run(),replacement=()=>false;Object.defineProperty(f.last,'write',{value:replacement,writable:true,configurable:true});
  assert.throws(()=>f.gaxios(response),denied);assert.throws(()=>f.guard.close(),denied);assert.equal(f.last.write,replacement);assert.equal(f.guard.diagnostic().closed,false);
  assert.ok(f.guard.diagnostic().closureFailures.includes('REQUEST_BODY_RESTORE_COLLISION'));
});

test('bounded chunk count rejects the seventeenth segment without forwarding it',async()=>{
  const f=fixture({writeRequest(r){for(const byte of Buffer.from(body))r.write(Buffer.from([byte]));r.end();}});
  await assert.rejects(f.run(),denied);assert.equal(f.last.forwardedWrites.length,16);assert.equal(f.guard.diagnostic().requestBytes,16);assert.equal(f.sends,1);assert.throws(()=>f.guard.close(),denied);
});

test('duplicate raw Location is rejected before native-style normalization callback and no resend occurs',async()=>{
  const f=fixture({beforeResponse:r=>r.rawHeaders.push('LOCATION',uri)});
  await assert.rejects(f.run(),denied);assert.equal(f.sends,1);assert.equal(f.reads,0);
  assert.equal(f.guard.diagnostic().modelAssociationMatched,false);assert.equal(f.guard.diagnostic().destroyCalled,true);
  assert.throws(()=>f.guard.close(),denied);assert.equal(f.guard.diagnostic().closed,true);
  assert.deepEqual(Object.getOwnPropertyDescriptor(f.transport,'request'),f.original);
});

test('raw array mutation, different Gaxios object/config or different File URI cannot fabricate association',async()=>{
  const mutation=fixture({mutateAfterCapture:true});await assert.rejects(mutation.run(),denied);assert.throws(()=>mutation.guard.close(),denied);
  for(const change of ['response','config-url','config-body','file']){
    const f=fixture(),response=await f.run();
    if(change==='response')assert.throws(()=>f.gaxios(new ResponseShape()),denied);
    else if(change==='config-url'||change==='config-body'){
      response.config={method:'POST',body:change==='config-body'?'changed':body,url:change==='config-url'?new URL(url):f.target};
      assert.throws(()=>f.guard.observeGaxiosResponse(response),denied);
    }else {f.gaxios(response);assert.throws(()=>f.guard.observeFileReturn([uri+'-wrong']),denied);}
    assert.equal(f.guard.diagnostic().modelAssociationMatched,false);assert.throws(()=>f.guard.close(),denied);
  }
});

test('second send or fetch, foreign request and redirect-follow settings stop before another transport dispatch',async()=>{
  const repeated=fixture({secondSend:true});await assert.rejects(repeated.run(),denied);assert.equal(repeated.sends,1);assert.throws(()=>repeated.guard.close(),denied);
  const f=fixture(),result=await f.run();f.gaxios(result);f.guard.observeFileReturn([uri]);
  await assert.rejects(f.run(),denied);assert.equal(f.sends,1);assert.throws(()=>f.guard.close(),denied);
  const foreign=fixture();assert.throws(()=>foreign.transport.request(url,{method:'POST'}),denied);assert.equal(foreign.sends,0);assert.throws(()=>foreign.guard.close(),denied);
  const redirect=fixture();redirect.config.redirect='follow';await assert.rejects(redirect.run(),denied);assert.equal(redirect.sends,0);assert.throws(()=>redirect.guard.close(),denied);
});

test('early close poisons publication, retains owned hooks until request/incoming closure, and records closure separately',async()=>{
  const f=fixture({complete:false}),response=await f.run();f.gaxios(response);f.guard.observeFileReturn([uri]);
  assert.throws(()=>f.guard.close(),denied);assert.equal(f.guard.diagnostic().modelAssociationMatched,false);
  // Owned destroy in the memory port emits aborted/close (no invented end).
  assert.equal(f.guard.diagnostic().incomingEnded,false);assert.equal(f.guard.diagnostic().incomingClosed,true);
  assert.throws(()=>f.guard.close(),denied);const d=f.guard.diagnostic();assert.equal(d.closed,true);
  assert.equal(d.primary,'PENDING_CLOSURE');assert.deepEqual(d.closureFailures,['PENDING_CLOSURE']);
});

test('restoration collision never overwrites a replacement request method',async()=>{
  const f=fixture(),response=await f.run();f.gaxios(response);f.guard.observeFileReturn([uri]);
  const replacement=()=>{};Object.defineProperty(f.transport,'request',{value:replacement,configurable:true});
  assert.throws(()=>f.guard.close(),denied);assert.equal(f.transport.request,replacement);
  assert.equal(f.guard.diagnostic().restoreCollision,true);assert.equal(f.guard.diagnostic().closed,false);
});

test('unknown URL coercion and options getters remain uninvoked',async()=>{
  let calls=0;const f=fixture();f.target={toString(){calls++;return url;}};
  await assert.rejects(f.run(),denied);assert.equal(calls,0);assert.equal(f.sends,0);assert.throws(()=>f.guard.close(),denied);
  const g=fixture();Object.defineProperty(g.config,'redirect',{get(){calls++;return 'error';}});
  await assert.rejects(g.run(),denied);assert.equal(calls,0);assert.equal(g.sends,0);assert.throws(()=>g.guard.close(),denied);
});

test('a second concurrent call cannot settle or restore the first still-pending fetch',async()=>{
  let release;const returnGate=new Promise(r=>release=r),f=fixture({returnGate});
  const first=f.run(),firstRejected=assert.rejects(first,denied);await new Promise(r=>setImmediate(r));
  await assert.rejects(f.run(),denied);assert.equal(f.guard.diagnostic().pending,true);
  assert.throws(()=>f.guard.close(),denied);assert.equal(f.guard.diagnostic().installed,true);
  release();await firstRejected;assert.equal(f.guard.diagnostic().pending,false);
  assert.throws(()=>f.guard.close(),denied);assert.equal(f.guard.diagnostic().closed,true);assert.equal(f.sends,1);
});

test('late use of an old restored guard poisons successors sharing that transport',async()=>{
  const f=fixture(),oldGuard=f.transport.request,response=await f.run();f.gaxios(response);f.guard.observeFileReturn([uri]);f.guard.close();
  const next=prepare({transport:f.transport,fetch:async()=>new ResponseShape(),url,body,
    requestPrototype:Request.prototype,incomingPrototype:Incoming.prototype,responsePrototype:ResponseShape.prototype,lifecycle:lifecycle().ports});
  assert.throws(()=>oldGuard(url,{method:'POST'}),denied);
  await assert.rejects(next.fetch(new URL(url),{method:'POST',body,redirect:'error'}),denied);
  assert.equal(f.sends,1);assert.throws(()=>next.close(),denied);assert.equal(next.diagnostic().closed,true);
});

test('retained body and abort code require continued ownership after the incoming response ends',()=>{
  const base='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/';
  const source=fs.readFileSync(base+'node-fetch@3.3.2/node_modules/node-fetch/src/body.js','utf8');
  assert.equal(hash(source),'d020a3939fb74cc090b9f1bbbc9c911ca08bb63ea4ddf7f7e51fd7a9c727809d');
  assert.ok(source.includes('return this[INTERNALS].stream;'));
  assert.ok(source.includes('if (data.size > 0 && accumBytes + chunk.length > data.size)'));
  assert.ok(source.includes('for await (const chunk of body)'));
  const index=fs.readFileSync(base+'node-fetch@3.3.2/node_modules/node-fetch/src/index.js','utf8');
  assert.ok(index.includes("response_.once('end', () => {\n\t\t\t\t\tsignal.removeEventListener('abort', abortAndFinalize);"));
  assert.ok(index.includes('let body = pump(response_, new PassThrough(), error => {'));
  const gaxios=fs.readFileSync(base+'gaxios@7.3.1/node_modules/gaxios/build/cjs/src/gaxios.js','utf8');
  assert.ok(gaxios.includes('opts.size = options.maxContentLength;'));
  assert.ok(gaxios.includes('opts.signal = AbortSignal.any([opts.signal, timeoutSignal]);'));
});

test('only the owned signal, bounded response size and uncompressed body path are admitted',async()=>{
  for(const [key,value] of [['signal',new AbortController().signal],['size',0],['size',2048],['compress',true],['responseType','stream']]){
    const f=fixture();f.config[key]=value;await assert.rejects(f.run(),denied);
    assert.equal(f.sends,0);assert.equal(f.clock.state.scheduled,0);assert.throws(()=>f.guard.close(),denied);
  }
});

test('same body remains available to the decoder and deadline is retained through body closure and File association',async()=>{
  const f=fixture({bodyPending:true}),response=await f.run();assert.equal(response.stream,f.body);
  assert.equal(f.guard.diagnostic().bodyCaptured,true);assert.equal(f.guard.diagnostic().bodyClosed,false);
  assert.equal(f.clock.state.scheduled,1);assert.equal(f.clock.state.canceled,0);
  const end=new Promise(resolve=>f.body.once('close',resolve));f.body.end('model-body');
  const chunks=[];for await(const chunk of response.stream)chunks.push(chunk);await end;
  assert.equal(Buffer.concat(chunks).toString(),'model-body');
  f.gaxios(response);f.guard.observeFileReturn([uri]);f.guard.close();
  const d=f.guard.diagnostic();assert.equal(d.modelBodyClosureMatched,true);assert.equal(d.bodyClosed,true);
  assert.equal(d.timerActive,false);assert.equal(d.abortCalled,false);assert.equal(f.clock.state.canceled,1);
  assert.equal(d.responseBodyClosureProven,false); // Native instance/clock still unattested.
});

test('deadline cannot mark a pending fetch settled or restore its request hook',async()=>{
  let release;const returnGate=new Promise(r=>release=r),f=fixture({returnGate});
  const run=f.run(),rejected=assert.rejects(run,denied);await new Promise(r=>setImmediate(r));
  f.clock.state.now=50;f.clock.state.callback();assert.equal(f.guard.signal.aborted,true);
  assert.equal(f.guard.diagnostic().pending,true);assert.equal(f.guard.diagnostic().fetchSettled,false);
  assert.throws(()=>f.guard.close(),denied);assert.equal(f.guard.diagnostic().installed,true);
  assert.equal(f.clock.state.canceled,0);release();await rejected;
  assert.throws(()=>f.guard.close(),denied);assert.equal(f.guard.diagnostic().closed,true);
  assert.equal(f.guard.diagnostic().primary,'DEADLINE_EXCEEDED');assert.equal(f.sends,1);
});

test('deadline after incoming end aborts the separate body once without fabricated body end or leaked details',async()=>{
  const f=fixture({bodyPending:true});await f.run();let aborts=0;
  f.guard.signal.addEventListener('abort',()=>aborts++);
  const closed=new Promise(resolve=>f.body.once('close',resolve));
  f.clock.state.now=50;f.clock.state.callback();f.clock.state.callback();await closed;
  assert.equal(aborts,1);assert.equal(f.body.destroyed,true);
  assert.equal(f.guard.diagnostic().incomingEnded,true);assert.equal(f.guard.diagnostic().bodyEnded,false);
  assert.throws(()=>f.guard.close(),denied);const d=f.guard.diagnostic();
  assert.equal(d.closed,true);assert.equal(d.modelBodyClosureMatched,false);assert.equal(d.primary,'DEADLINE_EXCEEDED');
  assert.equal(f.sends,1);assert.equal(f.clock.state.canceled,1);
  assert.equal(JSON.stringify(d).includes(uri),false);assert.equal(JSON.stringify(d).includes(body),false);
});

test('early body closure and clock regression cannot produce success; captured clock ports do not drift',async()=>{
  const premature=fixture({bodyPending:true}),response=await premature.run();premature.gaxios(response);premature.guard.observeFileReturn([uri]);
  const closed=new Promise(resolve=>premature.body.once('close',resolve));
  assert.throws(()=>premature.guard.close(),denied);await closed;
  assert.throws(()=>premature.guard.close(),denied);assert.equal(premature.guard.diagnostic().closed,true);
  assert.equal(premature.guard.diagnostic().primary,'PENDING_CLOSURE');
  const regression=fixture(),r=await regression.run();regression.clock.state.now=-1;
  assert.throws(()=>regression.gaxios(r),denied);assert.throws(()=>regression.guard.close(),denied);
  assert.equal(regression.guard.diagnostic().primary,'CLOCK_FAILED');
  const failure=fixture();failure.lifecycle.cancel=()=>{throw Error('private-cancel-detail');};
  // The prepared object captured its original function; later port mutation cannot change it.
  const result=await failure.run();failure.gaxios(result);failure.guard.observeFileReturn([uri]);failure.guard.close();
  assert.equal(failure.clock.state.canceled,1);
});

test('deadline cancellation failure and recursive close retain failure and never fabricate a closed lease',async()=>{
  const f=fixture({alterClock:c=>{c.ports.cancel=()=>{throw Error('private-cancel-detail');};}}),r=await f.run();f.gaxios(r);f.guard.observeFileReturn([uri]);
  assert.throws(()=>f.guard.close(),denied);const d=f.guard.diagnostic();
  assert.equal(d.closed,false);assert.equal(d.timerActive,true);assert.equal(d.installed,true);
  assert.deepEqual(d.closureFailures,['DEADLINE_CANCEL_FAILED']);assert.equal(d.primary,'DEADLINE_CANCEL_FAILED');
  assert.equal(JSON.stringify(d).includes('private-cancel-detail'),false);
  let reenter;const g=fixture({alterClock:c=>{c.ports.cancel=()=>{assert.throws(()=>reenter(),denied);c.state.canceled++;};}});
  reenter=()=>g.guard.close();const result=await g.run();g.gaxios(result);g.guard.observeFileReturn([uri]);
  assert.throws(()=>g.guard.close(),denied);assert.equal(g.clock.state.canceled,1);
  assert.equal(g.guard.diagnostic().primary,'CLOSE_REENTRY');assert.equal(g.guard.diagnostic().modelAssociationMatched,false);
});

test('early timer callback and elapsed deadline without a callback deny dispatch or publication',async()=>{
  const early=fixture({alterClock:c=>{c.ports.schedule=callback=>{callback();return c.state.handle;};}});
  await assert.rejects(early.run(),denied);assert.equal(early.sends,0);
  assert.throws(()=>early.guard.close(),denied);assert.equal(early.clock.state.canceled,1);
  assert.equal(early.guard.diagnostic().primary,'EARLY_DEADLINE_CALLBACK');
  const elapsed=fixture(),r=await elapsed.run();elapsed.clock.state.now=50;
  assert.throws(()=>elapsed.gaxios(r),denied);assert.equal(elapsed.guard.diagnostic().deadlineExpired,true);
  assert.throws(()=>elapsed.guard.close(),denied);assert.equal(elapsed.sends,1);
});

test('a body returned after deadline is still captured and closed before owned hooks can be released',async()=>{
  let release;const returnGate=new Promise(r=>release=r),f=fixture({returnGate,bodyPending:true});
  const pending=f.run(),rejected=assert.rejects(pending,denied);await new Promise(r=>setImmediate(r));
  f.clock.state.now=50;f.clock.state.callback();assert.equal(f.guard.diagnostic().bodyCaptured,false);
  assert.throws(()=>f.guard.close(),denied);assert.equal(f.guard.diagnostic().installed,true);
  const closed=new Promise(resolve=>f.body.once('close',resolve));release();await rejected;await closed;
  assert.equal(f.guard.diagnostic().bodyCaptured,true);assert.equal(f.guard.diagnostic().bodyDestroyed,true);
  assert.equal(f.guard.diagnostic().bodyEnded,false);assert.throws(()=>f.guard.close(),denied);
  assert.equal(f.guard.diagnostic().closed,true);assert.equal(f.clock.state.canceled,1);
});

test('changed Body getter is rejected without invoking it, and same-version decoder controls cannot drift',async()=>{
  let release,calls=0;const returnGate=new Promise(r=>release=r),f=fixture({returnGate});
  const pending=f.run(),rejected=assert.rejects(pending,denied);await new Promise(r=>setImmediate(r));
  const original=Object.getOwnPropertyDescriptor(BodyShape.prototype,'body');
  try{
    Object.defineProperty(BodyShape.prototype,'body',{...original,get(){calls++;throw Error('private-getter');}});
    release();await rejected;assert.equal(calls,0);assert.throws(()=>f.guard.close(),denied);
  }finally{Object.defineProperty(BodyShape.prototype,'body',original);}
  for(const [key,value] of [['signal',new AbortController().signal],['size',0],['responseType','stream'],['compress',true]]){
    const g=fixture(),response=await g.run();g.config[key]=value;
    assert.throws(()=>g.gaxios(response),denied);assert.throws(()=>g.guard.close(),denied);assert.equal(g.sends,1);
  }
});
