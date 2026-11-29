// Injected fake servers/sockets/timers/claims only. No HTTP/net/browser or SDK.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {buildLoopbackDomSource,LOOPBACK_DOM_ADDRESS} from '../tools/package8-loopback-dom-source.mjs';
import {normalizeLoopbackRequest,createLoopbackListenerContract} from '../tools/package8-loopback-listener-contract.mjs';
let artifact;const built=()=>artifact??=buildLoopbackDomSource();
const raw=()=>({method:'GET',url:LOOPBACK_DOM_ADDRESS.path,httpVersion:'1.1',rawHeaders:['Host','127.0.0.1:41937','Accept','text/html'],complete:true,bodyChunks:[]});
function fixture(change={}){
  const events={},labels=[],calls={claims:0,servers:0,listens:0,closes:0,kills:0,clears:0};let handler,deadline,bound=false,contract;
  const server={on:(name,fn)=>{events[name]=fn;},listen:(address,next)=>{calls.listens++;assert.deepEqual(address,{host:'127.0.0.1',port:41937,exclusive:true});bound=true;
      if(change.listenError)throw Error('PRIVATE listen');if(change.listenEventError)events.error();next();},
    address:()=>bound?{address:change.wrongAddress?'0.0.0.0':'127.0.0.1',port:41937,family:'IPv4'}:null,
    closeAllConnections:()=>{calls.kills++;if(change.killError)throw Error('PRIVATE kill');},
    close:fn=>{calls.closes++;if(!change.stillBound)bound=false;fn(change.closeError?Error('PRIVATE close'):null);}};
  contract=createLoopbackListenerContract({artifact:built(),expectedSha256:built().manifest.htmlSha256,now:()=>0,
    createServer:(options,fn)=>{calls.servers++;assert.equal(options.maxHeaderSize,8192);handler=fn;if(change.createReentry)contract.abort();return server;},
    setDeadline:(fn,ms)=>{deadline=fn;assert.equal(ms,60000);if(change.earlyTimer)fn();return 1;},
    clearDeadline:()=>{calls.clears++;if(change.clearError)throw Error('PRIVATE timer');},
    claimAttempt:()=>{calls.claims++;return !change.claimDenied;},record:label=>{labels.push(label);if(change.recordError)throw Error('PRIVATE evidence');}});
  function request(value=raw(),responseChange={}){let status,body;
    handler(value,{writeHead:(s)=>{status=s;if(responseChange.writeError)throw Error('PRIVATE response');},end:(b,next)=>{body=b;
      if(responseChange.reenter)responseChange.reenter();next?.();}});return {status,body};}
  return {contract,calls,labels,events,request,deadline:()=>deadline(),server};
}
test('normalized browser-like headers accept one empty GET without invoking header getters',()=>{
  const result=normalizeLoopbackRequest(raw());assert.equal(result.host,'127.0.0.1:41937');assert.equal(result.path,LOOPBACK_DOM_ADDRESS.path);assert.equal(result.bodyBytes.length,0);
  let reads=0;const r=raw();Object.defineProperty(r.rawHeaders,'0',{get(){reads++;return 'Host';}});
  assert.throws(()=>normalizeLoopbackRequest(r),/^Error: LOOPBACK_REQUEST_DENIED$/);assert.equal(reads,0);
});
test('duplicate smuggled upgraded body overlong malformed and incomplete requests refuse fixed',()=>{
  for(const change of [{rawHeaders:['Host','127.0.0.1:41937','host','evil']},{rawHeaders:['Host','127.0.0.1:41937\r\nX: evil']},
    {rawHeaders:['Host','127.0.0.1:41937','Transfer-Encoding','chunked']},{rawHeaders:['Host','127.0.0.1:41937','Content-Length','01']},
    {rawHeaders:['Host','127.0.0.1:41937','Connection','upgrade']},{rawHeaders:['Host','127.0.0.1:41937','Upgrade','websocket']},
    {rawHeaders:['Host','127.0.0.1:41937','Huge','x'.repeat(8192)]},{httpVersion:'1.0'},{complete:false},
    {bodyChunks:[Buffer.from('x')]},{url:'x'.repeat(513)}])assert.throws(()=>normalizeLoopbackRequest({...raw(),...change}),/^Error: LOOPBACK_REQUEST_DENIED$/);
});
test('mock startup is one claim exact loopback bind one response and independently checked close',()=>{
  const f=fixture();assert.equal(f.calls.servers,0);assert.equal(f.contract.startForModel(),true);assert.equal(f.contract.snapshot().state,'LISTENING');
  const r=f.request();assert.equal(r.status,200);assert.equal(r.body,built().html);
  assert.deepEqual(f.contract.snapshot(),{state:'CLOSED',claimed:true,served:true,shutdownVerified:true});
  assert.equal(f.contract.startForModel(),false);assert.equal(f.calls.claims,1);assert.equal(f.calls.kills,1);assert.equal(f.calls.closes,1);
  assert(f.labels.every(l=>l.startsWith('MODEL_')));
});
test('claim evidence immediate timer listen binding and asynchronous listener failures cannot authorize a second attempt',()=>{
  for(const change of [{claimDenied:true},{recordError:true},{earlyTimer:true},{listenError:true},{listenEventError:true},{wrongAddress:true}]){
    const f=fixture(change);assert.equal(f.contract.startForModel(),false);assert.equal(f.contract.snapshot().state,'FAILED');
    assert.equal(f.contract.startForModel(),false);assert.equal(f.calls.claims,1);assert(!f.contract.snapshot().served);
    if(change.claimDenied||change.recordError||change.earlyTimer)assert.equal(f.calls.servers,0);
  }
  const f=fixture();f.contract.startForModel();f.events.error(Error('PRIVATE'));assert.equal(f.contract.snapshot().state,'FAILED');assert.equal(f.calls.closes,1);
});
test('malformed and overbroad requests disclose no fixture then only one valid GET can succeed',()=>{
  const f=fixture();f.contract.startForModel();const r=f.request({...raw(),rawHeaders:['Host','evil']});assert.notEqual(r.status,200);assert.equal(r.body,'');
  assert.equal(f.request({...raw(),rawHeaders:['Host','127.0.0.1:41937','Cookie','private']}).body,'');
  const valid=f.request(raw(),{reenter:()=>{const nested=f.request();assert.equal(nested.status,410);assert.equal(nested.body,'');}});
  assert.equal(valid.status,200);assert.equal(f.calls.closes,1);assert.equal(f.request().body,'');
});
test('response error deadline and abort close once while late callbacks cannot revive serving',()=>{
  for(const reason of ['response','deadline','abort']){const f=fixture();f.contract.startForModel();
    if(reason==='response')f.request(raw(),{writeError:true});if(reason==='deadline')f.deadline();if(reason==='abort')f.contract.abort();
    f.deadline();f.events.error();f.contract.abort();assert.equal(f.contract.snapshot().state,'FAILED');assert.equal(f.calls.closes,1);assert.equal(f.request().body,'');}
});
test('close clear and kill failures are never reported as a verified successful shutdown',()=>{
  for(const change of [{closeError:true},{clearError:true},{killError:true},{stillBound:true}]){const f=fixture(change);f.contract.startForModel();f.contract.abort();
    assert.equal(f.contract.snapshot().state,'FAILED');assert.equal(f.calls.closes,1);if(change.stillBound)assert.equal(f.contract.snapshot().shutdownVerified,false);}
  const source=fs.readFileSync(new URL('../tools/package8-loopback-listener-contract.mjs',import.meta.url),'utf8');
  assert.doesNotMatch(source,/from ['"]node:(?:http|net|child_process)['"]/);assert.doesNotMatch(source,/\bsetTimeout\s*\(/);
});
test('abort during resource construction closes the late resource without ever listening or claiming a second attempt',()=>{
  const f=fixture({createReentry:true});assert.equal(f.contract.startForModel(),false);
  assert.deepEqual(f.contract.snapshot(),{state:'FAILED',claimed:true,served:false,shutdownVerified:true});
  assert.equal(f.calls.servers,1);assert.equal(f.calls.listens,0);assert.equal(f.calls.closes,1);
  assert.equal(f.contract.startForModel(),false);assert.equal(f.calls.claims,1);
});
