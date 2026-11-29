import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {createLoopbackListenerContract} from '../tools/package8-loopback-listener-contract.mjs';
const source=fs.readFileSync(new URL('../tools/package8-loopback-node-adapter-source.mjs',import.meta.url),'utf8');
// No runtime HTTP module is linked/imported. Fake-only factory evaluation.
function fixture(){
  const events=()=>{const e={};return {e,on(n,f){(e[n]??=[]).push(f);},emit(n,...v){for(const f of e[n]??[])f(...v);}};};
  let handler,configuration;const failures=[],calls=[];
  const server={...events(),setTimeout(n,f){this.timeout=n;this.expire=f;},closeAllConnections(){this.closed=true;}};
  const factory=vm.runInThisContext('(()=>{'+source.replace('export function','function')+';return createNodeLoopbackAdapter;})()');
  const make=factory({createServer(o,h){configuration=o;handler=h;return server;},onFailure:s=>failures.push(s)});
  make({},(r)=>calls.push(r));
  const request=()=>({...events(),method:'GET',url:'/pal-native-dom-r02.html',httpVersion:'1.1',rawHeaders:['Host','127.0.0.1:41937'],complete:true,
    resume(){},destroy(){this.destroyed=true;}});
  const response=()=>({...events(),writableFinished:true});
  return {server,failures,calls,request,response,send:(q,r)=>handler(q,r),configuration,snapshot:make.snapshot};
}
test('snapshots arrival headers and dispatches once only after complete end',()=>{
  const f=fixture(),q=f.request();f.send(q,f.response());assert.equal(f.calls.length,0);
  q.rawHeaders[1]='changed';q.emit('end');q.emit('end');assert.equal(f.calls.length,1);
  assert.equal(f.calls[0].rawHeaders[1],'127.0.0.1:41937');assert.equal(f.calls[0].complete,true);
  assert.equal(f.configuration.insecureHTTPParser,false);assert.equal(f.server.maxHeadersCount,64);
  assert.equal(f.server.maxRequestsPerSocket,1);assert.equal(f.server.timeout,5000);
});
test('body abort error premature close and partial completion cannot gain successful dispatch',()=>{
  for(const event of ['data','aborted','error','close']){const f=fixture(),q=f.request();f.send(q,f.response());q.emit(event,'PRIVATE');q.emit('end');
    assert.equal(f.calls.length,0);assert.deepEqual(f.failures,['LOOPBACK_ADAPTER_DENIED']);}
  const f=fixture(),q=f.request();q.complete=false;f.send(q,f.response());q.emit('end');assert.equal(f.calls[0].complete,false);
});
test('duplicate requests upgrades parser errors and timeout retire without raw disclosure',()=>{
  for(const event of ['upgrade','connect','checkContinue','checkExpectation','clientError','dropRequest']){
    const f=fixture();f.server.emit(event,Error('PRIVATE'));const q=f.request();f.send(q,f.response());q.emit('end');
    assert.equal(f.calls.length,0);assert.deepEqual(f.failures,['LOOPBACK_ADAPTER_DENIED']);}
  const f=fixture(),q=f.request();f.send(q,f.response());f.send(f.request(),f.response());q.emit('end');assert.equal(f.calls.length,0);
  const t=fixture();t.server.expire();assert.deepEqual(t.failures,['LOOPBACK_ADAPTER_DENIED']);
});
test('second connection and late connections are destroyed and first owned connection retired',()=>{
  const f=fixture();function socket(){return {on(){},setTimeout(n,fn){this.timeout=n;this.expire=fn;},destroy(){this.destroyed=true;}};}
  const a=socket(),b=socket(),c=socket();f.server.emit('connection',a);assert.equal(a.timeout,5000);
  f.server.emit('connection',b);f.server.emit('connection',c);assert.ok(a.destroyed&&b.destroyed&&c.destroyed);
  assert.deepEqual(f.failures,['LOOPBACK_ADAPTER_DENIED']);
});
test('adapter composes with exact serving and lifecycle contract using fake ports only',()=>{
  const factory=vm.runInThisContext('(()=>{'+source.replace('export function','function')+';return createNodeLoopbackAdapter;})()');
  let handler,contract,bound=false;const events={};let closeCount=0,cleared=0,claims=0,body;
  const server={on(n,f){events[n]=f;},setTimeout(){},listen(o,f){assert.deepEqual(o,{host:'127.0.0.1',port:41937,exclusive:true});bound=true;f();},
    address:()=>bound?{address:'127.0.0.1',port:41937,family:'IPv4'}:null,closeAllConnections(){},close(f){closeCount++;bound=false;f();}};
  const html='synthetic',sha=createHash('sha256').update(html).digest('hex');
  contract=createLoopbackListenerContract({artifact:{html,manifest:{status:'SOURCE_ONLY_NATIVE_DOM_UNRUN_NO_SDK',htmlSha256:sha}},expectedSha256:sha,
    now:()=>0,claimAttempt:()=>{claims++;return true;},record(){},setDeadline:()=>({fake:true}),clearDeadline(){cleared++;},
    createServer:factory({createServer(o,h){handler=h;return server;},onFailure:()=>contract.abort()})});
  assert.equal(contract.startForModel(),true);
  const handlers={},req={method:'GET',url:'/pal-native-dom-r02.html',httpVersion:'1.1',rawHeaders:['Host','127.0.0.1:41937'],complete:true,
    on(n,f){handlers[n]=f;},resume(){},destroy(){}};
  handler(req,{on(){},writeHead(s){assert.equal(s,200);},end(b,f){body=b;f();},writableFinished:true});handlers.end();
  assert.equal(body,html);assert.equal(claims,1);assert.equal(closeCount,1);assert.equal(cleared,1);
  assert.deepEqual(contract.snapshot(),{state:'CLOSED',claimed:true,served:true,shutdownVerified:true});
});
test('receipt counters reject duplicate construction and do not count an unflushed response as served',()=>{
  const factory=vm.runInThisContext('(()=>{'+source.replace('export function','function')+';return createNodeLoopbackAdapter;})()');
  let handler,flush;const make=factory({createServer(o,h){handler=h;return {on(){},setTimeout(){}};},onFailure(){}});
  make({},(q,r)=>{r.writeHead(200,{});r.end('synthetic',()=>{});});
  const events={},q={method:'GET',url:'/',httpVersion:'1.1',rawHeaders:['Host','127.0.0.1:41937'],complete:true,on(n,f){events[n]=f;},resume(){},destroy(){}};
  handler(q,{on(){},writeHead(){},end(b,f){flush=f;}});events.end();assert.equal(make.snapshot().servedCount,0);
  flush();flush();assert.deepEqual(make.snapshot(),{requestCount:1,servedCount:1,unexpectedRequestCount:0});
  assert.throws(()=>make({},()=>{}),/LOOPBACK_ADAPTER_DENIED/);
  assert.equal(make.snapshot().unexpectedRequestCount,1);
});
