import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createNewStaffEmailSetupInvitationHttpBoundary}=require(
  '../functions-account-admin/new-staff-email-setup-invitation-http-boundary.js');

const ORIGIN='https://staging.palsafety.example',OPERATION='a'.repeat(64);
const SECRET='S'.repeat(43),CSRF='C'.repeat(43);
const clone=value=>structuredClone(value);
function success(operationId=OPERATION){return {decision:'CONFIRM_INVITATION_POSSESSION',
  operationId,setupId:'b'.repeat(64),possessionId:'c'.repeat(64),
  invitationPossessionConfirmed:true,emailVerified:false,passwordEstablished:false,
  mfaSatisfied:false,enableAuthorized:false,profileActivationAuthorized:false,
  roleAuthorized:false};}
function post(body={operationId:OPERATION,invitationSecret:SECRET}){return {method:'POST',
  origin:ORIGIN,contentType:'application/json',queryString:'',csrfToken:CSRF,
  bodyBytes:Buffer.from(JSON.stringify(body))};}
function fixture({consumeResult=success(),csrf=true,csrfError=null}={}){const calls=[],csrfCalls=[];
  const possession={consume:async input=>{calls.push(clone(input));
      if(consumeResult instanceof Error)throw consumeResult;return clone(consumeResult);}};
  const boundary=createNewStaffEmailSetupInvitationHttpBoundary({possession,
    expectedOrigin:ORIGIN,verifyCsrf:async token=>{csrfCalls.push(token);
      if(csrfError)throw csrfError;return csrf;}});
  return {boundary,calls,csrfCalls};}

test('GET and HEAD are non-consuming generic no-cache landing responses',async()=>{
  for(const method of ['GET','HEAD']){const f=fixture(),result=await f.boundary.handle({method,
      origin:'',contentType:'',queryString:'',csrfToken:'',bodyBytes:Buffer.alloc(0)});
    assert.equal(result.statusCode,200);assert.equal(f.calls.length,0);
    assert.equal(f.csrfCalls.length,0);assert.equal(result.headers['cache-control'],
      'no-store, max-age=0');assert.equal(result.headers['referrer-policy'],'no-referrer');
    assert.equal(result.body.includes(SECRET),false);
    if(method==='HEAD')assert.equal(result.body,'');}
});

test('query secrets and unsupported methods never consume or disclose values',async()=>{
  for(const request of [
    {method:'GET',origin:'',contentType:'',queryString:`token=${SECRET}`,csrfToken:'',
      bodyBytes:Buffer.alloc(0)},
    {method:'HEAD',origin:'',contentType:'',queryString:`token=${SECRET}`,csrfToken:'',
      bodyBytes:Buffer.alloc(0)},
    {...post(),method:'PUT'}, {...post(),method:'OPTIONS'},
  ]){const f=fixture(),result=await f.boundary.handle(request);
    assert.equal(f.calls.length,0);assert.equal(f.csrfCalls.length,0);
    assert.equal(result.body.includes(SECRET),false);assert.equal(result.body.includes(OPERATION),
      false);}
});

test('malformed oversized wrong-origin content-type and CSRF cases make zero consume calls',async()=>{
  const malformed=[
    {...post(),origin:'https://evil.example'},
    {...post(),contentType:'text/plain'},
    {...post(),queryString:'x=1'},
    {...post(),csrfToken:'short'},
    {...post(),bodyBytes:Buffer.alloc(513,65)},
    {...post(),bodyBytes:Buffer.from('{')},
    post({operationId:'bad',invitationSecret:SECRET}),
    post({operationId:OPERATION,invitationSecret:'short'}),
    post({operationId:OPERATION,invitationSecret:SECRET,extra:true}),
  ];
  for(const request of malformed){const f=fixture(),result=await f.boundary.handle(request);
    assert.equal(result.statusCode,400);assert.equal(f.calls.length,0);}
  const csrf=fixture({csrf:false}),result=await csrf.boundary.handle(post());
  assert.equal(result.statusCode,403);assert.equal(csrf.csrfCalls.length,1);
  assert.equal(csrf.calls.length,0);
  const csrfFailure=fixture({csrfError:Error(`sensitive-${SECRET}`)}),failed=
    await csrfFailure.boundary.handle(post());
  assert.equal(failed.statusCode,403);assert.equal(failed.body,'{"accepted":false}');
  assert.equal(csrfFailure.calls.length,0);
});

test('one exact deliberate POST verifies CSRF then consumes once with bounded response',async()=>{
  const f=fixture(),result=await f.boundary.handle(post());
  assert.equal(result.statusCode,202);assert.equal(result.body,'{"accepted":true}');
  assert.deepEqual(f.csrfCalls,[CSRF]);
  assert.deepEqual(f.calls,[{operationId:OPERATION,invitationSecret:SECRET}]);
  assert.equal(JSON.stringify(result).includes(SECRET),false);
  assert.equal(JSON.stringify(result).includes(OPERATION),false);
});

test('exact replay is the same generic success and creates no new authority',async()=>{
  const f=fixture({consumeResult:{...success(),decision:'OBSERVE_ONLY'}});
  const result=await f.boundary.handle(post());
  assert.equal(result.statusCode,202);assert.equal(result.body,'{"accepted":true}');
  assert.equal(f.calls.length,1);
});

test('possession denial malformed results and sensitive exceptions map to one fixed error',async()=>{
  for(const consumeResult of [Error(`sensitive-${SECRET}`),{...success(),roleAuthorized:true},
    {...success(),operationId:'d'.repeat(64)},null]){
    const f=fixture({consumeResult}),result=await f.boundary.handle(post());
    assert.equal(result.statusCode,403);assert.equal(result.body,'{"accepted":false}');
    assert.equal(JSON.stringify(result).includes(SECRET),false);
  }
});

test('boundary is unwired and has no logging caching redirect mail provider or authority surface',()=>{
  const source=fs.readFileSync(new URL(
    '../functions-account-admin/new-staff-email-setup-invitation-http-boundary.js',
    import.meta.url),'utf8');
  for(const required of ['no-store','no-referrer','method===\'GET\'','method===\'HEAD\'',
    "method!=='POST'",'verifyCsrf','application/json'])assert.ok(source.includes(required));
  for(const forbidden of ['console.','logger','redirect','location','firebase-admin','sendEmail',
    'generatePasswordResetLink','updateUser(','setCustomUserClaims','onCall(','onRequest('])
    assert.equal(source.includes(forbidden),false,forbidden);
  const entry=fs.readFileSync(new URL('../functions-account-admin/index.js',import.meta.url),'utf8');
  assert.equal(entry.includes('invitation-http-boundary'),false);
});

test('normalized request rejects accessors extra hidden or symbol keys and custom prototypes without evaluating them',async()=>{
  for(const mutate of [
    r=>Object.defineProperty(r,'origin',{enumerable:true,get(){throw Error('PRIVATE request getter');}}),
    r=>Object.defineProperty(r,'hidden',{value:true}),
    r=>Object.assign(r,{[Symbol('extra')]:true}),
    r=>Object.setPrototypeOf(r,{unexpected:true})
  ]){
    const f=fixture(),r=post();mutate(r);const result=await f.boundary.handle(r);
    assert.equal(result.statusCode,400);assert.equal(result.body,'{"accepted":false}');
    assert.equal(f.calls.length,0);assert.equal(f.csrfCalls.length,0);
  }
});
test('exact invitation and CSRF identifiers reject trailing line terminators before possession or CSRF evaluation',async()=>{
  for(const suffix of ['\n','\r','\u2028','\u2029'])for(const field of ['csrf','operation','secret']){
    const f=fixture(),r=field==='csrf'?{...post(),csrfToken:CSRF+suffix}:
      post({operationId:OPERATION+(field==='operation'?suffix:''),invitationSecret:SECRET+(field==='secret'?suffix:'')});
    const result=await f.boundary.handle(r);assert.equal(result.statusCode,400);
    assert.equal(f.calls.length,0);assert.equal(f.csrfCalls.length,0);
  }
});
test('possession result must be data-only with exact hash identifiers and cannot fabricate generic acceptance through getters',async()=>{
  for(const mutation of ['getter','setup','possession','symbol']){
    let getters=0;const result=success();
    if(mutation==='getter')Object.defineProperty(result,'roleAuthorized',{enumerable:true,get(){getters++;return false;}});
    if(mutation==='setup')result.setupId='not-an-identifier';
    if(mutation==='possession')result.possessionId='c'.repeat(64)+'\n';
    if(mutation==='symbol')result[Symbol('extra')]=true;
    const boundary=createNewStaffEmailSetupInvitationHttpBoundary({expectedOrigin:ORIGIN,verifyCsrf:async()=>true,
      possession:{consume:async()=>result}});
    const response=await boundary.handle(post());assert.equal(response.statusCode,403);assert.equal(getters,0);
    assert.equal(response.body,'{"accepted":false}');
  }
});

test('request snapshot survives caller mutation during asynchronous CSRF without changing the consumed operation',async()=>{
  let release;const pending=new Promise(resolve=>{release=resolve;}),calls=[];
  const boundary=createNewStaffEmailSetupInvitationHttpBoundary({expectedOrigin:ORIGIN,
    verifyCsrf:async()=>pending,possession:{consume:async input=>{calls.push(input);return success();}}});
  const request=post(),result=boundary.handle(request);
  request.bodyBytes.fill(0);request.origin='https://evil.example';request.csrfToken='changed';
  Object.defineProperty(request,'bodyBytes',{get(){throw Error('PRIVATE late getter');}});
  release(true);
  assert.equal((await result).statusCode,202);
  assert.deepEqual(calls,[{operationId:OPERATION,invitationSecret:SECRET}]);
  const hostile=new Proxy(post(),{ownKeys(){throw Error('PRIVATE proxy');}});
  const denied=await boundary.handle(hostile);
  assert.equal(denied.statusCode,400);assert.equal(denied.body,'{"accepted":false}');
  assert.equal(calls.length,1);
});
