import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url),{createScannerCertificateHttpsCandidate:create}=require('../functions-public-intake/scanner-certificate-https-candidate');
const input={url:'https://www.googleapis.com/oauth2/v1/certs',method:'GET',timeoutMs:5000,maxBytes:65536,redirects:0,retries:0};
function fixture(){
  let callback,deadline,requests=0,cleared=0,destroyed=0,ended=0;
  const request=new EventEmitter();request.destroy=()=>destroyed++;request.end=()=>ended++;
  const ports={httpsRequest:(url,options,cb)=>{requests++;assert.equal(url,input.url);assert.deepEqual(options,{method:'GET',agent:false,rejectUnauthorized:true,maxHeaderSize:16384,headers:{accept:'application/json'}});callback=cb;return request;},
    setTimer:(fn,ms)=>{assert.equal(ms,5000);deadline=fn;return 'synthetic-timer';},clearTimer:token=>{assert.equal(token,'synthetic-timer');cleared++;}};
  function response(status=200){const value=new EventEmitter();value.statusCode=status;value.complete=true;value.destroy=()=>destroyed++;callback(value);return value;}
  return {ports,request,response,deadline:()=>deadline(),counts:()=>({requests,cleared,destroyed,ended})};
}
test('fixed public certificate GET is inert until called and resolves only complete capped response',async()=>{
  const f=fixture(),service=create(f.ports);assert.equal(f.counts().requests,0);
  const pending=service.requestCertificates(input),res=f.response();res.emit('data',Buffer.from('{}'));res.emit('end');
  assert.equal((await pending).toString(),'{}');assert.deepEqual(f.counts(),{requests:1,cleared:1,destroyed:0,ended:1});
});
test('changed URL/retries/limits, unknown and accessor fields reject before any socket or timer',async()=>{
  const f=fixture(),service=create(f.ports);
  for(const bad of [{...input,url:'https://evil.invalid/'},{...input,retries:1},{...input,maxBytes:999999},{...input,extra:true}])await assert.rejects(service.requestCertificates(bad),/P6_SCANNER_CERTIFICATES_UNAVAILABLE/);
  const bad={...input};Object.defineProperty(bad,'url',{get(){throw Error('PRIVATE');}});await assert.rejects(service.requestCertificates(bad));
  assert.deepEqual(f.counts(),{requests:0,cleared:0,destroyed:0,ended:0});
});
test('redirect oversize incomplete aborted and provider failures deny without retries or raw errors',async()=>{
  for(const kind of ['redirect','oversize','incomplete','abort','error']){
    const f=fixture(),pending=create(f.ports).requestCertificates(input),res=f.response(kind==='redirect'?302:200);
    if(kind==='oversize')res.emit('data',Buffer.alloc(65537));
    if(kind==='incomplete'){res.complete=false;res.emit('data',Buffer.from('{}'));res.emit('end');}
    if(kind==='abort')res.emit('aborted');if(kind==='error')f.request.emit('error',Error('PRIVATE_TOKEN'));
    await assert.rejects(pending,/^Error: P6_SCANNER_CERTIFICATES_UNAVAILABLE$/);assert.equal(f.counts().requests,1);assert.equal(f.counts().cleared,1);assert.ok(f.counts().destroyed>=1);
  }
});
test('absolute deadline blocks late response and late data; callback reentry cannot create a second request',async()=>{
  const f=fixture(),pending=create(f.ports).requestCertificates(input);f.deadline();
  const late=f.response();late.emit('data',Buffer.from('{}'));late.emit('end');
  await assert.rejects(pending,/P6_SCANNER_CERTIFICATES_UNAVAILABLE/);assert.equal(f.counts().requests,1);assert.ok(f.counts().destroyed>=2);
  const g=fixture(),again=create(g.ports).requestCertificates(input);g.response();g.response();
  await assert.rejects(again,/P6_SCANNER_CERTIFICATES_UNAVAILABLE/);assert.equal(g.counts().requests,1);
});
