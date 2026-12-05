// Actual current owner/issuer/journal with synthetic class constructors and
// original request/response-shaped memory ports. No retained SDK evaluation.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const hash=v=>createHash('sha256').update(v).digest('hex');
const parent=new URL('./package6-document-journey-session-attachment.test.mjs',import.meta.url);
const text=fs.readFileSync(parent,'utf8');
assert.equal(hash(text),'a4033b1ab4542ba88b36a0c2faff09c23db6e8873007ffe6942066010af8661d');
const cut=text.indexOf("test('current47 factory");assert.ok(cut>0);
const once=(s,a,b)=>{assert.equal(s.split(a).length,2,a);return s.replace(a,()=>b);};
let prefix=once(text.slice(0,cut),"new URL('./package6-document-journey-current-owner-composition.test.mjs',import.meta.url)",`new URL('./package6-document-journey-current-owner-composition.test.mjs',${JSON.stringify(parent.href)})`)
 .replace(/^import ([^\n]+?) from '([^']+)'/gm,(all,b,p)=>p.startsWith('.')?`import ${b} from '${new URL(p,parent).href}'`:all);
prefix=once(prefix,"const invocation='12345678-1234-4567-89ab-123456789abc';",`const {createDocumentSessionAuthBinding}=await import(api.link('package6-document-session-auth-source.mjs'));
const invocation='12345678-1234-4567-89ab-123456789abc';`);
prefix=once(prefix,'state.calls++;assert.equal(raw,state.raw);','state.calls++;state.prepared=raw;if(state.calls===1)');
prefix=once(prefix,"const target=new URL(state.url),config={method:'POST',body:state.body,signal:state.guard.signal,redirect:'error',compress:false,size:1024,responseType:'unknown'};",'const target=raw.url,config=raw;');
prefix=once(prefix,'const response=await state.guard.fetch(target,config);Object.assign(response,{config:{...config,url:target},data:\'\'});state.response=response;',
 `const outgoing={...config};delete outgoing.data;const response=await config.fetchImplementation(target,outgoing);Object.assign(response,{config,data:''});state.response=response;`);
const a=prefix.indexOf('  const file={storage,bucket:{name,parent:storage}'),b=prefix.indexOf('  state.observer=x.controller.createSessionObserver',a);assert.ok(a>0&&b>a);
prefix=prefix.slice(0,a)+`
  let clock=0;state.setClock=v=>{clock=v;};state.interceptorsExecuted=0;
  class Gaxios{
   constructor(defaults){this.defaults=defaults;this.interceptors={request:new Set(),response:new Set()};this.agentCache=new Map();state.gaxios=this;
    if(options.initialInterceptor)this.interceptors.request.add({resolved(){state.interceptorsExecuted++;}});
   }
   async request(raw){
    const config={...this.defaults,...raw,url:new URL(raw.url),headers:new Headers(raw.headers)};
    for(const [k,v]of new URLSearchParams(raw.params))config.url.searchParams.append(k,v);
    config.body=JSON.stringify(raw.data);config.headers.set('content-type','application/json');
    await Promise.resolve();
    if(options.lateInterceptor)Set.prototype.add.call(this.interceptors.request,{resolved(){state.interceptorsExecuted++;}});
    if(options.alternateFetch)config.fetchImplementation=()=>{state.alternateCalls=(state.alternateCalls??0)+1;};
    for(const i of this.interceptors.request.values())i.resolved(config);
    const response=this._request(config);for(const i of this.interceptors.response.values())i.resolved(response);return response;
   }
   async _request(config){return this._defaultAdapter(config);}
   async _defaultAdapter(config){return client.request(config);}
   async getResponseData(){return '';}
   async getResponseDataFromContentType(){return '';}
   fetch(){throw Error('unadmitted alternate');}
  }
  state.originalAdapter=Gaxios.prototype._defaultAdapter;
  class OAuth2Client{
   constructor(opts){Object.assign(this,opts);state.oauth=this;}
   request(opts){return this.requestAsync(opts);}
   async requestAsync(opts){
    const metadata=await this.getRequestMetadataAsync();opts.headers=new Headers(opts.headers);this.addUserProjectAndAuthHeaders(opts.headers,metadata.headers);
    if(options.adapter)opts.adapter=()=>{state.alternateCalls=(state.alternateCalls??0)+1;};
    if(options.refresh)await this.refreshToken();
    return this.transporter.request(opts);
   }
   async getRequestMetadataAsync(){
    if(options.pauseAuth)await options.pauseAuth.promise;
    if(this.isTokenExpiring())throw Error('expired synthetic token');this.credentials.token_type=this.credentials.token_type||'Bearer';
    return {headers:this.addSharedMetadataHeaders(new Headers({authorization:this.credentials.token_type+' '+this.credentials.access_token}))};
   }
   isTokenExpiring(){return this.credentials.expiry_date<=clock+this.eagerRefreshThresholdMillis;}
   addSharedMetadataHeaders(headers){return headers;}
   addUserProjectAndAuthHeaders(target,source){target.set('authorization',source.get('authorization'));}
   refreshToken(){state.refreshCalls=(state.refreshCalls??0)+1;return Promise.resolve({});}
  }
  class GoogleAuth{
   constructor(opts){this.cachedCredential=options.wrongCached?{}:opts.authClient;state.google=this;}
   async getClient(){return options.returnOtherClient?{}:this.cachedCredential;}
   async request(opts){const c=await this.getClient();return c.request(opts);}
   getApplicationDefault(){state.adcCalls=(state.adcCalls??0)+1;return Promise.resolve({});}
  }
  class File{
   constructor(bucket,name){this.bucket=bucket;this.parent=bucket;this.interceptors=[];this.storage=bucket.parent;this.name=name;this.instanceRetryValue=this.storage.retryOptions.autoRetry;}
   getRequestInterceptors(){return this.parent.getRequestInterceptors().concat(this.interceptors.map(i=>i.request));}
   async createResumableUpload(){
    if(options.lateStorageInterceptor)this.interceptors.push({request(){state.interceptorsExecuted++;}});
    this.getRequestInterceptors().reduce((v,fn)=>fn(v),{});
    // Retained File and Upload both write their already-disabled settings.
    this.storage.retryOptions.autoRetry=false;this.storage.retryOptions.maxRetries=0;
    state.seen=await this.storage.authClient.request(raw);this.storage.retryOptions.autoRetry=this.instanceRetryValue;
    state.returned=[state.uri];return state.returned;
   }
  }
  class Storage{
   constructor(opts){this.authClient=opts.authClient;this.apiEndpoint=opts.apiEndpoint;this.globalInterceptors=[];this.interceptors=options.storageInterceptor?[{request(){state.interceptorsExecuted++;}}]:[];this.retryOptions={...opts.retryOptions,maxRetries:options.wrongRetries?4:(opts.retryOptions.maxRetries||3)};state.nativeStorage=this;}
   getRequestInterceptors(){return this.globalInterceptors.concat(this.interceptors).map(i=>i.request);}
   bucket(name){const bucket={name,parent:this,storage:this,interceptors:[],getRequestInterceptors(){return this.parent.getRequestInterceptors().concat(this.interceptors.map(i=>i.request));},file(name){return new File(bucket,name);}};return bucket;}
  }
  state.auth=createDocumentSessionAuthBinding({classes:{GoogleAuth,OAuth2Client,Gaxios,Storage,File},transport:state.guard,assertScope:()=>options.scope?.()??true,
    now:()=>clock,plan:x.plan,authorizationId:spec.metadata.metadata.palUploadAuthorization,maxBodyBytes:1024});
  assert.equal(state.nativeStorage.retryOptions.maxRetries,0);
  state.attachInput={file:state.auth.file,storage:state.auth.storage,authClient:state.auth.authClient,authorizationId:spec.metadata.metadata.palUploadAuthorization,transport:state.guard,authBinding:state.auth};
`+prefix.slice(b);
const data='data:text/javascript;base64,'+Buffer.from(prefix+'\nexport {fixture,issue,close};').toString('base64');
const {fixture,issue,close}=await import(data).catch(e=>{const safe=Error(e.message);if(e.stack)safe.stack=e.stack.replace(/data:text\/javascript;base64,[^\s)]+/g,'[generated]');throw safe;});
const observed=s=>s.rows().filter(r=>r.kind==='OBSERVED_OBJECT_SESSION_POST');
function deferred(){let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};}

test('current owner runs one exact synthetic Auth chain into the same observed fetch and journal',async()=>{
 const s=await fixture();try{const grant=await issue(s);assert.ok(grant.uploadUrl);assert.equal(s.sends,1);assert.equal(s.calls,1);assert.equal(s.seen,s.response);assert.equal(observed(s).length,1);
  const d=s.auth.diagnostic();assert.equal(d.complete,true);assert.equal(d.counts['auth.fetch'],1);assert.equal(d.counts['google.getClient'],1);
  for(const k of ['executionReady','nativeQualified','ownershipCredit','cleanupReady','realCredentialUsed','nativeInstanceProvenance','processClosureProven'])assert.equal(d[k],false);
  const serialized=JSON.stringify(d);assert.ok(!serialized.includes('synthetic-p6-session-only'));assert.ok(!serialized.includes(s.uri));
 }finally{close(s);}
 assert.equal(s.auth.diagnostic().closed,true);
});

test('wrong constructor credential, retry result and Auth or Storage interceptors stop before any request',async()=>{
 for(const option of ['wrongCached','wrongRetries','initialInterceptor','storageInterceptor']){const s=await fixture({[option]:true});try{await assert.rejects(issue(s));assert.equal(s.sends,0);assert.equal(s.calls,0);assert.equal(observed(s).length,0);assert.equal(s.interceptorsExecuted,0);}finally{close(s);}}
});

test('different cached return, refresh, custom adapter, alternate fetch and late Set mutation cannot dispatch',async()=>{
 for(const option of ['returnOtherClient','refresh','adapter','alternateFetch','lateInterceptor','lateStorageInterceptor']){const s=await fixture({[option]:true});try{await assert.rejects(issue(s));assert.equal(s.sends,0);assert.equal(s.calls,0);assert.equal(observed(s).length,0);
  assert.equal(s.refreshCalls??0,0);assert.equal(s.alternateCalls??0,0);assert.equal(s.interceptorsExecuted,0);assert.equal(s.auth.diagnostic().unsafe,true);
 }finally{close(s);}}
});

test('revoked scope or expired synthetic clock after metadata await withholds dispatch and receipt',async()=>{
 for(const mode of ['scope','clock']){const pauseAuth=deferred();let permitted=true;const s=await fixture({pauseAuth,scope:()=>permitted});
  const pending=issue(s);await new Promise(r=>setImmediate(r));assert.ok(s.auth);if(mode==='scope')permitted=false;else s.setClock(30001);pauseAuth.resolve();
  try{await assert.rejects(pending);assert.equal(s.sends,0);assert.equal(observed(s).length,0);}finally{close(s);}
 }
});

test('cached original adapter after completed operation cannot reuse observed fetch or leak a credential',async()=>{
 const s=await fixture();await issue(s);close(s);const before=s.sends;
 await assert.rejects(Reflect.apply(s.originalAdapter,s.gaxios,[s.prepared]),/P6_DOCUMENT_SESSION_AUTH_DENIED/);assert.equal(s.sends,before);
 assert.equal(s.auth.diagnostic().closed,true);
});

test('in-flight shutdown remains uncertain and a second operation cannot resend',async()=>{
 const pauseAuth=deferred(),s=await fixture({pauseAuth});const pending=issue(s);await new Promise(r=>setImmediate(r));
 assert.throws(()=>s.auth.close(),/DENIED/);assert.equal(s.auth.diagnostic().closed,false);pauseAuth.resolve();
 await assert.rejects(pending);assert.equal(s.sends,0);await assert.rejects(s.auth.run(async()=>[]),/DENIED/);assert.equal(observed(s).length,0);close(s);
 assert.equal(s.auth.diagnostic().primary,'CLOSE_PENDING');assert.deepEqual(s.auth.diagnostic().closureFailures,['CLOSE_PENDING','INCOMPLETE_OR_UNSAFE']);
});

test('Auth failure still closes the independently completed observer and preserves the first failure',async()=>{
 const s=await fixture();await issue(s);
 await assert.rejects(Reflect.apply(s.originalAdapter,s.gaxios,[s.prepared]),/DENIED/);
 const primary=s.auth.diagnostic().primary;assert.equal(primary,'FOREIGN_OR_CLOSED_CALL');close(s);
 assert.equal(s.auth.diagnostic().closed,true);assert.equal(s.observer.diagnostic().closed,true);
 assert.equal(s.auth.diagnostic().primary,primary);assert.deepEqual(s.auth.diagnostic().closureFailures,['INCOMPLETE_OR_UNSAFE']);
 assert.equal(s.sends,1);
});
