import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url),{createScannerOidcProviderCandidate:create}=require('../functions-public-intake/scanner-oidc-provider-candidate');
const CERT_URL='https://www.googleapis.com/oauth2/v1/certs';
function fixture(){
  let mode='enabled',calls=0,clients=0,hook,methodHook;
  const principal='scanner@example.invalid',audience='https://scanner.example.invalid/initial';
  class SyntheticClient{
    constructor(options){clients++;assert.equal(options.useAuthRequestParameters,false);this.transporter=options.transporter;}
    async verifyIdToken(options){
      assert.deepEqual(options,{idToken:'aaa.bbb.ccc',audience});
      if(methodHook)return methodHook(this,options);
      const response=await this.transporter.request({url:CERT_URL,retry:true,retryConfig:{synthetic:true}});
      assert.equal(response.headers.get('cache-control'),null);
      return {getPayload:()=>({iss:'https://accounts.google.com',aud:audience,email:principal,email_verified:true,sub:'synthetic-subject',exp:2000})};
    }
  }
  const options={OAuth2Client:SyntheticClient,requestCertificates:async request=>{calls++;assert.deepEqual(request,{url:CERT_URL,method:'GET',timeoutMs:5000,maxBytes:65536,redirects:0,retries:0});if(hook)return hook(request);return Buffer.from(JSON.stringify({synthetic:'-----BEGIN CERTIFICATE-----\nSYNTHETIC_NOT_A_REAL_CERTIFICATE\n-----END CERTIFICATE-----\n'}));},
    readAudience:()=>audience,readScannerPrincipal:()=>principal,readActivationMode:()=>mode,readProjectId:()=> 'pal-safety-hub-staging',now:()=>1000000};
  return {options,request:{rawHeaders:['Authorization','Bearer aaa.bbb.ccc']},mode:v=>mode=v,hook:fn=>hook=fn,method:fn=>methodHook=fn,counts:()=>({calls,clients})};
}
test('inert real-method binding forwards token only to client and bounded public-cert request without SDK retries',async()=>{
  const f=fixture(),v=create(f.options);assert.deepEqual(f.counts(),{calls:0,clients:0});
  assert.deepEqual(await v.verifyRequest(f.request),{principal:'scanner@example.invalid',expiresAtMillis:2000000});
  assert.deepEqual(f.counts(),{calls:1,clients:1});
});
test('disabled and missing bearer fail before client/certificate construction',async()=>{
  const f=fixture(),v=create(f.options);f.mode('disabled');await assert.rejects(v.verifyRequest(f.request),/P6_SCANNER_IDENTITY_UNAVAILABLE/);
  f.mode('enabled');await assert.rejects(v.verifyRequest({rawHeaders:[]}),/P6_SCANNER_IDENTITY_UNAVAILABLE/);
  assert.deepEqual(f.counts(),{calls:0,clients:0});
});
test('wrong certificate endpoint, repeated requests and request after closure never reach transport',async()=>{
  for(const kind of ['url','repeat','late']){
    const f=fixture();let retained;
    f.method(async client=>{retained=client.transporter;if(kind==='url')return client.transporter.request({url:'https://evil.example/certs'});
      await client.transporter.request({url:CERT_URL});if(kind==='repeat')return client.transporter.request({url:CERT_URL});throw Error('PRIVATE_TOKEN');});
    await assert.rejects(create(f.options).verifyRequest(f.request),/P6_SCANNER_IDENTITY_UNAVAILABLE/);
    if(kind==='late')await assert.rejects(retained.request({url:CERT_URL}),/P6_SCANNER_PROVIDER_UNAVAILABLE/);
    assert.equal(f.counts().calls,kind==='url'?0:1);
  }
});
test('oversize malformed certificate replies, changed authority and provider errors remain fixed denials',async()=>{
  const replies=[Buffer.alloc(65537),Buffer.from('{}'),Buffer.from('bad'),Buffer.from(JSON.stringify({kid:'not-pem'}))];
  for(const bytes of replies){const f=fixture();f.hook(()=>bytes);await assert.rejects(create(f.options).verifyRequest(f.request),/^Error: P6_SCANNER_IDENTITY_UNAVAILABLE$/);assert.equal(f.counts().calls,1);}
  const f=fixture();f.hook(()=>{f.mode('disabled');throw {get message(){throw Error('MUST_NOT_INSPECT');}};});
  await assert.rejects(create(f.options).verifyRequest(f.request),/^Error: P6_SCANNER_IDENTITY_UNAVAILABLE$/);
});
