import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url),{createInitialScanServerCandidate:create}=require('../functions-public-intake/initial-scan-server-candidate');
test('private HTTP to exact SDK method to bounded certificate transport and scanner processor compose without native effects',async()=>{
  let mode='disabled',handler,settings,clients=0,network=0,timers=0,cleared=0,records=0,bodyReads=0;
  const principal='scanner@example.invalid',audience='https://scanner.example.invalid/initial';
  class Timestamp{static fromDate(date){return {synthetic:date.getTime()};}}
  class SyntheticOAuth2Client{
    constructor(options){clients++;assert.equal(options.useAuthRequestParameters,false);this.transporter=options.transporter;}
    async verifyIdToken(options){
      assert.deepEqual(options,{idToken:'aaa.bbb.ccc',audience});
      const response=await this.transporter.request({url:'https://www.googleapis.com/oauth2/v1/certs',retry:true});assert.ok(response.data.synthetic);
      return {getPayload:()=>({iss:'https://accounts.google.com',aud:audience,email:principal,email_verified:true,sub:'synthetic-subject',exp:2000})};
    }
  }
  const server=create({onRequest:(config,fn)=>{settings=config;handler=fn;return fn;},serviceAccount:'synthetic-scanner@pal-safety-hub-staging.iam.gserviceaccount.com',
    OAuth2Client:SyntheticOAuth2Client,httpsRequest:(url,options,callback)=>{
      network++;assert.equal(url,'https://www.googleapis.com/oauth2/v1/certs');assert.equal(options.rejectUnauthorized,true);
      const request=new EventEmitter();request.destroy=()=>{};request.end=()=>{
        const response=new EventEmitter();response.statusCode=200;response.complete=true;response.destroy=()=>{};callback(response);
        response.emit('data',Buffer.from(JSON.stringify({synthetic:'-----BEGIN CERTIFICATE-----\nSYNTHETIC\n-----END CERTIFICATE-----\n'})));response.emit('end');
      };return request;
    },setTimer:(_fn,ms)=>{assert.equal(ms,5000);timers++;return 'fake';},clearTimer:token=>{assert.equal(token,'fake');cleared++;},
    createProcessor:ports=>({record:async(ticket,body)=>{assert.equal(ports.requireScannerContext(ticket),principal);assert.deepEqual(body,{synthetic:true});records++;return {status:'clean'};}}),
    readAudience:()=>audience,readScannerPrincipal:()=>principal,readActivationMode:()=>mode,readProjectId:()=> 'pal-safety-hub-staging',now:()=>1000000,Timestamp});
  assert.deepEqual(Object.keys(server),['recordInitialScanResultV1']);assert.equal(settings.invoker,'private');assert.equal(clients+network+timers+records,0);
  const replies=[],response={status:code=>({json:body=>replies.push({code,body})})},request={method:'POST',rawHeaders:['Authorization','Bearer aaa.bbb.ccc'],get body(){bodyReads++;return {synthetic:true};}};
  await handler(request,response);assert.equal(replies.at(-1).code,403);assert.equal(clients+network+timers+records+bodyReads,0);
  mode='enabled';await handler(request,response);assert.deepEqual(replies.at(-1),{code:200,body:{status:'clean'}});
  assert.deepEqual({clients,network,timers,cleared,records,bodyReads},{clients:1,network:1,timers:1,cleared:1,records:1,bodyReads:1});
});
