'use strict';
// INACTIVE real-method binding preparation, based on retained Google Auth11.3
// source. No SDK import/construction until an explicitly admitted request.
const {createScannerOidcRequestVerifier}=require('./scanner-oidc-request-verifier-candidate');
const CERT_URL='https://www.googleapis.com/oauth2/v1/certs';
function createScannerOidcProviderCandidate(options){
  const fail=()=>{throw Error('P6_SCANNER_PROVIDER_UNAVAILABLE');};
  const keys=['OAuth2Client','requestCertificates','readAudience','readScannerPrincipal','readActivationMode','readProjectId','now'],p={};
  if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==keys.length)return fail();
  for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d||!Object.hasOwn(d,'value')||typeof d.value!=='function')return fail();p[key]=d.value;}
  const gate=()=>{if(p.readProjectId()!=='pal-safety-hub-staging'||p.readActivationMode()!=='enabled')return fail();};
  const verifier=createScannerOidcRequestVerifier({verifyIdToken:async request=>{
    try{
      gate();let certificateRequests=0,open=true;
      const transporter=Object.freeze({async request(config){
        try{
          gate();if(!open||++certificateRequests!==1)return fail();
          const url=Object.getOwnPropertyDescriptor(config??{},'url');
          if(!url||!Object.hasOwn(url,'value')||url.value!==CERT_URL)return fail();
          // Do NOT forward SDK retry:true, request headers, symbols, tokens or
          // arbitrary URLs. Only public PEM certificates may reach this port.
          // The host must enforce these limits in its real HTTPS implementation.
          const bytes=await p.requestCertificates(Object.freeze({url:CERT_URL,method:'GET',timeoutMs:5000,maxBytes:65536,redirects:0,retries:0}));
          gate();if(!open||!Buffer.isBuffer(bytes)||bytes.length<2||bytes.length>65536)return fail();
          const certificates=JSON.parse(bytes.toString('utf8'));
          if(!certificates||Object.getPrototypeOf(certificates)!==Object.prototype)return fail();
          const entries=Object.entries(certificates);if(entries.length<1||entries.length>20)return fail();
          for(const [kid,pem]of entries)if(!/^[A-Za-z0-9_-]{1,180}$/.test(kid)||typeof pem!=='string'||pem.length>8192||
            !pem.startsWith('-----BEGIN CERTIFICATE-----\n')||!pem.trimEnd().endsWith('-----END CERTIFICATE-----'))return fail();
          // No server cache-control or reusable credential state is invented.
          return {data:certificates,headers:{get:()=>null}};
        }catch{return fail();}
      }});
      try{
        const client=new p.OAuth2Client({transporter,useAuthRequestParameters:false});gate();
        if(client.transporter!==transporter||typeof client.verifyIdToken!=='function')return fail();
        const result=await client.verifyIdToken(request);gate();return result;
      }finally{open=false;}
    }catch{return fail();}
  },readAudience:p.readAudience,readScannerPrincipal:p.readScannerPrincipal,readActivationMode:p.readActivationMode,readProjectId:p.readProjectId,now:p.now});
  return Object.freeze({verifyRequest:request=>verifier.verifyRequest(request)});
}
module.exports={createScannerOidcProviderCandidate};
// Constructor provenance, real certificate transport (deadline/bytes/no redirects
// or retry), native cryptography, issuer/audience/private-IAM/header acceptance
// remain unqualified. No injected port or model proves real provider identity.
