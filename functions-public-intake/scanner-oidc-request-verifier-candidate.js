'use strict';
// INACTIVE. The trusted host must bind verifyIdToken to the reviewed Google
// OAuth2Client method. This module does not decode/verify signatures itself,
// import/construct SDKs, register HTTP routes or change private invocation IAM.
const {trustedScanner}=require('./sensitive-vault-policy');
const fail=()=>{throw Error('P6_SCANNER_IDENTITY_UNAVAILABLE');};
function data(object,key){const d=Object.getOwnPropertyDescriptor(object??{},key);if(!d||!Object.hasOwn(d,'value'))return fail();return d.value;}
function createScannerOidcRequestVerifier(options){
  const keys=['verifyIdToken','readAudience','readScannerPrincipal','readActivationMode','readProjectId','now'];
  if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==keys.length)return fail();
  const p=Object.fromEntries(keys.map(key=>[key,data(options,key)]));if(keys.some(key=>typeof p[key]!=='function'))return fail();
  function configuration(){
    if(p.readProjectId()!=='pal-safety-hub-staging'||p.readActivationMode()!=='enabled')return fail();
    const audience=p.readAudience(),principal=p.readScannerPrincipal();
    if(typeof audience!=='string'||audience.length>1024||audience.trim()!==audience||/[\u0000-\u0020\u007f]/.test(audience)||typeof principal!=='string'||!principal||principal.length>180||principal.trim()!==principal||/[\r\n\0]/.test(principal))return fail();
    const url=new URL(audience);
    if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash)return fail();
    // Audience is an exact token identifier, NOT a URL to normalize. In
    // particular preserve origin-only literals with no trailing slash.
    return {audience,principal};
  }
  function current(expected){const actual=configuration();if(actual.audience!==expected.audience||actual.principal!==expected.principal)return fail();}
  return Object.freeze({async verifyRequest(request){
    try{
      const expected=configuration(),headers=request.rawHeaders;
      if(!Array.isArray(headers)||headers.length%2||headers.length>256)return fail();
      let bearer;
      for(let i=0;i<headers.length;i+=2){
        if(typeof headers[i]!=='string')return fail();
        if(headers[i].toLowerCase()!=='authorization')continue;
        if(bearer!==undefined||typeof headers[i+1]!=='string'||headers[i+1].length>8192)return fail();
        bearer=headers[i+1];
      }
      if(typeof bearer!=='string')return fail();
      const match=/^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i.exec(bearer);if(!match)return fail();
      current(expected);
      // Never log provider errors: the retained SDK may include the token in
      // signature/time failure messages. The host owns certificate-fetch limits.
      const ticket=await p.verifyIdToken({idToken:match[1],audience:expected.audience});current(expected);
      let getter;
      for(let value=ticket,depth=0;value&&depth<8;value=Object.getPrototypeOf(value),depth++){
        const d=Object.getOwnPropertyDescriptor(value,'getPayload');if(d){if(!Object.hasOwn(d,'value')||typeof d.value!=='function')return fail();getter=d.value;break;}
      }
      if(!getter)return fail();const payload=getter.call(ticket);current(expected);
      const issuer=data(payload,'iss'),audience=data(payload,'aud'),principal=data(payload,'email'),verified=data(payload,'email_verified');
      const subject=data(payload,'sub'),expires=data(payload,'exp'),now=p.now();
      if(!['accounts.google.com','https://accounts.google.com'].includes(issuer)||audience!==expected.audience||verified!==true||
        typeof principal!=='string'||principal.trim()!==principal||principal.length>180||/[\r\n\0]/.test(principal)||!trustedScanner(principal,expected.principal)||
        typeof subject!=='string'||!subject||subject.length>180||/[\r\n\0]/.test(subject)||!Number.isSafeInteger(expires)||expires<=0||expires>253402300799||
        !Number.isSafeInteger(now)||now<0||expires*1000<=now)return fail();
      current(expected);return Object.freeze({principal,expiresAtMillis:expires*1000});
    }catch{return fail();}
  }});
}
module.exports={createScannerOidcRequestVerifier};
// No trusted audience/principal, client certificate/retry/timeout binding or
// native header-forwarding behavior is guessed here. All remain runtime gates.
