'use strict';
// INACTIVE server adapter. No SDK, HTTP registration, provider, verifier or
// data operation at import/construction. No browser/header/body identity port.
const {trustedScanner}=require('./sensitive-vault-policy');
function own(value,keys){
  if(!value||Object.getPrototypeOf(value)!==Object.prototype||Reflect.ownKeys(value).length!==keys.length)throw 0;
  return keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);if(!d||!Object.hasOwn(d,'value'))throw 0;return d.value;});
}
function createInitialScanHttpRuntimeCandidate(options){
  let createProcessor,verifyRequest,readScannerPrincipal,readActivationMode,readProjectId,now,Timestamp;
  try{
    [createProcessor,verifyRequest,readScannerPrincipal,readActivationMode,readProjectId,now,Timestamp]=own(options,
      ['createProcessor','verifyRequest','readScannerPrincipal','readActivationMode','readProjectId','now','Timestamp']);
    if([createProcessor,verifyRequest,readScannerPrincipal,readActivationMode,readProjectId,now,Timestamp].some(v=>typeof v!=='function'))throw 0;
    const stamp=Object.getOwnPropertyDescriptor(Timestamp,'fromDate');if(!stamp||!Object.hasOwn(stamp,'value')||typeof stamp.value!=='function')throw 0;
  }catch{throw Error('P6_SCAN_HTTP_PORTS_DENIED');}
  const contexts=new WeakMap();
  const reject=()=>{throw Error('P6_SCAN_HTTP_CONTEXT_DENIED');};
  function configured(){
    if(readProjectId()!=='pal-safety-hub-staging'||readActivationMode()!=='enabled')return reject();
    const principal=readScannerPrincipal();
    if(typeof principal!=='string'||principal.length>180||!principal||principal.trim()!==principal||/[\r\n\0]/.test(principal))return reject();
    return principal;
  }
  function current(ticket){
    const context=contexts.get(ticket);if(!context||configured()!==context.configured)return reject();
    const at=now();if(!Number.isSafeInteger(at)||at<0||at>=context.expiresAtMillis)return reject();
    if(!trustedScanner(context.principal,context.configured))return reject();return context.principal;
  }
  return Object.freeze({async handle(request){
    let ticket;
    try{
      if(request?.method!=='POST')return Object.freeze({statusCode:405,body:Object.freeze({error:'method-not-allowed'})});
      const expected=configured();
      // Mandatory trusted SERVER verifier. It must cryptographically validate
      // this request's issuer/audience/expiry and current transport authority;
      // returning a caller-supplied body/header principal is never a binding.
      const verified=await verifyRequest(request);
      if(configured()!==expected)return reject();
      const [principal,expiresAtMillis]=own(verified,['principal','expiresAtMillis']);
      if(typeof principal!=='string'||principal.length>180||principal.trim()!==principal||/[\r\n\0]/.test(principal)||
        !Number.isSafeInteger(expiresAtMillis)||expiresAtMillis>253402300799000||!trustedScanner(principal,expected))return reject();
      ticket=Object.freeze({});contexts.set(ticket,{principal,expiresAtMillis,configured:expected});current(ticket);
      const processor=createProcessor({requireScannerContext:context=>current(context),
        readScannerPrincipal:()=>{current(ticket);return readScannerPrincipal();},now,Timestamp});
      current(ticket);const body=request.body;current(ticket);
      const result=await processor.record(ticket,body);current(ticket);
      const [status]=own(result,['status']);
      if(!['clean','manual-review','duplicate'].includes(status))return reject();current(ticket);
      return Object.freeze({statusCode:200,body:Object.freeze({status})});
    }catch{return Object.freeze({statusCode:403,body:Object.freeze({error:'initial-scan-evidence-rejected'})});}
    finally{if(ticket)contexts.delete(ticket);}
  }});
}
module.exports={createInitialScanHttpRuntimeCandidate};
// Existing private platform invocation restrictions must remain. This adapter
// neither grants invocation nor verifies real tokens by itself. The real
// verifier/HTTP responder/SDK binding and IAM/OIDC acceptance remain mandatory.
// A denied reply does not prove an earlier transaction was rolled back. No
// automatic scan retry, resend, release, deletion or credential persistence.
