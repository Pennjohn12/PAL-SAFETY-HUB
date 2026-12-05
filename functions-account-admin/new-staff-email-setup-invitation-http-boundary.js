'use strict';

// Unwired normalized HTTP boundary. A future framework adapter must construct
// this exact request shape without logging or retaining the raw body/secret.
const HEX=/^[a-f0-9]{64}$/;
const TOKEN=/^[A-Za-z0-9_-]{43}$/;
const REQUEST_KEYS=['method','origin','contentType','queryString','csrfToken','bodyBytes'];
const BODY_KEYS=['operationId','invitationSecret'];
const RESULT_KEYS=['decision','operationId','setupId','possessionId',
  'invitationPossessionConfirmed','emailVerified','passwordEstablished','mfaSatisfied',
  'enableAuthorized','profileActivationAuthorized','roleAuthorized'];
const HEADERS=Object.freeze({'cache-control':'no-store, max-age=0','pragma':'no-cache',
  'content-type':'application/json; charset=utf-8',
  'referrer-policy':'no-referrer','x-content-type-options':'nosniff',
  'content-security-policy':"default-src 'none'; frame-ancestors 'none'"});
function exact(value,keys){
  try{
    if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))
      ||Reflect.ownKeys(value).length!==keys.length)return null;
    const copy={};
    for(const key of keys){const d=Object.getOwnPropertyDescriptor(value,key);
      if(!d?.enumerable||!Object.hasOwn(d,'value'))return null;copy[key]=d.value;}
    return Object.freeze(copy);
  }catch{return null;}
}
function response(statusCode,body){return Object.freeze({statusCode,headers:HEADERS,body});}
function denied(statusCode=400){return response(statusCode,'{"accepted":false}');}
function landing(head=false){return response(200,head?'':'{"continue":true}');}
function validOrigin(value){try{const parsed=new URL(value);return parsed.protocol==='https:'
    &&parsed.origin===value;}catch{return false;}}

function createNewStaffEmailSetupInvitationHttpBoundary({possession,expectedOrigin,verifyCsrf,
  maxBodyBytes=512}={}){
  if(typeof possession?.consume!=='function'||!validOrigin(expectedOrigin)
    ||typeof verifyCsrf!=='function'||!Number.isSafeInteger(maxBodyBytes)
    ||maxBodyBytes<128||maxBodyBytes>2048)
    throw new TypeError('Trusted invitation HTTP dependencies required.');

  async function handle(value){
    const request=exact(value,REQUEST_KEYS);
    if(!request||typeof request.method!=='string'
      ||typeof request.queryString!=='string'||!Buffer.isBuffer(request.bodyBytes))
      return denied();
    let bytes;
    try{
      if(request.bodyBytes.length>maxBodyBytes)return denied();
      bytes=Buffer.from(request.bodyBytes); // Own bounded bytes before asynchronous CSRF work.
    }catch{return denied();}
    const method=request.method;
    if(method==='GET'||method==='HEAD'){
      if(request.queryString!==''||bytes.length!==0)return denied();
      return landing(method==='HEAD');
    }
    if(method!=='POST')return denied(405);
    if(request.origin!==expectedOrigin||request.queryString!==''
      ||request.contentType!=='application/json'||bytes.length<1
      ||bytes.length>maxBodyBytes||typeof request.csrfToken!=='string'
      ||!TOKEN.test(request.csrfToken))return denied();
    let body;try{body=exact(JSON.parse(bytes.toString('utf8')),BODY_KEYS);}catch{return denied();}
    if(!body||typeof body.operationId!=='string'||!HEX.test(body.operationId)
      ||typeof body.invitationSecret!=='string'||!TOKEN.test(body.invitationSecret))
      return denied();
    let csrfValid=false;
    try{csrfValid=await verifyCsrf(request.csrfToken);}catch{return denied(403);}
    if(csrfValid!==true)return denied(403);
    try{const result=exact(await possession.consume({operationId:body.operationId,
        invitationSecret:body.invitationSecret}),RESULT_KEYS);
      if(!result
        ||!['CONFIRM_INVITATION_POSSESSION','OBSERVE_ONLY'].includes(result.decision)
        ||result.operationId!==body.operationId||typeof result.setupId!=='string'||!HEX.test(result.setupId)
        ||typeof result.possessionId!=='string'||!HEX.test(result.possessionId)||result.invitationPossessionConfirmed!==true
        ||result.emailVerified!==false||result.passwordEstablished!==false
        ||result.mfaSatisfied!==false||result.enableAuthorized!==false
        ||result.profileActivationAuthorized!==false||result.roleAuthorized!==false)
        return denied(403);
      return response(202,'{"accepted":true}');
    }catch{return denied(403);}
  }
  return Object.freeze({handle});
}

module.exports={createNewStaffEmailSetupInvitationHttpBoundary};
