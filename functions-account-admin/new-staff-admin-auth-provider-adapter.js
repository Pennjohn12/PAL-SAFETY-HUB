'use strict';

// Local, unwired mapping from an injected Admin-Auth-shaped dependency to the
// minimized evidence consumed by the reviewed coordinators. No SDK is imported.
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
const CREATE_KEYS=['uid','email','disabled'];
function deny(){const error=Error('New staff Auth provider mapping denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function uid(value){if(typeof value!=='string'||!UID.test(value))deny();return value;}
function email(value){if(typeof value!=='string'||value.length<3||value.length>254
  ||value!==value.trim()||value!==value.toLowerCase()||/\s/.test(value))deny();
  const parts=value.split('@');if(parts.length!==2||!parts[0]||parts[0].length>64||!parts[1]
    ||!/^[a-z0-9.!#$%&'*+/=?^_{|}~-]+$/.test(parts[0])
    ||!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(parts[1]))deny();return value;}
function createdAt(value){if(typeof value!=='string'||value.length>80)deny();
  const parsed=Date.parse(value);if(!Number.isSafeInteger(parsed)||parsed<1)deny();return parsed;}
function current(value){if(!value||typeof value!=='object'||Array.isArray(value))deny();
  uid(value.uid);email(value.email);
  if(typeof value.disabled!=='boolean'||typeof value.emailVerified!=='boolean'
    ||!value.metadata||typeof value.metadata!=='object'||Array.isArray(value.metadata))deny();
  let rawFactors=[];if(value.multiFactor!==undefined){
    if(!value.multiFactor||typeof value.multiFactor!=='object'
      ||Array.isArray(value.multiFactor)||!Array.isArray(value.multiFactor.enrolledFactors))deny();
    rawFactors=value.multiFactor.enrolledFactors;}
  const factors=rawFactors.map(factor=>{
    if(!factor||typeof factor!=='object'||Array.isArray(factor))deny();
    uid(factor.uid);if(factor.factorId!=='phone')deny();
    return Object.freeze({uid:factor.uid,factorId:'phone'});});
  return Object.freeze({uid:value.uid,email:value.email,createdAt:createdAt(
    value.metadata.creationTime),disabled:value.disabled,emailVerified:value.emailVerified,
  enrolledFactors:Object.freeze(factors)});}
function acknowledgement(record,request,disabled){
  if(record.uid!==request.uid||record.email!==request.email||record.disabled!==disabled)deny();
  return Object.freeze({uid:record.uid,email:record.email,createdAt:record.createdAt,
    disabled:record.disabled});}

function createNewStaffAdminAuthProviderAdapter({auth}={}){
  if(typeof auth?.createUser!=='function'||typeof auth?.updateUser!=='function'
    ||typeof auth?.getUser!=='function')throw new TypeError('Injected Admin Auth dependency required.');
  async function createDisabled(request){exact(request,CREATE_KEYS);uid(request.uid);
    email(request.email);if(request.disabled!==true)deny();
    try{const value=current(await auth.createUser(Object.freeze({uid:request.uid,
      email:request.email,emailVerified:false,disabled:true})));
      if(value.emailVerified!==false||value.enrolledFactors.length!==0)deny();
      return acknowledgement(value,request,true);}catch{deny();}}
  async function enableDisabledAccount(request){exact(request,CREATE_KEYS);uid(request.uid);
    email(request.email);if(request.disabled!==false)deny();
    try{const value=current(await auth.updateUser(request.uid,Object.freeze({disabled:false})));
      if(value.emailVerified!==false||value.enrolledFactors.length!==0)deny();
      return acknowledgement(value,request,false);}catch{deny();}}
  async function getCurrent(targetUid){uid(targetUid);
    try{const value=current(await auth.getUser(targetUid));
      if(value.uid!==targetUid)deny();return value;}catch{deny();}}
  return Object.freeze({createDisabled,enableDisabledAccount,getCurrent});
}

module.exports={createNewStaffAdminAuthProviderAdapter};
