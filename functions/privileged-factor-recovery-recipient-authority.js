'use strict';

const {validatePrivilegedFactorRecoverySecurityEvent}=require('./privileged-factor-recovery-security-event');
function deny(){const e=new Error('Privileged factor recovery recipient authority denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function uid(v){if(typeof v!=='string'||!/^[A-Za-z0-9:_-]{1,128}$/.test(v))deny();return v;}
function order(a,b){return a<b?-1:a>b?1:0;}
function config(value){if(!Array.isArray(value)||value.length<1||value.length>8)deny();for(let i=0;i<value.length;i++){
  uid(value[i]);if(i&&order(value[i-1],value[i])>=0)deny();}return Object.freeze([...value]);}
function event(value){if(!value||typeof value!=='object'||Array.isArray(value))deny();const expected=value.eventType==='ROTATION_COMPLETED'
  ?{eventType:value.eventType,subjectUid:value.subjectUid,generation:value.generation,createdAt:value.createdAt}
  :{eventType:value.eventType,operationId:value.operationId,subjectUid:value.subjectUid,action:value.action,createdAt:value.createdAt};
  return validatePrivilegedFactorRecoverySecurityEvent(value,expected);}
function records(profile,user,expectedUid){exact(profile,['uid','role','accessLevel','accountState','disabled']);
  exact(user,['uid','disabled','emailVerified']);if(uid(profile.uid)!==expectedUid||uid(user.uid)!==expectedUid||user.disabled!==false
    ||user.emailVerified!==true)deny();return {profile,user};}
function security(profile){if(profile.role!=='admin'||profile.accessLevel!=='admin'||profile.accountState!=='active'||profile.disabled!==false)deny();}
function subject(profile,eventType){if(!['admin','office'].includes(profile.role)||profile.accessLevel!==profile.role)deny();
  if(eventType==='ROTATION_COMPLETED'){if(profile.accountState!=='active'||profile.disabled!==false)deny();}
  else if(!['factor-recovery-pending','factor-recovery-complete'].includes(profile.accountState)||profile.disabled!==true)deny();}
function createPrivilegedFactorRecoveryRecipientAuthority({securityRecipientUids,readProfileProjection,readAuthUserProjection}={}){const fixed=config(securityRecipientUids);
  if(typeof readProfileProjection!=='function'||typeof readAuthUserProjection!=='function')deny();return Object.freeze({resolve:async value=>{try{
    const source=event(value),recovery=source.eventType!=='ROTATION_COMPLETED',effective=Object.freeze(fixed.filter(id=>!recovery||id!==source.subjectUid));
    if(effective.length<1)deny();const ids=[...new Set([...effective,source.subjectUid])].sort(order),pairs=new Map(await Promise.all(ids.map(async id=>[id,records(
      await readProfileProjection(id),await readAuthUserProjection(id),id)])));for(const id of effective)security(pairs.get(id).profile);
    subject(pairs.get(source.subjectUid).profile,source.eventType);return Object.freeze({subjectRecipientUid:source.subjectUid,
      securityRecipientUids:effective});}catch{deny();}}});}

module.exports={createPrivilegedFactorRecoveryRecipientAuthority};
