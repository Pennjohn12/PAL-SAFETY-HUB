'use strict';

const crypto=require('crypto');
const FEATURES=new Set(['new-hire-intake','orientation-only']);
const ALLOWED_INTAKE_HOSTS=new Set(['jobsiteresources.com','www.jobsiteresources.com',
  'pal.jobsiteresources.com','pal-safety-hub.web.app','pal-safety-hub-staging.web.app','pal-safety-hub.firebaseapp.com',
  'pennjohn12.github.io']);
function fail(){const error=new Error('SMS_TRUSTED_PREPARATION_INVALID');error.code='invalid-argument';throw error;}
function cleanText(value,max){return String(value||'').replace(/\s+/g,' ').trim().slice(0,max);}
function cleanEmail(value){return String(value||'').trim().toLowerCase();}
function profileDisabled(profile={}){const role=String(profile.role||'').trim().toLowerCase();
  const access=String(profile.accessLevel||'').trim().toLowerCase();
  return (Object.hasOwn(profile,'disabled')&&profile.disabled!==false)||role==='disabled'
    ||access==='disabled'||(Object.hasOwn(profile,'status')&&profile.status!=='active')
    ||(Object.hasOwn(profile,'accountState')&&profile.accountState!=='active');}
function evaluateOfficeAuthority({auth,profile,bootstrapAdminEmails}){
  if(!auth||typeof auth.uid!=='string'||!auth.uid||auth.token?.email_verified!==true
    ||!profile||typeof profile!=='object'||Array.isArray(profile)||!Object.keys(profile).length
    ||profileDisabled(profile)||!(bootstrapAdminEmails instanceof Set))fail();
  const email=cleanEmail(auth.token?.email),role=String(profile.role||'').toLowerCase();
  const accessLevel=String(profile.accessLevel||'').toLowerCase();
  const adminAccess=bootstrapAdminEmails.has(email)||profile.admin===true||profile.isAdmin===true
    ||['admin','administrator','owner'].includes(role)||['admin','owner'].includes(accessLevel);
  const officeAccess=adminAccess||['office','project manager','project_manager'].includes(role)
    ||accessLevel==='office';
  if(!officeAccess)fail();
  return Object.freeze({actorUid:auth.uid,email,role:adminAccess?'admin':'office',
    profileActive:true,emailVerified:true,adminAccess,officeAccess});
}
function normalizeUsPhone(value){const digits=String(value||'').replace(/\D/g,'');
  const normalized=digits.length===10?`+1${digits}`:(digits.length===11&&digits.startsWith('1')?`+${digits}`:'');
  if(!/^\+1[2-9]\d{9}$/.test(normalized))fail();return normalized;}
function validateIntakeUrl(value){try{const url=new URL(String(value||''));
    if(url.protocol!=='https:'||!ALLOWED_INTAKE_HOSTS.has(url.hostname.toLowerCase())
      ||url.username||url.password||url.port||url.hash||!url.searchParams.get('intake'))fail();
    return url.toString().slice(0,600);
  }catch{fail();}}
function verifyActiveIntakeUrl({value,intakeId,publicAccess,status,archived,packetSubmitted,now=Date.now()}){
  if(typeof intakeId!=='string'||!/^[A-Za-z0-9_-]{8,180}$/.test(intakeId)
    ||typeof now!=='number'||!Number.isFinite(now)||archived===true||packetSubmitted===true
    ||['archived','good to work'].includes(String(status||'').trim().replace(/\s+/g,' ').toLowerCase())
    ||!publicAccess||typeof publicAccess!=='object'
    ||publicAccess.version!==2||publicAccess.revokedAt!==null
    ||typeof publicAccess.tokenHash!=='string'||!/^[a-f0-9]{64}$/.test(publicAccess.tokenHash))fail();
  const url=new URL(validateIntakeUrl(value)),token=url.searchParams.get('access')||'';
  if(url.searchParams.getAll('intake').length!==1||url.searchParams.getAll('access').length!==1
    ||url.searchParams.get('intake')!==intakeId||! /^[A-Za-z0-9_-]{43}$/.test(token))fail();
  const provided=crypto.createHash('sha256').update(token).digest();
  const expected=Buffer.from(publicAccess.tokenHash,'hex');
  if(provided.length!==expected.length||!crypto.timingSafeEqual(provided,expected))fail();
  const expiry=publicAccess.expiresAt;
  let expiresAtMs=NaN;
  if(expiry instanceof Date)expiresAtMs=expiry.getTime();
  else if(expiry&&typeof expiry==='object'&&Number.isSafeInteger(expiry.seconds)
    &&Number.isInteger(expiry.nanoseconds)&&expiry.nanoseconds>=0&&expiry.nanoseconds<1e9)
    expiresAtMs=expiry.seconds*1000+expiry.nanoseconds/1e6;
  else if(expiry&&typeof expiry==='object'&&Number.isSafeInteger(expiry._seconds)
    &&Number.isInteger(expiry._nanoseconds)&&expiry._nanoseconds>=0&&expiry._nanoseconds<1e9)
    expiresAtMs=expiry._seconds*1000+expiry._nanoseconds/1e6;
  if(!Number.isFinite(expiresAtMs)||expiresAtMs<=now)fail();
  return url.toString().slice(0,600);
}
function renderSmsMessage({feature,intakeUrl,employeeName,projectName}){
  if(typeof feature!=='string'||!FEATURES.has(feature))fail();
  const url=validateIntakeUrl(intakeUrl),employee=cleanText(employeeName,80);
  const project=cleanText(projectName,100)||'your PAL jobsite';
  const greeting=employee?`${employee}, please`:'Please';
  const messageBody=feature==='orientation-only'
    ?`PAL Environmental Services: Your required safety orientation is ready. Open your secure PAL link: ${url} Reply STOP to opt out.`
    :`PAL Environmental Services: ${greeting} complete your pre-site intake for ${project}: ${url} Reply STOP to opt out.`;
  return Object.freeze({employeeName:employee,projectName:project,intakeUrl:url,
    messageBody,templateVersion:'pal-sms-template-v1'});
}
function currentSmsUsageId(value=new Date()){const date=value instanceof Date?value:new Date(value);
  if(Number.isNaN(date.getTime()))fail();return `pal-${date.getUTCFullYear()}-${String(date.getUTCMonth()+1).padStart(2,'0')}`;}
module.exports=Object.freeze({currentSmsUsageId,evaluateOfficeAuthority,normalizeUsPhone,
  renderSmsMessage,validateIntakeUrl,verifyActiveIntakeUrl});
