'use strict';

// Unwired server preparation boundary. Browser input supplies only an
// idempotency key and named business intent. All authority, content, provider
// configuration and quota-month values come from injected trusted adapters.
const CLIENT_KEYS = ['feature', 'intakeId', 'intakeUrl', 'requestId'];
const AUTHORITY_KEYS = ['actorUid', 'emailVerified', 'profileActive', 'role'];
const MESSAGE_KEYS = ['employeeName', 'intakeUrl', 'messageBody', 'projectName',
  'templateVersion', 'to'];
const CONFIG_KEYS = ['callbackBaseUrl', 'providerAccountSid'];
const FEATURES = new Set(['new-hire-intake', 'orientation-only']);
function deny(){const error=new Error('SMS_PREPARATION_DENIED');error.code='permission-denied';throw error;}
function plain(value){if(!value||typeof value!=='object'||Array.isArray(value))return false;
  const prototype=Object.getPrototypeOf(value);return prototype===Object.prototype||prototype===null;}
function exact(value,keys){if(!plain(value)||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function snapshot(value){try{return structuredClone(value);}catch{deny();}}

function createSmsPreparationFacade({store,authorize,normalizeAndRender,getProviderConfig,
  getCurrentUsageMonth}={}){
  if(!store||typeof store.reserve!=='function'||typeof authorize!=='function'
    ||typeof normalizeAndRender!=='function'||typeof getProviderConfig!=='function'
    ||typeof getCurrentUsageMonth!=='function')throw new TypeError('SMS_PREPARATION_FACADE_DEPENDENCY_INVALID');
  return Object.freeze({async prepare(clientInput,authContext){
    const client=exact(snapshot(clientInput),CLIENT_KEYS);
    if(typeof client.requestId!=='string'||!/^[0-9a-f]{32}$/.test(client.requestId)
      ||typeof client.feature!=='string'||!FEATURES.has(client.feature)
      ||typeof client.intakeId!=='string'||!/^[A-Za-z0-9_-]{8,180}$/.test(client.intakeId)
      ||typeof client.intakeUrl!=='string'||client.intakeUrl.length>2048)deny();
    let authority,message,config,usageId;
    try{
      authority=exact(snapshot(await authorize(snapshot(authContext))),AUTHORITY_KEYS);
      if(typeof authority.actorUid!=='string'||!/^[A-Za-z0-9:_-]{1,128}$/.test(authority.actorUid)
        ||typeof authority.role!=='string'||!['office','admin'].includes(authority.role)||authority.profileActive!==true
        ||authority.emailVerified!==true)deny();
      message=exact(snapshot(await normalizeAndRender(Object.freeze({actorUid:authority.actorUid,
        feature:client.feature,intakeId:client.intakeId,intakeUrl:client.intakeUrl}))),MESSAGE_KEYS);
      config=exact(snapshot(await getProviderConfig()),CONFIG_KEYS);
      usageId=await getCurrentUsageMonth();
    }catch{deny();}
    if(typeof usageId!=='string'||!/^pal-\d{4}-(0[1-9]|1[0-2])$/.test(usageId))deny();
    return store.reserve(Object.freeze({actorUid:authority.actorUid,requestId:client.requestId,
      feature:client.feature,intakeId:client.intakeId,...message,...config,usageId}));
  }});
}
module.exports=Object.freeze({createSmsPreparationFacade});
