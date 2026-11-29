'use strict';

const {createSmsPreparationFacade}=require('./sms-preparation-facade');
const {currentSmsUsageId,evaluateOfficeAuthority,normalizeUsPhone,renderSmsMessage,verifyActiveIntakeUrl}
  =require('./sms-trusted-preparation-policy');
function deny(){const error=new Error('SMS_PREPARATION_DENIED');error.code='permission-denied';throw error;}
function plain(value){if(!value||typeof value!=='object'||Array.isArray(value))return false;
  const prototype=Object.getPrototypeOf(value);return prototype===Object.prototype||prototype===null;}
function exact(value,keys){if(!plain(value)||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function copy(value){try{return structuredClone(value);}catch{deny();}}

function createSmsTrustedPreparationAdapter({store,getUserProfile,getIntake,getProviderConfig,
  bootstrapAdminEmails,now}={}){
  if(!store||typeof store.reserve!=='function'||typeof getUserProfile!=='function'
    ||typeof getIntake!=='function'||typeof getProviderConfig!=='function'
    ||!(bootstrapAdminEmails instanceof Set)||typeof now!=='function')
    throw new TypeError('SMS_TRUSTED_ADAPTER_DEPENDENCY_INVALID');
  return createSmsPreparationFacade({store,
    async authorize(auth){
      if(!plain(auth)||typeof auth.uid!=='string'||!auth.uid)deny();
      const profile=copy(await getUserProfile(auth.uid));
      const result=evaluateOfficeAuthority({auth:copy(auth),profile,bootstrapAdminEmails});
      return Object.freeze({actorUid:result.actorUid,role:result.role,
        profileActive:result.profileActive,emailVerified:result.emailVerified});
    },
    async normalizeAndRender(intent){
      exact(intent,['actorUid','feature','intakeId','intakeUrl']);
      const intake=copy(await getIntake(intent.intakeId));
      const keys=Object.hasOwn(intake||{},'employeeName')
        ?['archived','employeeName','intakeId','packetSubmitted','phone','projectName','publicAccess','status']
        :['archived','intakeId','packetSubmitted','phone','projectName','publicAccess','status'];
      exact(intake,keys);
      if(typeof intake.intakeId!=='string'||intake.intakeId!==intent.intakeId)deny();
      const intakeUrl=verifyActiveIntakeUrl({value:intent.intakeUrl,intakeId:intake.intakeId,
        publicAccess:intake.publicAccess,status:intake.status,archived:intake.archived,
        packetSubmitted:intake.packetSubmitted,now:now().getTime()});
      const rendered=renderSmsMessage({feature:intent.feature,intakeUrl,
        employeeName:intake.employeeName,projectName:intake.projectName});
      return Object.freeze({to:normalizeUsPhone(intake.phone),...rendered});
    },
    async getProviderConfig(){return exact(copy(await getProviderConfig()),
      ['callbackBaseUrl','providerAccountSid']);},
    getCurrentUsageMonth(){return currentSmsUsageId(now());}
  });
}
module.exports=Object.freeze({createSmsTrustedPreparationAdapter});
