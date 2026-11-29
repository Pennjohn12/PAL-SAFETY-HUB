'use strict';
const {bindLinkedFieldSessionAuth}=require('../functions/linked-field-session-service');
const {createPrivilegedAuthPolicy}=require('../functions-employee-link/privileged-auth-policy');
const fail=()=>{throw Object.assign(Error('Protected vault access is unavailable.'),{code:'permission-denied'});};
// INACTIVE approved-policy reuse. No SDK imports, grants or default activation.
function createSensitiveVaultActorCandidate({authApi,readProfile,now,readActivationMode}={}){
  if(typeof authApi?.getUser!=='function'||typeof readProfile!=='function'||typeof now!=='function'||typeof readActivationMode!=='function')return fail();
  const gate=()=>{if(readActivationMode()!=='enabled')return fail();};
  return Object.freeze({async requireActor(auth){
    try{
      gate();const bound=bindLinkedFieldSessionAuth(auth,authApi,now);
      const profile=await readProfile(bound.auth.uid);gate();
      if(!profile||profile.accountState!=='active'||profile.disabled!==false||profile.operationLock!=null||profile.factorOperationLock!=null)return fail();
      const policy=createPrivilegedAuthPolicy({readProfile:async()=>profile,authApi:bound.authApi,nowSeconds:now});
      const actor=await policy.requireFreshMfa({auth:bound.auth});gate();
      if(actor.role!=='admin'&&profile.sensitiveVaultAccess!==true)return fail();
      // Re-read the current permission record after provider work, not a cached
      // Office role. No actor authority is derived from request body or email.
      const fresh=await readProfile(bound.auth.uid);gate();
      if(!fresh||JSON.stringify(fresh)!==JSON.stringify(profile))return fail();
      return Object.freeze({uid:actor.uid,email:actor.email,role:actor.role,sensitiveVaultAccess:profile.sensitiveVaultAccess===true});
    }catch{return fail();}
  }});
}
module.exports={createSensitiveVaultActorCandidate};
