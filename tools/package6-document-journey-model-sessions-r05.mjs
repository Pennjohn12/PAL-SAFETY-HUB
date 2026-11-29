// Explicit synthetic sign-ins at named test boundaries. No Auth SDK, token
// refresh, retries or product policy changes. Previously issued requests retain
// their original claims and can still expire or be revoked during an await.
export const JOURNEY_MODEL_SIGN_INS_R05=Object.freeze(['DENIALS','QUARANTINE_STATUS','CLEAN_STATUS','APPROVAL_REQUEST','PENDING_QUEUE','APPROVE','EMPTY_QUEUE','APPROVED_STATUS','DOWNLOAD']);
export function installJourneyScannerModelR05({fixture,now=Date.now}){
 const Prior=fixture.options.OAuth2Client;let used=false,receipt=null;
 fixture.options.OAuth2Client=class extends Prior{
  async verifyIdToken(request){
   if(used)throw Error('P6_R05_MODEL_SCANNER_REUSE');used=true;
   const start=now();if(!Number.isSafeInteger(start)||start<0||start>8640000000000000-600000)throw Error('P6_R05_MODEL_SCANNER_CLOCK');
   const exp=Math.floor(start/1000)+600;
   const ticket=await super.verifyIdToken(request),payload=Object.freeze({...ticket.getPayload(),exp});
   receipt=Object.freeze({stage:'SCAN',issuedAt:Math.floor(start/1000),expiresAt:exp,syntheticOnly:true});
   // Freeze one modeled issuance BEFORE the await; no expiry renewal in getter.
   return Object.freeze({getPayload:()=>payload});
  }
 };
 return Object.freeze({complete(){if(!receipt)throw Error('P6_R05_MODEL_SCANNER_MISSING');return receipt;}});
}
export function createJourneyModelSessionsR05({fixture,now=Date.now}){
 const receipts=[];let previous=-1,failed=false;
 const deny=()=>{failed=true;throw Error('P6_R05_MODEL_SESSION_ORDER');};
 return Object.freeze({
  begin(stage){
   if(failed||stage!==JOURNEY_MODEL_SIGN_INS_R05[receipts.length]||typeof now!=='function')return deny();
   const milliseconds=now();
   if(!Number.isSafeInteger(milliseconds)||milliseconds<previous||milliseconds<0||milliseconds>8640000000000000-600000)return deny();
   previous=milliseconds;const epoch=Math.floor(milliseconds/1000),old=fixture.identity.auth.token;
   // A new snapshot models a completed sign-in. It does not update requests
   // already issued and does not change current enrollment/revocation records.
   fixture.identity.auth.token=Object.freeze({...old,auth_time:epoch,iat:epoch,exp:epoch+600,firebase:Object.freeze({...old.firebase})});
   receipts.push(Object.freeze({stage,authTime:epoch,expiresAt:epoch+600,syntheticOnly:true}));
   return true;
  },
  complete(){if(failed||receipts.length!==JOURNEY_MODEL_SIGN_INS_R05.length)return deny();return Object.freeze([...receipts]);}
 });
}
