// Pure evidence-shape classifier, NOT an executor or authenticity attestation.
// A future approved runner must independently collect/bind these exact fields.
export const LOOPBACK_NATIVE_STAGES=Object.freeze([
  'OWNED_DRAFT_NATIVE_CONTROLS_ALL_SEVEN','OWNED_DRAFT_NATIVE_REENTRANT_RETIREMENT','OWNED_COPY_NATIVE_DRAFT_COMPOSITION',
  'DISABLED_SOURCE_GATES_NO_SDK','INLINE_SUBMIT_LOST_ACK_NO_RESEND','FRESH_PAGE_READ_ONLY_CONFIRM',
  'AUTHORIZED_HISTORY_SYNTHETIC_RPC','NATIVE_DOM_AUTH_TRANSITIONS_AND_DETACHED_CONTROLS',
  'STALE_PENDING_REPLY_AND_DISPOSAL','NATIVE_DOM_REENTRANT_AUTH_CLEAR']);
const PASS='P8_LOOPBACK_DOM_PASS|SYNTHETIC_AUTH_RPC|10_STAGES|NO_SDK|NO_ACTIVATION';
function own(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)throw Error();
  return Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(value,k);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error();return[k,d.value];}));
}
function stages(value){
  if(!Array.isArray(value)||value.length!==LOOPBACK_NATIVE_STAGES.length||Reflect.ownKeys(value).length!==value.length+1)throw Error();
  return LOOPBACK_NATIVE_STAGES.every((s,i)=>{const d=Object.getOwnPropertyDescriptor(value,String(i));return d?.enumerable&&Object.hasOwn(d,'value')&&d.value===s;});
}
export function classifyLoopbackEvidence(value,expectedSha256){
  const reject=()=>Object.freeze({status:'NATIVE_DOM_EVIDENCE_REJECTED',releaseReady:false});
  try{
    if(typeof expectedSha256!=='string'||!/^[0-9a-f]{64}$/.test(expectedSha256))return reject();
    const v=own(value,['artifactSha256','origin','elapsedMs','page','server']);
    const p=own(v.page,['status','text','stages','failed','finished','networkAttempts','violations']);
    const s=own(v.server,['claimCount','servedCount','unexpectedRequestCount','host','port','family','shutdownVerified']);
    if(v.artifactSha256!==expectedSha256||v.origin!=='http://127.0.0.1:41937/pal-native-dom-r02.html'||
      !Number.isSafeInteger(v.elapsedMs)||v.elapsedMs<0||v.elapsedMs>60000||p.status!=='PASS'||p.text!==PASS||!stages(p.stages)||
      p.failed!==false||p.finished!==true||p.networkAttempts!==0||p.violations!==0||
      s.claimCount!==1||s.servedCount!==1||s.unexpectedRequestCount!==0||s.host!=='127.0.0.1'||s.port!==41937||s.family!=='IPv4'||
      s.shutdownVerified!==true)return reject();
    return Object.freeze({status:'NATIVE_DOM_EVIDENCE_SHAPE_ACCEPTED',releaseReady:false,
      scope:'SYNTHETIC_AUTH_RPC_STORAGE_NO_SDK_NO_HTTP_JWT_RULES_PROVIDER_ACCEPTANCE'});
  }catch{return reject();}
}
