// Pure fixed visible-text capture. Shape validation is NOT authentic browser or
// OS evidence; no DOM/CDP, file, process, server or SDK access is present.
import {classifyLoopbackEvidence} from './package8-loopback-result-contract.mjs';
export function classifyLoopbackCapture(value,expectedSha256){
  const denied=()=>Object.freeze({status:'NATIVE_DOM_CAPTURE_REJECTED',releaseReady:false});
  try{
    const keys=['artifactSha256','elapsedMs','pageText','server'];
    if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return denied();
    const v=Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(value,k);
      if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error();return[k,d.value];}));
    if(typeof v.pageText!=='string'||v.pageText.length>8192||v.pageText.length===0)return denied();
    const page=JSON.parse(v.pageText);
    // Publisher emits canonical JSON. Refuse ambiguous duplicate keys, alternate
    // whitespace/escaping, wrapped markup or provider diagnostics, not repair them.
    if(JSON.stringify(page)!==v.pageText)return denied();
    const result=classifyLoopbackEvidence({artifactSha256:v.artifactSha256,
      origin:'http://127.0.0.1:41937/pal-native-dom-r02.html',elapsedMs:v.elapsedMs,page,server:v.server},expectedSha256);
    if(result.status!=='NATIVE_DOM_EVIDENCE_SHAPE_ACCEPTED')return denied();
    return Object.freeze({status:'NATIVE_DOM_CAPTURE_SHAPE_ACCEPTED',releaseReady:false,
      scope:result.scope,authenticityVerified:false});
  }catch{return denied();}
}
