// Source-only successor. Keeps the pinned lock transport budgets/retry/closure
// behavior; adds loopback route identity and request containment before dispatch.
import {createHash} from 'node:crypto';
import {buildDocumentLockTransportSource} from './package6-document-lock-transport-source.mjs';
const priorPin='70881564e3435e7319b94495499a48195302f4b2c69d819c1f19d6dffcb513ed';
const sha=v=>createHash('sha256').update(v).digest('hex');
const denied=()=>{throw Error('P6_DOCUMENT_JOURNEY_TRANSPORT_SOURCE_DENIED');};
function once(source,a,b){if(source.split(a).length!==2)denied();return source.replace(a,()=>b);}
export function buildDocumentJourneyTransportSource(build=buildDocumentLockTransportSource){
  const prior=build();if(sha(prior.source)!==priorPin||prior.manifest.sha256!==priorPin)denied();
  let source=once(prior.source,'createDocumentLockTransportGuard({db,startedAtMs,assertScope,now})',
    'createDocumentJourneyTransportGuard({db,startedAtMs,assertScope,now,backendGuard})');
  source=once(source,"  const names=['createCallOptions','_retry','requestStream']",`  const backendCurrent=own(backendGuard,'assertCurrent'),backendRequest=own(backendGuard,'assertRequest');
  if(typeof backendCurrent!=='function'||typeof backendRequest!=='function'||types.isProxy(backendCurrent)||types.isProxy(backendRequest))throw denied();
  const names=['createCallOptions','_retry','requestStream']`);
  source=once(source,"    const stamp=now();if(unsafe||closed||!Number.isSafeInteger(stamp)||stamp<startedAtMs||stamp>=manifest.notAfterMs||assertScope()!==true)fail('SCOPE');",`    if(unsafe||closed)fail('TERMINAL');
    let stamp;
    try{stamp=now();if(unsafe||closed||!Number.isSafeInteger(stamp)||stamp<startedAtMs||stamp>=manifest.notAfterMs||assertScope()!==true)fail('SCOPE');}catch{fail('SCOPE');}
    // Scope callbacks may have swallowed a failing close or changed endpoints.
    if(unsafe||closed)fail('SCOPE_POSTFLIGHT');
    try{if(own(backendGuard,'assertCurrent')!==backendCurrent||own(backendGuard,'assertRequest')!==backendRequest||Reflect.apply(backendCurrent,backendGuard,[])!==true)fail('BACKEND_IDENTITY');}catch{fail('BACKEND_IDENTITY');}
    // The backend's getter is also a callback. Recheck terminal state and all
    // function identities before the existing channel/hook postflight below.
    if(unsafe||closed||own(backendGuard,'assertCurrent')!==backendCurrent||own(backendGuard,'assertRequest')!==backendRequest)fail('BACKEND_POSTFLIGHT');`);
  source=once(source,'        const stream=await Reflect.apply(original.requestStream,db,[name,false,request,tag]);',
    `        const admitted=Reflect.apply(backendRequest,backendGuard,[name,request]);state();
        const stream=await Reflect.apply(original.requestStream,db,[name,false,admitted,tag]);`);
  return Object.freeze({source,manifest:Object.freeze({...prior.manifest,sha256:sha(source),bytes:Buffer.byteLength(source),priorTransportSha256:priorPin,
    canonicalOnly:false,scope:'CANONICAL_PLUS_FIXED_PREAUTH_DENIALS_ACTOR_RECHECKS_AND_ACCEPTANCE_READS',
    preauthorityDenialCalls:3,finalActorBaselineReadStreams:3,directAcceptanceReadStreams:2,additionalApplicationWrites:0,additionalQueryStreams:0,
    capBasis:'Unchanged ceilings of 256 read streams, 320 call options, and six canonical queries cover the canonical workflow, fixed three zero-write preauthority denials, final three actor baseline reads, and two direct acceptance reads (grant before scan and consumed approval after download). No extra query or application-write allowance. Separate actor setup transport remains outside these ceilings. Ceilings are not observed counts or native no-reconnect proof.',
    sourceOnly:true,requestContainmentAdded:true,processOwnershipProven:false,executionReady:false,nativeQualified:false})});
}
