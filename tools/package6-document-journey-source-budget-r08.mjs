// R07 observed1321203ms to APPROVED_STATUS (ceiling), plus two uncompleted
// stages at the largest completed-stage duration220221ms each. This conservative
// partial-run estimate is NOT a native upper bound;120seconds reserve is separate.
// Bounded source-verifier measurement before actor or application writes.
// This is a model-based admission estimate, never a native runtime upper bound.
export const JOURNEY_SOURCE_BUDGET = Object.freeze({samples:3,modeledScopeCalls:1418,reserveMs:120000,maxRemainingMs:2100000,empiricalFloorMs:1761645});
const denied=()=>Error('P6_JOURNEY_SOURCE_BUDGET_DENIED');
export function measureDocumentJourneySourceBudget({assertCurrent,nowNs,remainingMs}){
  if(typeof assertCurrent!=='function'||typeof nowNs!=='function'||!Number.isSafeInteger(remainingMs)||remainingMs<0||remainingMs>JOURNEY_SOURCE_BUDGET.maxRemainingMs)throw denied();
  const clock=()=>{const value=nowNs();if(typeof value!=='bigint'||value<0n)throw denied();return value;};
  let previous=clock(),maximum=0n,total=0n;
  for(let i=0;i<JOURNEY_SOURCE_BUDGET.samples;i++){
    const before=clock();if(before<previous)throw denied();
    if(assertCurrent()!==true)throw denied();
    const after=clock();if(after<before)throw denied();
    const elapsed=after-before;maximum=elapsed>maximum?elapsed:maximum;total+=elapsed;previous=after;
  }
  const roundMs=ns=>(ns+999999n)/1000000n;
  const projection=roundMs(maximum*BigInt(JOURNEY_SOURCE_BUDGET.modeledScopeCalls)),measurement=roundMs(total);
  const admission=projection>BigInt(JOURNEY_SOURCE_BUDGET.empiricalFloorMs)?projection:BigInt(JOURNEY_SOURCE_BUDGET.empiricalFloorMs);
  const available=BigInt(Math.max(0,remainingMs-JOURNEY_SOURCE_BUDGET.reserveMs))-measurement;
  if(projection>BigInt(Number.MAX_SAFE_INTEGER)||measurement>BigInt(Number.MAX_SAFE_INTEGER))throw denied();
  return Object.freeze({version:1,samples:JOURNEY_SOURCE_BUDGET.samples,modeledScopeCalls:JOURNEY_SOURCE_BUDGET.modeledScopeCalls,
    maximumSampleNs:String(maximum),measurementMs:Number(measurement),projectedVerificationMs:Number(projection),
    empiricalFloorMs:JOURNEY_SOURCE_BUDGET.empiricalFloorMs,projectedAdmissionMs:Number(admission),availableAfterReserveMs:Number(available>0n?available:0n),canAttemptJourney:available>0n&&admission<=available,
    estimateOnly:true,nativeUpperBoundProven:false,nativeQualified:false,executionReady:false});
}
