// Finite synthetic input/output contract for the actual current document host.
// No SDK import, database access, listener, seed, cleanup or execution approval.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {DOCUMENT_CALLABLE_BRIDGE_SCOPE} from './package6-document-server-client-callable-bridge.mjs';

const deny=()=>{throw Error('P6_DOCUMENT_CLIENT_INTAKE_FIXTURE_DENIED');};
const freeze=value=>{if(value&&typeof value==='object'){for(const child of Object.values(value))freeze(child);Object.freeze(value);}return value;};
const hash=value=>createHash('sha256').update(value).digest('hex');
const IDS=freeze({active:'p6-client-server-active-r01',expired:'p6-client-server-expired-r01',closed:'p6-client-server-closed-r01'});
const TOKEN='synthetic-client-server-capability-r01';
const BAD_TOKEN='synthetic-client-server-wrong-capability-r01';
const BASIC=freeze({name:'Synthetic Updated',phone:'',email:'synthetic@example.invalid',trade:'Synthetic trade',
  emergencyContactName:'Synthetic contact',emergencyContactPhone:'',employeeNotes:'Synthetic ordinary update'});
const PUBLIC=freeze({name:'Synthetic Initial',phone:'',email:'initial@example.invalid',trade:'Synthetic trade',
  emergencyContactName:'Synthetic contact',emergencyContactPhone:'',employeeNotes:'Synthetic initial note',
  status:'Awaiting Documents',payrollIdUploadCount:0,w4Completed:false});
// These are synthetic sentinels, not people, identifiers or real credentials.
const PRIVATE=freeze({w4Form:{marker:'SYNTHETIC_W4_MUST_NOT_BE_RETURNED'},
  payrollIdFiles:[{marker:'SYNTHETIC_PAYROLL_MUST_NOT_BE_RETURNED'}],
  privateMarker:'SYNTHETIC_INTERNAL_MUST_NOT_BE_RETURNED'});
const pathFor=kind=>'newHireIntakes/'+IDS[kind];
function equal(actual,expected){if(!isDeepStrictEqual(actual,expected))deny();}
function publicRow(kind,updated=false){return {id:IDS[kind],...PUBLIC,...(updated?BASIC:{}),...(kind==='closed'?{packetSubmitted:true}:{})};}

export function createDocumentServerClientIntakeFixture({startedAtMs}){
  if(!Number.isSafeInteger(startedAtMs)||startedAtMs<0||startedAtMs>8640000000000000-600000)deny();
  const expiry=startedAtMs+600000,expiredAt=Math.max(0,startedAtMs-1000);
  const get=(id,kind,token=TOKEN)=>({id,route:'getPublicIntakeV2',data:{intakeId:IDS[kind],token}});
  const update=(id,kind,token=TOKEN)=>({id,route:'updatePublicIntakeV2',data:{intakeId:IDS[kind],token,action:'basic',
    payload:{...BASIC,...(token===BAD_TOKEN?{name:'SYNTHETIC DENIED UPDATE MUST NOT APPLY'}:{})}}});
  const cases=freeze([get('read-active','active'),update('update-basic','active'),get('read-updated','active'),
    get('wrong-token-read','active',BAD_TOKEN),update('wrong-token-update','active',BAD_TOKEN),
    get('read-after-denial','active'),get('expired-read','expired'),update('closed-update','closed')]);
  const expected=freeze([
    {data:{intake:publicRow('active'),expiresAt:new Date(expiry).toISOString()}},
    {data:{intake:publicRow('active',true)}},
    {data:{intake:publicRow('active',true),expiresAt:new Date(expiry).toISOString()}},
    {code:'functions/permission-denied'},{code:'functions/permission-denied'},
    {data:{intake:publicRow('active',true),expiresAt:new Date(expiry).toISOString()}},
    {code:'functions/deadline-exceeded'},{code:'functions/permission-denied'}
  ]);
  const manifest=freeze({version:1,scope:'FINITE_SYNTHETIC_PUBLIC_INTAKE_CALLABLE_SOURCE_PREPARATION',
    project:DOCUMENT_CALLABLE_BRIDGE_SCOPE.project,bundleSha256:DOCUMENT_CALLABLE_BRIDGE_SCOPE.bundleSha256,
    startedAtMs,notAfterMs:startedAtMs+240000,seedPaths:Object.values(IDS).map(id=>'newHireIntakes/'+id),
    seedCount:3,caseCount:8,applicationWriteCount:1,applicationWritePath:pathFor('active'),
    applicationWriteKeys:[...Object.keys(BASIC),'source','updatedAt'].sort(),
    otherCollectionsAllowed:false,storageObjects:0,authCalls:0,scannerCalls:0,
    nativeQualified:false,executionReady:false,cleanupReady:false});
  let next=0,unsafe=false,snapshotsVerified=false;
  const fail=()=>{unsafe=true;deny();};
  function seedEntries(Timestamp){
    if(typeof Timestamp?.fromMillis!=='function')deny();
    return Object.entries(IDS).map(([kind,id])=>({path:'newHireIntakes/'+id,data:{...structuredClone(PUBLIC),...structuredClone(PRIVATE),
      ...(kind==='closed'?{packetSubmitted:true}:{}),publicAccess:{tokenHash:hash(TOKEN),expiresAt:Timestamp.fromMillis(kind==='expired'?expiredAt:expiry)}}}));
  }
  function assertOutcome(caseId,result){
    if(unsafe||next>=cases.length||cases[next].id!==caseId)fail();
    try{equal(result,expected[next]);}catch{fail();}next++;
    return Object.freeze({caseId,matched:true,nativeQualified:false});
  }
  function assertFinalSnapshots(entries,isTimestamp){
    if(unsafe||next!==cases.length||snapshotsVerified||!Array.isArray(entries)||entries.length!==3||typeof isTimestamp!=='function')fail();
    try{
      const actual=new Map(entries.map(entry=>[entry.path,entry.data]));
      if(actual.size!==3)fail();
      for(const [kind,id]of Object.entries(IDS)){
        const row=actual.get('newHireIntakes/'+id);if(!row)fail();
        const access=row.publicAccess;if(!access||!isTimestamp(access.expiresAt))fail();
        equal(access.expiresAt.toMillis(),kind==='expired'?expiredAt:expiry);
        const normalized={...row,publicAccess:{...access,expiresAt:kind==='expired'?expiredAt:expiry}};
        const expectedRow={...structuredClone(PUBLIC),...structuredClone(PRIVATE),...(kind==='closed'?{packetSubmitted:true}:{}),
          publicAccess:{tokenHash:hash(TOKEN),expiresAt:kind==='expired'?expiredAt:expiry}};
        if(kind==='active'){
          if(!isTimestamp(row.updatedAt))fail();
          // Native Firestore timestamps can retain sub-millisecond precision.
          const stamp=row.updatedAt.toMillis();if(!Number.isFinite(stamp)||stamp<startedAtMs||stamp>manifest.notAfterMs)fail();
          Object.assign(expectedRow,BASIC,{source:'public-guided-intake',updatedAt:stamp});normalized.updatedAt=stamp;
        }
        equal(normalized,expectedRow);
      }
      snapshotsVerified=true;
    }catch{fail();}
    return Object.freeze({snapshotsMatched:3,nativeQualified:false});
  }
  return Object.freeze({cases,manifest,seedEntries,assertOutcome,assertFinalSnapshots,
    diagnostic:()=>Object.freeze({matched:next,total:cases.length,unsafe,snapshotsVerified,
      complete:!unsafe&&next===cases.length&&snapshotsVerified,nativeQualified:false,executionReady:false,
      missing:Object.freeze(['NATIVE_HTTP_CLIENT_AND_SERVER_RUN','NATIVE_COMMIT_AND_NO_EXTRA_WRITE_WITNESS',
        'EXACT_BACKEND_ISOLATION_AND_CLEANUP','FRESH_EXACT_EXECUTION_APPROVAL'])})});
}
