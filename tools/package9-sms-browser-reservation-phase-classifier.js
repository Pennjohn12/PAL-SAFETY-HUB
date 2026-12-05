'use strict';
const fs=require('fs');
const PHASES=Object.freeze(['GUARD','INITIALIZED','CONCURRENT','QUEUED_CANCEL','POST_GRANT_ABORT','AMBIGUOUS_OBSERVE','ACTOR_DRIFT','RELEASE_FAILURE','ROWS','MANIFEST','CLEANUP']);
const DIAG_PHASES=Object.freeze(['PROCESS_BOOTSTRAP_ENTERED','FIXTURE_BODY_ENTERED','BEFORE_COMPOSITION_IMPORT','AFTER_COMPOSITION_IMPORT','BEFORE_FIREBASE_ADMIN_RESOLVE','AFTER_FIREBASE_ADMIN_RESOLVE','BEFORE_FIREBASE_ADMIN_REQUIRE','AFTER_FIREBASE_ADMIN_REQUIRE','BEFORE_PREPARED_STORE_REQUIRE','AFTER_PREPARED_STORE_REQUIRE','BEFORE_TRUSTED_ADAPTER_REQUIRE','AFTER_TRUSTED_ADAPTER_REQUIRE','MODULE_LOADED','BEFORE_HOOK_ENTERED','BEFORE_HOOK_EXITED','TEST_CONCURRENT_ENTERED','TEST_CONCURRENT_PREPARE_ENTERED','TEST_CONCURRENT_PREPARE_EXITED','TEST_CONCURRENT_RESULT_ASSERTED','TEST_CONCURRENT_IDENTITY_ASSERTED','TEST_CONCURRENT_USAGE_READ_ENTERED','TEST_CONCURRENT_USAGE_READ_EXITED','TEST_CONCURRENT_USAGE_EXISTS_ASSERTED','TEST_CONCURRENT_USAGE_SHAPE_ASSERTED','TEST_CONCURRENT_USAGE_ASSERTED','TEST_CONCURRENT_EXITED','TEST_QUEUED_ENTERED','QUEUED_CANCEL_ENTERED','QUEUED_CANCEL_FIRST_HELD','QUEUED_CANCEL_SECOND_QUEUED','QUEUED_CANCEL_ABORTED','QUEUED_CANCEL_REJECTED','QUEUED_CANCEL_DRAINED','QUEUED_CANCEL_EXITED','POST_GRANT_ABORT_ENTERED','POST_GRANT_ABORT_EXITED','TEST_QUEUED_EXITED','TEST_RECOVERY_ENTERED','AMBIGUOUS_OBSERVE_ENTERED','AMBIGUOUS_OBSERVE_EXITED','ACTOR_DRIFT_ENTERED','ACTOR_DRIFT_PREPARE_HELD','ACTOR_DRIFT_ACTOR_CHANGED','ACTOR_DRIFT_REJECTED','ACTOR_DRIFT_LOCK_DRAINED','ACTOR_DRIFT_STATE_ASSERTED','ACTOR_DRIFT_ROWS_ASSERTED','ACTOR_DRIFT_EXITED','RELEASE_RECOVERY_ENTERED','RELEASE_RECOVERY_EXITED','EVIDENCE_ENTERED','EVIDENCE_EXITED','TEST_RECOVERY_EXITED','AFTER_HOOK_ENTERED','AFTER_HOOK_EXITED']);
const OUTPUT_DIAG_PHASES=Object.freeze(DIAG_PHASES.slice(1));
const COMPLETE='PAL_PACKAGE9_SMS_BROWSER_RESERVATION_MATRIX_COMPLETE';
const EVIDENCE_PREFIX='P9_BROWSER_RESERVATION_ROW=';
const MANIFEST_PREFIX='P9_BROWSER_RESERVATION_MANIFEST=';
function normalizeTapDiagnostic(row){
  if(row.startsWith('# P9_BROWSER_RESERVATION_')||row===`# ${COMPLETE}`)return row.slice(2);
  return row;
}
function exactEvidence(rows){
  const reserved=rows.filter(row=>row.startsWith(EVIDENCE_PREFIX)||row.startsWith(MANIFEST_PREFIX));
  const evidence=reserved.filter(row=>row.startsWith(EVIDENCE_PREFIX));
  if(evidence.length!==4||reserved.length!==5)return null;
  const parsed=[];
  try{for(const row of evidence){const value=JSON.parse(row.slice(EVIDENCE_PREFIX.length));if(!value||typeof value!=='object'||Array.isArray(value))return null;parsed.push(value);}}catch{return null;}
  const byKind=new Map(parsed.map(value=>[value.kind,value]));
  if(byKind.size!==4||!['SETTINGS','USAGE','LOG','CLAIM'].every(kind=>byKind.has(kind)))return null;
  const settings=byKind.get('SETTINGS'),usage=byKind.get('USAGE'),log=byKind.get('LOG'),claim=byKind.get('CLAIM');
  if(Object.keys(settings).sort().join('|')!=='fixtureOwner|kind|path|smsMonthlyLimit'||settings.path!=='integrationSettings/pal'||settings.fixtureOwner!=='ACTOR'||settings.smsMonthlyLimit!==10)return null;
  if(Object.keys(usage).sort().join('|')!=='fixtureOwner|kind|path|smsSent'||!/^usage\/pal-\d{4}-(0[1-9]|1[0-2])$/.test(usage.path)||usage.fixtureOwner!=='ACTOR'||usage.smsSent!==1)return null;
  if(Object.keys(log).sort().join('|')!=='actorUidHash|dispatchState|kind|logId|path|requestIdHash|reservationActive|schema|status|usageId'||!/^integrationSmsLogs\/smsv2_[0-9a-f]{64}$/.test(log.path)||log.logId!==log.path.split('/')[1]||!/^[0-9a-f]{64}$/.test(log.actorUidHash)||!/^[0-9a-f]{64}$/.test(log.requestIdHash)||log.schema!=='PAL_SMS_PREPARED_V2'||log.dispatchState!=='prepared'||log.reservationActive!==true||log.status!=='submitting'||log.usageId!==usage.path.split('/')[1])return null;
  if(Object.keys(claim).sort().join('|')!=='actorUidHash|kind|logId|path|requestIdHash|schema'||!/^integrationSmsRequestClaims\/[0-9a-f]{64}$/.test(claim.path)||!/^[0-9a-f]{64}$/.test(claim.actorUidHash)||!/^[0-9a-f]{64}$/.test(claim.requestIdHash)||claim.schema!=='PAL_SMS_REQUEST_CLAIM_V1'||claim.logId!==log.logId||claim.actorUidHash!==log.actorUidHash||claim.requestIdHash!==log.requestIdHash)return null;
  let manifest;try{manifest=JSON.parse(reserved.find(row=>row.startsWith(MANIFEST_PREFIX)).slice(MANIFEST_PREFIX.length));}catch{return null;}
  if(!Array.isArray(manifest)||manifest.length!==4||new Set(manifest).size!==4||manifest.some(value=>typeof value!=='string'))return null;
  const expected=[settings.path,usage.path,log.path,claim.path].sort();if(JSON.stringify(manifest.slice().sort())!==JSON.stringify(expected))return null;
  return parsed;
}
function classifyDetailed(text,exitCode){
  if(typeof text!=='string'||!Number.isInteger(exitCode))return {phase:'INVALID',complete:false,valid:false,reason:'INPUT_INVALID'};
  const rows=text.split(/\r?\n/).filter(Boolean).map(normalizeTapDiagnostic),invalidPhaseRows=rows.filter(row=>row.startsWith('P9_BROWSER_RESERVATION_PHASE=')&&!/^P9_BROWSER_RESERVATION_PHASE=[A-Z_]+$/.test(row)),invalidDiagRows=rows.filter(row=>row.startsWith('P9_BROWSER_RESERVATION_DIAG=')&&!/^P9_BROWSER_RESERVATION_DIAG=[A-Z_]+$/.test(row)),invalidReservedRows=rows.filter(row=>row.startsWith('P9_BROWSER_RESERVATION_')&&!row.startsWith('P9_BROWSER_RESERVATION_PHASE=')&&!row.startsWith('P9_BROWSER_RESERVATION_DIAG=')&&!row.startsWith(EVIDENCE_PREFIX)&&!row.startsWith(MANIFEST_PREFIX)&&row!==COMPLETE),diagRows=rows.filter(row=>/^P9_BROWSER_RESERVATION_DIAG=[A-Z_]+$/.test(row)),markers=rows.filter(row=>/^P9_BROWSER_RESERVATION_PHASE=[A-Z_]+$/.test(row));
  const expected=PHASES.map(phase=>`P9_BROWSER_RESERVATION_PHASE=${phase}`);
  if(!exactEvidence(rows))return {phase:'INVALID',complete:false,valid:false,reason:'EVIDENCE_INVALID'};
  const expectedDiag=OUTPUT_DIAG_PHASES.map(phase=>`P9_BROWSER_RESERVATION_DIAG=${phase}`);
  if(invalidDiagRows.length||diagRows.length!==expectedDiag.length||diagRows.some((row,index)=>row!==expectedDiag[index]))return {phase:'INVALID',complete:false,valid:false,reason:'DIAGNOSTIC_SEQUENCE_INVALID'};
  if(invalidPhaseRows.length||invalidReservedRows.length||markers.length!==expected.length||markers.some((row,index)=>row!==expected[index]))return {phase:'INVALID',complete:false,valid:false,reason:'PHASE_SEQUENCE_INVALID'};
  const summaries=['tests','pass','fail','skipped','todo'].map(label=>rows.filter(row=>new RegExp(`^# ${label} \\d+$`).test(row)));if(summaries.some(rowsForLabel=>rowsForLabel.length!==1))return {phase:'INVALID',complete:false,valid:false,reason:'TAP_SUMMARY_INVALID'};
  const summaryValues=summaries.map(rowsForLabel=>Number(rowsForLabel[0].split(' ')[2]));if(summaryValues.join('|')!=='3|3|0|0|0')return {phase:'INVALID',complete:false,valid:false,reason:'TAP_SUMMARY_INVALID'};
  const completeRows=rows.filter(row=>row===COMPLETE),complete=completeRows.length===1;
  const completionIndex=rows.indexOf(COMPLETE),lastMarkerIndex=rows.lastIndexOf(expected[expected.length-1]);
  const positioned=complete&&completionIndex>lastMarkerIndex;
  if(!positioned)return {phase:'INVALID',complete:false,valid:false,reason:'COMPLETION_INVALID'};
  if(exitCode!==0)return {phase:'NONZERO',complete:true,valid:true,reason:'CHILD_NONZERO'};
  return {phase:'PASS',complete:true,valid:true,reason:'PASS'};
}
function classify(text,exitCode){const result=classifyDetailed(text,exitCode);return {phase:result.phase,complete:result.complete,valid:result.valid};}
function partialProgress(text){
  if(typeof text!=='string')return {diagnostic:'UNDETERMINED',phase:'UNDETERMINED'};
  const rows=text.split(/\r?\n/).filter(Boolean).map(normalizeTapDiagnostic),diagRows=rows.filter(row=>row.includes('P9_BROWSER_RESERVATION_DIAG=')),markers=rows.filter(row=>row.startsWith('P9_BROWSER_RESERVATION_PHASE='));
  if(rows.some(row=>row.includes('P9_BROWSER_RESERVATION_')&&!row.startsWith('P9_BROWSER_RESERVATION_DIAG=')&&!row.startsWith('P9_BROWSER_RESERVATION_PHASE=')&&!row.startsWith('P9_BROWSER_RESERVATION_ROW=')&&!row.startsWith(MANIFEST_PREFIX)&&row!==COMPLETE))return {diagnostic:'UNDETERMINED',phase:'UNDETERMINED'};
  if(diagRows.length){const expected=OUTPUT_DIAG_PHASES.map(phase=>`P9_BROWSER_RESERVATION_DIAG=${phase}`);if(diagRows.length>expected.length||diagRows.some((row,index)=>row!==expected[index]))return {diagnostic:'UNDETERMINED',phase:'UNDETERMINED'};}
  const diagnostic=diagRows.length?OUTPUT_DIAG_PHASES[diagRows.length-1]:'UNDETERMINED';
  if(rows.some(row=>row.startsWith('P9_BROWSER_RESERVATION_ROW=')||row.startsWith(MANIFEST_PREFIX)||row===COMPLETE)&&!exactEvidence(rows))return {diagnostic:'UNDETERMINED',phase:'UNDETERMINED'};
  if(markers.some(row=>!/^P9_BROWSER_RESERVATION_PHASE=[A-Z_]+$/.test(row)))return {diagnostic:'UNDETERMINED',phase:'UNDETERMINED'};
  if(markers.length===0)return {diagnostic,phase:'UNDETERMINED'};
  const expected=PHASES.map(phase=>`P9_BROWSER_RESERVATION_PHASE=${phase}`);
  if(markers.length>expected.length||markers.some((row,index)=>row!==expected[index]))return {diagnostic:'UNDETERMINED',phase:'UNDETERMINED'};
  return {diagnostic,phase:PHASES[markers.length-1]};
}
function partialPhase(text){return partialProgress(text).phase;}
function partialSideProgress(text){
  if(typeof text!=='string')return {diagnostic:'UNDETERMINED',phase:'UNDETERMINED'};
  const rows=text.split(/\r?\n/).filter(Boolean).map(normalizeTapDiagnostic),bootstrap='P9_BROWSER_RESERVATION_DIAG=PROCESS_BOOTSTRAP_ENTERED';
  if(rows[0]!==bootstrap||rows.filter(row=>row===bootstrap).length!==1)return {diagnostic:'UNDETERMINED',phase:'UNDETERMINED'};
  return partialProgress(rows.slice(1).join('\n'));
}
module.exports=Object.freeze({PHASES,DIAG_PHASES:OUTPUT_DIAG_PHASES,COMPLETE,classify,classifyDetailed,partialPhase,partialProgress,partialSideProgress});
if(require.main===module){const args=process.argv.slice(2);if(args[0]==='partial'||args[0]==='partial-side'){let result={diagnostic:'UNDETERMINED',phase:'UNDETERMINED'};try{result=(args[0]==='partial-side'?partialSideProgress:partialProgress)(fs.readFileSync(args[1],'utf8'));}catch{}if(typeof result==='string')result={diagnostic:'UNDETERMINED',phase:result};process.stdout.write(`PARTIAL_DIAG=${result.diagnostic};PARTIAL_PHASE=${result.phase}\n`);process.exit(0);}const [exitCodeText,outputPath]=args;let result;try{result=classifyDetailed(fs.readFileSync(outputPath,'utf8'),Number(exitCodeText));}catch{process.stdout.write('CLASSIFIER_INVALID\n');process.exit(1);}process.stdout.write(`PHASE=${result.phase};COMPLETE=${result.complete?1:0};VALID=${result.valid?1:0};REASON=${result.reason}\n`);}
