'use strict';
const fs=require('node:fs');
const COMPLETE='PAL_PACKAGE9_SMS_RESERVATION_MATRIX_COMPLETE';
const TITLES=Object.freeze([
  'concurrent exact request creates one prepared row and one quota charge',
  'distinct requests contend safely at the exact monthly quota',
  'same random request ID remains independently namespaced by UID',
  'refund and actual dispatch claim race has one safe winner',
  'callback-first ordering stages then binds one provider response',
  'response-first ordering binds then applies one terminal callback',
  'exact replay preserves original month and disabled mode cannot create',
  'lost transaction result recovers only exact committed observation',
  'authoritative payload and provider mismatch deny without writes',
  'exact owned document manifest is cleaned'
]);
const PHASES=Object.freeze(['SAME_KEY_FAILED','QUOTA_FAILED','UID_NAMESPACE_FAILED','REFUND_RACE_FAILED',
  'CALLBACK_FIRST_FAILED','RESPONSE_FIRST_FAILED','REPLAY_DISABLED_FAILED','LOST_RESULT_FAILED',
  'MISMATCH_FAILED','MANIFEST_FAILED']);
function classify(text,exitCode){const lines=String(text).split(/\r?\n/),marker=`# ${COMPLETE}`;
  const exact=lines.filter(line=>line===marker),mentions=lines.filter(line=>line.includes(COMPLETE)),summaries={};
  for(const name of ['tests','pass','fail','skipped']){const matches=lines.filter(line=>new RegExp(`^# ${name} \\d+$`).test(line));
    if(matches.length>1)return {phase:'MALFORMED_EVIDENCE',complete:false,valid:false};
    summaries[name]=matches.length?Number(matches[0].split(' ').at(-1)):null;}
  const rows=lines.filter(line=>/^(?:ok|not ok) \d+ - /.test(line));
  const parsed=rows.map((line,index)=>({line,index,failed:line.startsWith('not ok ')}));
  const ordered=parsed.every(({line,index})=>line===`${line.startsWith('not ok ')?'not ok':'ok'} ${index+1} - ${TITLES[index]}`);
  if(mentions.length>1||(mentions.length===1&&exact.length!==1)||rows.length!==TITLES.length||!ordered)
    return {phase:'MALFORMED_EVIDENCE',complete:false,valid:false};
  const failures=parsed.filter(row=>row.failed),summary=Object.values(summaries).every(value=>value!==null);
  const complete=exact.length===1&&summaries.tests===10&&summaries.pass===10&&summaries.fail===0&&summaries.skipped===0;
  if(Number(exitCode)===0&&complete&&!failures.length)return {phase:'PASS',complete:true,valid:true};
  if(Number(exitCode)!==0&&summary&&summaries.tests===10&&summaries.pass===9&&summaries.fail===1
    &&summaries.skipped===0&&failures.length===1)return {phase:PHASES[failures[0].index],complete:false,valid:true};
  if(exact.length!==1)return {phase:'MATRIX_INCOMPLETE',complete:false,valid:true};
  if(!summary)return {phase:'TAP_SUMMARY_MISSING',complete:false,valid:true};
  return {phase:'MALFORMED_EVIDENCE',complete:false,valid:false};}
if(require.main===module){if(process.argv.length!==5||!/^\-?\d+$/.test(process.argv[2]))process.exit(64);
  let text;try{text=fs.readFileSync(process.argv[3],'utf8')+'\n'+fs.readFileSync(process.argv[4],'utf8');}catch{process.exit(65);}
  const result=classify(text,Number(process.argv[2]));process.stdout.write(`PHASE=${result.phase};COMPLETE=${result.complete?1:0};VALID=${result.valid?1:0}\n`);}
module.exports=Object.freeze({COMPLETE,PHASES,TITLES,classify});
