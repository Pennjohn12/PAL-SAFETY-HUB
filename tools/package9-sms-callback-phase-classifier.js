'use strict';

const fs = require('node:fs');
const COMPLETE = 'PAL_PACKAGE9_SMS_CALLBACK_MATRIX_COMPLETE';
const TITLES = Object.freeze([
  'missing row and invalid signature cannot create or enter an unauthorized transaction',
  'transaction-fresh token account and provider drift deny without mutation',
  'competing terminal callbacks permit one terminal winner and no regression',
  'exact terminal replay is read-only and does not duplicate best-effort reporting',
  'transaction failure returns fixed unavailable and creates no failure report',
  'reporting failure stays sanitized after committed delivery state',
  'exact owned manifest is fixed'
]);
const PHASES = Object.freeze(['AUTH_DENIAL_FAILED','FRESH_BINDINGS_FAILED','TERMINAL_RACE_FAILED',
  'REPLAY_FAILED','TRANSACTION_FAILURE_FAILED','REPORTING_FAILURE_FAILED','MANIFEST_FAILED']);

function classify(text,exitCode){
  const lines=String(text).split(/\r?\n/),marker=`# ${COMPLETE}`;
  const exactMarkers=lines.filter(line=>line===marker),markerMentions=lines.filter(line=>line.includes(COMPLETE));
  const summaries={};
  for(const name of ['tests','pass','fail','skipped']){
    const matches=lines.filter(line=>new RegExp(`^# ${name} \\d+$`).test(line));
    if(matches.length>1)return {phase:'MALFORMED_EVIDENCE',complete:false,valid:false};
    summaries[name]=matches.length===1?Number(matches[0].split(' ').at(-1)):null;
  }
  const rows=lines.filter(line=>/^(?:ok|not ok) \d+ - /.test(line));
  const parsed=rows.map((line,index)=>({line,index,failed:line.startsWith('not ok ')}));
  const ordered=parsed.every(({line,index})=>line===`${line.startsWith('not ok ')?'not ok':'ok'} ${index+1} - ${TITLES[index]}`);
  if(markerMentions.length>1||(markerMentions.length===1&&exactMarkers.length!==1)||rows.length!==7||!ordered)
    return {phase:'MALFORMED_EVIDENCE',complete:false,valid:false};
  const failures=parsed.filter(row=>row.failed),summaryPresent=Object.values(summaries).every(value=>value!==null);
  const complete=exactMarkers.length===1&&summaries.tests===7&&summaries.pass===7&&summaries.fail===0&&summaries.skipped===0;
  if(Number(exitCode)===0&&complete&&failures.length===0)return {phase:'PASS',complete:true,valid:true};
  if(Number(exitCode)!==0&&summaryPresent&&summaries.tests===7&&summaries.pass===6&&summaries.fail===1
      &&summaries.skipped===0&&failures.length===1)
    return {phase:PHASES[failures[0].index],complete:false,valid:true};
  if(exactMarkers.length!==1)return {phase:'MATRIX_INCOMPLETE',complete:false,valid:true};
  if(!summaryPresent)return {phase:'TAP_SUMMARY_MISSING',complete:false,valid:true};
  return {phase:'MALFORMED_EVIDENCE',complete:false,valid:false};
}

if(require.main===module){
  if(process.argv.length!==5||!/^\-?\d+$/.test(process.argv[2]))process.exit(64);
  let text;
  try{text=fs.readFileSync(process.argv[3],'utf8')+'\n'+fs.readFileSync(process.argv[4],'utf8');}
  catch{process.exit(65);}
  const result=classify(text,Number(process.argv[2]));
  process.stdout.write(`PHASE=${result.phase};COMPLETE=${result.complete?1:0};VALID=${result.valid?1:0}\n`);
}
module.exports=Object.freeze({COMPLETE,PHASES,TITLES,classify});
