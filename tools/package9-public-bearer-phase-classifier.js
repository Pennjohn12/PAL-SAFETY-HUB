'use strict';

const fs = require('node:fs');

const COMPLETE = 'PAL_PACKAGE9_PUBLIC_BEARER_MATRIX_COMPLETE';
const TITLES = Object.freeze([
  'active and missing-legacy profiles allow while malformed disabled and pending profiles deny',
  'ticket bearer permits only one bounded signature transition',
  'ticket bearer denies snapshot identity expiry extra malformed oversize expired and revoked mutations',
  'safety bearer permits only one bounded signature transition',
  'safety bearer denies snapshot identity expiry extra malformed oversize expired and revoked mutations',
  'daily gate atomically permits one cap-boundary create exact replay and changed-payload denial',
  'exact synthetic manifest is fixed'
]);
const PHASES = Object.freeze([
  'ACTIVE_STATE_FAILED','TICKET_ALLOWED_FAILED','TICKET_DENIED_FAILED','SAFETY_ALLOWED_FAILED',
  'SAFETY_DENIED_FAILED','DAILY_TRANSACTION_FAILED','MANIFEST_FAILED'
]);

function classify(text, exitCode) {
  const lines=String(text).split(/\r?\n/);
  const marker=lines.filter(line=>line===`# ${COMPLETE}`);
  const markerMentions=lines.filter(line=>line.includes(COMPLETE));
  const summary={};
  for(const name of ['tests','pass','fail','skipped']){
    const matches=lines.filter(line=>new RegExp(`^# ${name} \\d+$`).test(line));
    if(matches.length>1)return {phase:'MALFORMED_EVIDENCE',complete:false,valid:false};
    summary[name]=matches.length===1?Number(matches[0].split(' ').at(-1)):null;
  }
  const resultRows=lines.filter(line=>/^(?:ok|not ok) \d+ - /.test(line));
  const recognized=resultRows.map(line=>{
    const index=TITLES.findIndex((title,offset)=>line===`ok ${offset+1} - ${title}`||line===`not ok ${offset+1} - ${title}`);
    return {index,failed:line.startsWith('not ok ')};
  });
  if(markerMentions.length>1||(markerMentions.length===1&&marker.length!==1)
      ||resultRows.length!==7||recognized.some(row=>row.index<0)
      ||new Set(recognized.map(row=>row.index)).size!==recognized.length
      ||recognized.some((row,index)=>row.index!==index))
    return {phase:'MALFORMED_EVIDENCE',complete:false,valid:false};
  const failures=recognized.filter(row=>row.failed);
  const complete=marker.length===1&&summary.tests===7&&summary.pass===7&&summary.fail===0&&summary.skipped===0;
  if(Number(exitCode)===0&&complete&&failures.length===0)return {phase:'PASS',complete:true,valid:true};
  if(failures.length===1&&Number(exitCode)!==0&&summary.tests===7&&summary.pass===6&&summary.fail===1&&summary.skipped===0)
    return {phase:PHASES[failures[0].index],complete:false,valid:true};
  if(marker.length!==1)return {phase:'MATRIX_INCOMPLETE',complete:false,valid:true};
  if(Object.values(summary).some(value=>value===null))return {phase:'TAP_SUMMARY_MISSING',complete:false,valid:true};
  return {phase:'MALFORMED_EVIDENCE',complete:false,valid:false};
}

if(require.main===module){
  if(process.argv.length!==5||!/^-?\d+$/.test(process.argv[2]))process.exit(64);
  let text;
  try{text=fs.readFileSync(process.argv[3],'utf8')+'\n'+fs.readFileSync(process.argv[4],'utf8');}
  catch{process.exit(65);}
  const result=classify(text,Number(process.argv[2]));
  process.stdout.write(`PHASE=${result.phase};COMPLETE=${result.complete?1:0};VALID=${result.valid?1:0}\n`);
}

module.exports={COMPLETE,PHASES,TITLES,classify};
