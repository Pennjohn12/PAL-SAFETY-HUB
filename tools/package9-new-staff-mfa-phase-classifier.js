'use strict';

const fs=require('node:fs');
const COMPLETE='PAL_PACKAGE9_NEW_STAFF_MFA_MATRIX_COMPLETE';
const TITLE='new-staff completion real Firestore transaction matrix (prepared, unrun)';

function classify(text,exitCode){
  const lines=String(text).split(/\r?\n/);
  const output=(phase,complete,valid)=>Object.freeze({phase,complete,valid});
  const marker=lines.filter(line=>line===`# ${COMPLETE}`);
  const markerMentions=lines.filter(line=>line.includes(COMPLETE));
  const count=name=>lines.filter(line=>new RegExp(`^# ${name} \\d+$`).test(line));
  const rows=Object.fromEntries(['tests','pass','fail','skipped'].map(name=>[name,count(name)]));
  const values=Object.fromEntries(Object.entries(rows).map(([name,found])=>[
    name,found.length===1?Number(found[0].split(' ').at(-1)):null]));
  const ok=lines.filter(line=>/^ok \d+ - /.test(line));
  const notOk=lines.filter(line=>/^not ok \d+ - /.test(line));
  if(/Failed to load function definition from source|Timeout after/i.test(String(text)))
    return output('SOURCE_LOAD_WARNING',false,true);
  if(markerMentions.length>1||(markerMentions.length===1&&marker.length!==1)
    ||Object.values(rows).some(found=>found.length>1)||ok.length>1||notOk.length>1)
    return output('MALFORMED_EVIDENCE',false,false);
  if(marker.length!==1||Object.values(values).some(value=>value===null))
    return output('MATRIX_INCOMPLETE',false,true);
  const exactPass=values.tests===1&&values.pass===1&&values.fail===0&&values.skipped===0
    &&ok.length===1&&ok[0]===`ok 1 - ${TITLE}`&&notOk.length===0;
  if(exactPass)return Number(exitCode)===0?output('PASS',true,true)
    :output('CHILD_NONZERO',true,true);
  if(values.skipped!==0)return output('SKIPPED',false,true);
  return output('MALFORMED_EVIDENCE',false,false);
}

if(require.main===module){
  if(process.argv.length!==5||!/^-?\d+$/.test(process.argv[2]))process.exit(64);
  let text;
  try{text=fs.readFileSync(process.argv[3],'utf8')+'\n'+fs.readFileSync(process.argv[4],'utf8');}
  catch{process.exit(65);}
  const result=classify(text,Number(process.argv[2]));
  process.stdout.write(`PHASE=${result.phase};COMPLETE=${result.complete?1:0};VALID=${result.valid?1:0}\n`);
}
module.exports={COMPLETE,TITLE,classify};
