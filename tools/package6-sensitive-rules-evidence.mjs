import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
export const P6_RULE_MARKERS=['GUARD_PASS','SEEDED','ANONYMOUS_PASS','EMPLOYEE_PASS','FOREMAN_PASS','OFFICE_PASS','REVIEWER_PASS','ADMIN_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS'].map(s=>'P6_RULES_'+s);
export function classifyP6Rules(stdout,stderr,exitCode){
  const bad={pass:false,phase:'EVIDENCE_INVALID'};
  if(typeof stdout!=='string'||typeof stderr!=='string'||stdout.length>2097152||stderr!==''||!Number.isInteger(exitCode))return bad;
  const lines=stdout.replaceAll('\r\n','\n').split('\n'),observed=lines.filter(s=>s.includes('P6_RULES_'));
  if(observed.length>P6_RULE_MARKERS.length||observed.some((s,i)=>s!=='# '+P6_RULE_MARKERS[i]))return bad;
  let pass=exitCode===0&&observed.length===P6_RULE_MARKERS.length;
  for(const [key,value]of Object.entries({tests:1,suites:0,pass:1,fail:0,cancelled:0,skipped:0,todo:0})){
    const rows=lines.filter(s=>s.startsWith('# '+key+' '));if(rows.length!==1||rows[0]!=='# '+key+' '+value)pass=false;
  }
  const name='sensitive payroll rules deny direct private access and preserve ordinary attendance';
  if(lines.filter(s=>/^ok \d+ - /.test(s)).join('')!=='ok 1 - '+name||lines.some(s=>/^(not ok |Bail out!)/.test(s)))pass=false;
  for(const s of lines)if(s!==''&&!P6_RULE_MARKERS.some(m=>s==='# '+m)&&!['TAP version 13','1..1','# Subtest: '+name,'ok 1 - '+name].includes(s)
    &&!/^# (tests|suites|pass|fail|cancelled|skipped|todo) \d+$/.test(s)&&!/^# duration_ms \d+(\.\d+)?$/.test(s)
    &&!/^  (---|\.\.\.|duration_ms: \d+(\.\d+)?|type: 'test')$/.test(s))return bad;
  return {pass,phase:observed.length?P6_RULE_MARKERS[observed.length-1]:'NOT_OBSERVED'};
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    if(process.argv.length!==4||process.argv[2]!=='--approved-local-evidence'||!/^[-]?\d{1,10}$/.test(process.argv[3]))throw Error();
    const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-sensitive-rules-runtime-r01';
    const read=name=>{const file=path.join(root,name),s=fs.lstatSync(file);if(!s.isFile()||s.isSymbolicLink()||s.size>2097152||path.dirname(fs.realpathSync(file))!==fs.realpathSync(root))throw Error();return fs.readFileSync(file,'utf8');};
    console.log(JSON.stringify(classifyP6Rules(read('emulator.stdout'),read('emulator.stderr'),Number(process.argv[3]))));
  }catch{console.log(JSON.stringify({pass:false,phase:'EVIDENCE_INVALID'}));process.exitCode=1;}
}
