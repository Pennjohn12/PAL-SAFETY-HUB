import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
export const P6_FLOW_MARKERS=['GUARD_PASS','SEEDED','DENIALS_PASS','CREATION_PASS','SUBMIT_PASS','REPLAY_PASS','CHECKOUT_PASS','CORRECTIONS_PASS','REVIEW_PASS','REVOCATION_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS'].map(s=>'P6_FLOW_'+s);
export const P6_CREATION_MARKERS=['GUARD_PASS','SEEDED','DENIALS_PASS','CREATION_PASS','CREATION_REPLAY_PASS','DIAGNOSTIC_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS'].map(s=>'P6_FLOW_'+s);
export function classifyP6Flow(stdout,stderr,exitCode,creationOnly=false){
  const markers=creationOnly?P6_CREATION_MARKERS:P6_FLOW_MARKERS;
  const bad={pass:false,phase:'EVIDENCE_INVALID'};
  if(typeof stdout!=='string'||typeof stderr!=='string'||stdout.length>2097152||stderr!==''||!Number.isInteger(exitCode))return bad;
  const lines=stdout.replaceAll('\r\n','\n').split('\n'),observed=lines.filter(s=>s.includes('P6_FLOW_'));
  if(observed.length>markers.length||observed.some((s,i)=>s!=='# '+markers[i]))return bad;
  let pass=exitCode===0&&observed.length===markers.length;
  for(const [key,value]of Object.entries({tests:1,suites:0,pass:1,fail:0,cancelled:0,skipped:0,todo:0})){
    const rows=lines.filter(s=>s.startsWith('# '+key+' '));if(rows.length!==1||rows[0]!=='# '+key+' '+value)pass=false;
  }
  const name=creationOnly?'private payroll creation ownership diagnostic':'private payroll crew creation checkout and entitled review form one atomic flow';
  if(lines.filter(s=>/^ok \d+ - /.test(s)).join('')!=='ok 1 - '+name||lines.some(s=>/^(not ok |Bail out!)/.test(s)))pass=false;
  for(const s of lines)if(s!==''&&!markers.some(m=>s==='# '+m)&&!['TAP version 13','1..1','# Subtest: '+name,'ok 1 - '+name].includes(s)
    &&!/^# (tests|suites|pass|fail|cancelled|skipped|todo) \d+$/.test(s)&&!/^# duration_ms \d+(\.\d+)?$/.test(s)
    &&!/^  (---|\.\.\.|duration_ms: \d+(\.\d+)?|type: 'test')$/.test(s))return bad;
  return {pass,phase:observed.length?markers[observed.length-1]:'NOT_OBSERVED'};
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    if(process.argv.length!==4||!['--approved-local-evidence','--approved-creation-evidence'].includes(process.argv[2])||!/^[-]?\d{1,10}$/.test(process.argv[3]))throw Error();
    const creationOnly=process.argv[2]==='--approved-creation-evidence';
    const root='C:/Users/JVPAN/AppData/Local/Temp/'+(creationOnly?'pal-p6-payroll-creation-diagnostic-runtime-r05':'pal-p6-payroll-flow-runtime-r02');
    const read=name=>{const file=path.join(root,name),s=fs.lstatSync(file);if(!s.isFile()||s.isSymbolicLink()||s.size>2097152||path.dirname(fs.realpathSync(file))!==fs.realpathSync(root))throw Error();return fs.readFileSync(file,'utf8');};
    console.log(JSON.stringify(classifyP6Flow(read('emulator.stdout'),read('emulator.stderr'),Number(process.argv[3]),creationOnly)));
  }catch{console.log(JSON.stringify({pass:false,phase:'EVIDENCE_INVALID'}));process.exitCode=1;}
}
