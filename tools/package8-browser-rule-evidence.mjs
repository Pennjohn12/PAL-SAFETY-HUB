// Pure fixed-result parser plus a closed fixed-file CLI; never imports an SDK.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
export const BROWSER_MARKERS=Object.freeze(['GUARD_PASS','SEEDED','ANONYMOUS_PASS','EMPLOYEE_PASS','FOREMAN_PASS',
  'OFFICE_PASS','ADMIN_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS'].map(s=>'P8_FIELD_BROWSER_'+s));
export function classifyBrowserRuleEvidence(stdout,stderr,exitCode){
  const bad=()=>Object.freeze({pass:false,phase:'EVIDENCE_INVALID'});
  if(typeof stdout!=='string'||typeof stderr!=='string'||stdout.length>2097152||stderr.length>2097152||!Number.isInteger(exitCode))return bad();
  const lines=stdout.replaceAll('\r\n','\n').split('\n');
  const observed=lines.filter(line=>line.includes('P8_FIELD_BROWSER_'));
  if(stderr.includes('P8_FIELD_BROWSER_')||observed.length>BROWSER_MARKERS.length)return bad();
  for(let i=0;i<observed.length;i++)if(observed[i]!=='# '+BROWSER_MARKERS[i])return bad();
  const phase=observed.length?BROWSER_MARKERS[observed.length-1]:'NOT_OBSERVED';
  let complete=observed.length===BROWSER_MARKERS.length&&exitCode===0;
  for(const [name,value] of Object.entries({tests:1,pass:1,fail:0,cancelled:0,skipped:0,todo:0})){
    const matching=lines.filter(line=>line.startsWith('# '+name+' '));
    if(matching.length!==1||matching[0]!=='# '+name+' '+value)complete=false;
  }
  const ok=lines.filter(line=>/^ok \d+ - /.test(line));
  if(ok.length!==1||ok[0]!=='ok 1 - linked field browser rules enforce exact ownership boundaries'||
    lines.some(line=>/^not ok |^Bail out!/.test(line)))complete=false;
  return Object.freeze({pass:complete,phase});
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    if(process.argv.length!==4||process.argv[2]!=='--approved-local-evidence'||!/^[-]?[0-9]{1,10}$/.test(process.argv[3]))throw Error();
    const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-browser-ownership-r01';
    const read=name=>{
      const file=path.join(root,name),s=fs.lstatSync(file);
      if(!s.isFile()||s.isSymbolicLink()||s.size>2097152||path.dirname(fs.realpathSync(file))!==fs.realpathSync(root))throw Error();
      return fs.readFileSync(file,'utf8');
    };
    console.log(JSON.stringify(classifyBrowserRuleEvidence(read('emulator.stdout'),read('emulator.stderr'),Number(process.argv[3]))));
  }catch{console.log(JSON.stringify({pass:false,phase:'EVIDENCE_INVALID'}));process.exitCode=1;}
}
