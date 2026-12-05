// Source-only one-use exit witness preparation. No runtime invocation.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
const repo='C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB',root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-current-exit-r01';
const sha=b=>createHash('sha256').update(b).digest('hex'),norm=p=>p.replaceAll('\\','/');
export function buildExitWitnessPlan(){
  if(fs.existsSync(root))throw Error('EXIT_ROOT_OCCUPIED');
  const files=[];const add=(name,expected)=>{const p=norm(path.resolve(name)),s=fs.lstatSync(p),b=fs.readFileSync(p),row={path:p,bytes:b.length,sha256:sha(b)};
    if(!s.isFile()||s.isSymbolicLink()||norm(fs.realpathSync(p))!==p||expected&&(row.bytes!==expected[0]||row.sha256!==expected[1]))throw Error('EXIT_PIN');
    files.push(row);return row;};
  const node='C:/Users/JVPAN/AppData/Local/Packages/OpenAI.Codex_2p2nqsd0c76g0/LocalCache/Local/PAL-Security-Tools/node-v22.23.2/node-v22.23.2-win-x64/node.exe';
  const powershell='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
  add(node,[86997320,'0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4']);
  add(powershell,[301360,'2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233']);
  add('C:/Windows/System32/conhost.exe',[1003520,'dd5c3514132d92052004d302c66c756ffb6beef572de6538b4fc55f62579eb11']);
  for(const name of ['helper.mjs','witness.mjs','run.ps1','plan.mjs'])add(repo+'/tools/package8-current-exit-r01-'+name);
  const host=add(repo+'/tools/package8-current-recovery-r03-host.mjs');add(repo+'/tools/package8-current-recovery-r03-scope.mjs');
  add(repo+'/tests/package8-current-exit-r01.test.mjs');
  const helper=files.find(f=>f.path.endsWith('exit-r01-helper.mjs'));
  const hostText=fs.readFileSync(host.path,'utf8'),witness=fs.readFileSync(repo+'/tools/package8-current-exit-r01-witness.mjs','utf8');
  for(const text of [hostText,witness])if(!text.includes("from './package8-current-exit-r01-helper.mjs'")||!text.includes('flushSuccessfulCompletion({write:process.stdout.write.bind(process.stdout),exit:process.exit.bind(process),schedule:setTimeout,cancel:clearTimeout})'))throw Error('EXIT_BINDING');
  return {schemaVersion:1,executionAttempt:'current-exit-r01',executionSupervisor:'tools/package8-current-exit-r01-run.ps1',
    root,executor:'JR',node,powershell,hostMs:10000,supervisorMs:30000,fixture:{records:0,cases:1},
    maximumRuntimeProcesses:1,maximumConsoleHelpers:1,stdoutBytes:65536,stderrBytes:65536,
    helperSha256:helper.sha256,hostCandidateSha256:host.sha256,files,
    expectedStdout:'P8_CURRENT_RECOVERY_HOST_PASS|SYNTHETIC_ONLY|NO_CLEANUP\n',
    qualification:'EXIT_HELPER_WITH_REFERENCED_TIMER_ONLY_NOT_R03_NATIVE_HOST',
    approval:'REQUIRES_NEW_EXACT_APPROVAL',execution:'NOT_RUN',automaticRetries:0,cleanup:'NONE_RETAIN_LOCAL_EVIDENCE',
    restrictions:['No SDK, Java, emulator, database, browser, internet, real data or deployment.',
      'R03 candidate is hash/source-bound only, not invoked or native-qualified.',
      'No rerun of the eight passing R02 matrix cases; R02 overall timeout remains recorded.',
      'One new restricted root; prior roots and evidence untouched.']};
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  if(process.argv.length!==3||process.argv[2]!=='--write')throw Error('EXIT_ARGS');const p=buildExitWitnessPlan();
  fs.writeFileSync(repo+'/tools/package8-current-exit-r01-plan.json',JSON.stringify(p,null,2)+'\n',{flag:'wx'});
  process.stdout.write(JSON.stringify({prepared:true,pins:p.files.length,nativeRun:false})+'\n');
}
