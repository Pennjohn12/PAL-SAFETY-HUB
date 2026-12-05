// Saved-audit-driven NON-ADOPTING candidate. No SDK or manager execution here.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {buildSdkRestoreInputs,emitSdkRestoreInputs,validateSdkRestoreAudit} from './package8-isolated-sdk-restore-inputs.mjs';
const repo=fileURLToPath(new URL('../',import.meta.url));
export const SDK_PATCH_ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01';
const auditPath='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-reconciliation-sdk-restore-r02/fixture-zero.stdout';
const sha=b=>createHash('sha256').update(b).digest('hex');
const fail=()=>{throw Error('SDK_PATCH_CANDIDATE_DENIED');};
export function buildSdkAuditPatchCandidate(read=name=>fs.readFileSync(name===auditPath?name:path.join(repo,name))){
  try{
    const pins={
      'functions-employee-link/package.json':'d2a7bc51d10d06766b462273f0c5e6b5c3aa688ae616b5f9792b0bac0f0fe419',
      'functions-employee-link/pnpm-workspace.yaml':'05620699a388404bbadbfaeb5e78d72ffd622f6df7e038e97be8b542c2b37894',
      'functions-employee-link/pnpm-lock.yaml':'15d0c1745b658d311c4b3d41662af450f93843871b4a102fbd1e9527fba0e48a',
      [auditPath]:'dbecb7a808d677f05fecc9f0b3181292cff1026383fb39fc87aa0e5b91d5671e'};
    const values={};for(const [name,pin] of Object.entries(pins)){const b=read(name);if(!Buffer.isBuffer(b)||sha(b)!==pin)return fail();values[name]=b;}
    const audit=JSON.parse(values[auditPath]);
    if(Object.keys(audit.advisories??{}).length!==6||audit.metadata?.vulnerabilities?.high!==1)return fail();
    let workspace=values['functions-employee-link/pnpm-workspace.yaml'].toString('utf8').replaceAll('\r\n','\n');
    for(const [before,after] of [['  qs: 6.16.0\n','  qs: 6.16.1\n'],['  fast-uri: 3.1.8\n','  fast-uri: 3.1.9\n'],
      ['  proxy-addr: 2.0.8\n',"  proxy-addr: 2.0.8\n  'body-parser@>=2.0.0 <2.4.0': 2.4.0\n"]]){
      if(workspace.split(before).length!==2)return fail();workspace=workspace.replace(before,after);
    }
    return Object.freeze({state:'UNRESOLVED_ISOLATED_CANDIDATE_NOT_ADOPTABLE',
      packageJson:values['functions-employee-link/package.json'],baselineLock:values['functions-employee-link/pnpm-lock.yaml'],
      workspaceYaml:Buffer.from(workspace),workspaceSha256:sha(workspace),
      targets:Object.freeze({'body-parser@>=2.0.0 <2.4.0':'2.4.0','fast-uri':'3.1.9','qs':'6.16.1'})});
  }catch{return fail();}
}
export function validateSdkPatchLock(text){
  if(typeof text!=='string'||!text.startsWith("lockfileVersion: '9.0'")||/https?:\/\/|tarball:/.test(text))return fail();
  const normalized=text.replaceAll('\r\n','\n');
  if(normalized.split('\npackages:\n').length!==2||normalized.split('\nsnapshots:\n').length!==2)return fail();
  const packages=normalized.split('\npackages:\n')[1].split('\nsnapshots:\n')[0];
  const blocks=packages.trimEnd().split(/(?=^  (?:'[^'\n]+'|[^'\s][^:\n]*):\n)/m).filter(s=>s.trim());
  const ids=new Set();
  for(const block of blocks){
    const header=block.match(/^  (')?((?:@[a-z0-9._-]+\/)?[a-z0-9._-]+@\d+\.\d+\.\d+(?:-[a-z0-9.-]+)?)\1:\n/);
    if(!header||ids.has(header[2])||(block.match(/^    resolution:/gm)||[]).length!==1||
      (block.match(/^    resolution: \{integrity: sha512-[A-Za-z0-9+/]{86}==\}$/gm)||[]).length!==1)return fail();
    ids.add(header[2]);
    if(/^body-parser@2\.[0-3]\./.test(header[2]))return fail();
    if(header[2].startsWith('fast-uri@')&&header[2]!=='fast-uri@3.1.9')return fail();
    if(header[2].startsWith('qs@')&&header[2]!=='qs@6.16.1')return fail();
  }
  const resolutions=(text.match(/^\s+resolution:/gm)||[]).length;
  if(resolutions<1||resolutions>700||resolutions!==ids.size||resolutions!==(text.match(/resolution: \{integrity: sha512-/g)||[]).length)return fail();
  for(const name of ['body-parser@2.4.0:','fast-uri@3.1.9:','qs@6.16.1:','firebase-admin@14.5.0:','firebase-functions@7.4.0:'])
    if(!ids.has(name.slice(0,-1)))return fail();
  if(/body-parser@2\.[0-3]\.\d+[:(]|fast-uri@3\.1\.8[:(]|qs@6\.16\.0[:(]/.test(text))return fail();
  return true; // Source inventory only, NOT dependency/runtime/adoption approval.
}
function readRoot(name,max=2097152){
  const file=path.join(SDK_PATCH_ROOT,name),s=fs.lstatSync(file),rel=path.relative(fs.realpathSync(SDK_PATCH_ROOT),fs.realpathSync(file));
  if(!s.isFile()||s.isSymbolicLink()||s.size>max||!rel||rel.startsWith('..')||path.isAbsolute(rel))return fail();return fs.readFileSync(file);
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    if(process.argv.length!==3||process.env.PAL_SDK_RESTORE_EXECUTOR!=='CONTROL_ROOM')fail();
    const s=fs.lstatSync(SDK_PATCH_ROOT);if(!s.isDirectory()||s.isSymbolicLink())fail();
    const candidate=buildSdkAuditPatchCandidate();
    if(process.argv[2]==='--prepare-patch-probe-approved'){
      if(fs.existsSync(SDK_PATCH_ROOT+'/source')||fs.existsSync(SDK_PATCH_ROOT+'/tool'))fail();
      const original=buildSdkRestoreInputs(),plan={...original,files:{...original.files,'source/pnpm-workspace.yaml':candidate.workspaceYaml}};
      emitSdkRestoreInputs(plan,(name,b)=>{const dest=path.join(SDK_PATCH_ROOT,name);fs.mkdirSync(path.dirname(dest),{recursive:true});
        fs.writeFileSync(dest,b,{flag:'wx'});if(sha(readRoot(name,16777216))!==sha(b))fail();});
      console.log('P8_SDK_PATCH_PREPARE_PASS');
    }else if(process.argv[2]==='--verify-patch-probe'){
      if(sha(readRoot('source/package.json'))!==sha(candidate.packageJson)||sha(readRoot('source/pnpm-workspace.yaml'))!==candidate.workspaceSha256)fail();
      validateSdkPatchLock(readRoot('source/pnpm-lock.yaml').toString('utf8'));
      validateSdkRestoreAudit(JSON.parse(readRoot('fixture-zero.stdout')));
      for(const [name,version] of [['firebase-admin','14.5.0'],['firebase-functions','7.4.0'],['@google-cloud/functions-framework','5.0.5']])
        if(JSON.parse(readRoot('source/node_modules/'+name+'/package.json')).version!==version)fail();
      console.log('P8_SDK_PATCH_PROBE_VERIFY_PASS');
    }else fail();
  }catch{console.log('P8_SDK_PATCH_CANDIDATE_FAIL');process.exitCode=1;}
}
