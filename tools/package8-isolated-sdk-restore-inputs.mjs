// Local input preparation/metadata ONLY. Does not invoke a manager or load SDKs.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
const repo=fileURLToPath(new URL('../',import.meta.url));
export const SDK_RESTORE_ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-reconciliation-sdk-restore-r02';
const manager='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-read-sdk14-r05/payload/tools/pnpm';
const manifestName='output/package8-private-toolchain-8f275be/pnpm-files.json';
const sha=b=>createHash('sha256').update(b).digest('hex');
const fail=()=>{throw Error('SDK_RESTORE_INPUTS_DENIED');};
export const RESTORE_INPUT_PINS=Object.freeze({
  [manifestName]:[130612,'2fc10013c08b69ab483a1863a35c2c35cb3507846ad46d9f96fe6eefa5b8e66c'],
  'functions-employee-link/package.json':[409,'d2a7bc51d10d06766b462273f0c5e6b5c3aa688ae616b5f9792b0bac0f0fe419'],
  'functions-employee-link/pnpm-lock.yaml':[76272,'15d0c1745b658d311c4b3d41662af450f93843871b4a102fbd1e9527fba0e48a'],
  'functions-employee-link/pnpm-workspace.yaml':[300,'05620699a388404bbadbfaeb5e78d72ffd622f6df7e038e97be8b542c2b37894']
});
function readWithin(base,name,max=16777216){
  if(typeof name!=='string'||name.includes('\\')||name.includes(':')||path.posix.normalize(name)!==name||name.startsWith('/')||name==='..'||name.startsWith('../'))return fail();
  const file=path.join(base,name),stat=fs.lstatSync(file),relative=path.relative(fs.realpathSync(base),fs.realpathSync(file));
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>max||!relative||relative==='..'||relative.startsWith('..'+path.sep)||path.isAbsolute(relative))return fail();
  return fs.readFileSync(file);
}
const diskRead=name=>name.startsWith('@manager/')?readWithin(manager,name.slice(9)):readWithin(repo,name);
export function buildSdkRestoreInputs(read=diskRead){
  try{
    const pinned=name=>{const b=read(name),p=RESTORE_INPUT_PINS[name];if(!Buffer.isBuffer(b)||!p||b.length!==p[0]||sha(b)!==p[1])return fail();return b;};
    const source=Object.fromEntries(Object.keys(RESTORE_INPUT_PINS).filter(n=>n!==manifestName).map(n=>['source/'+path.posix.basename(n),pinned(n)]));
    const pkg=JSON.parse(source['source/package.json']),lock=source['source/pnpm-lock.yaml'].toString('utf8');
    if(pkg.engines?.node!=='22'||pkg.engines?.pnpm!=='11.19.0'||JSON.stringify(pkg.dependencies)!==JSON.stringify({
      '@google-cloud/functions-framework':'5.0.5','firebase-admin':'14.5.0','firebase-functions':'7.4.0'})||
      /https?:\/\/|tarball:/.test(lock)||(lock.match(/resolution: \{integrity: sha512-/g)||[]).length!==287||
      (lock.match(/^\s+resolution:/gm)||[]).length!==287)return fail();
    const manifest=JSON.parse(pinned(manifestName));if(Object.keys(manifest).length!==891)return fail();
    let total=0;const files={...source};
    for(const [name,row] of Object.entries(manifest)){
      if(!/^[-@A-Za-z0-9_./]+$/.test(name)||path.posix.normalize(name)!==name||name.startsWith('/')||name.startsWith('../'))return fail();
      const b=read('@manager/'+name);
      if(!Buffer.isBuffer(b)||b.length!==row.size||b.length>16777216||sha(b)!==row.sha256||(total+=b.length)>67108864)return fail();
      files['tool/'+name]=b;
    }
    return Object.freeze({files:Object.freeze(files),managerFiles:891,totalManagerBytes:total});
  }catch{return fail();}
}
export function emitSdkRestoreInputs(plan,writeNew){
  if(!plan||Object.keys(plan.files??{}).length!==894||typeof writeNew!=='function')return fail();
  for(const [name,bytes] of Object.entries(plan.files))writeNew(name,bytes);
}
export function validateSdkRestoreAudit(report){
  try{
    const v=report?.metadata?.vulnerabilities;
    if(!v||Object.keys(v).sort().join(',')!=='critical,high,info,low,moderate'||
      Object.values(v).some(n=>!Number.isSafeInteger(n)||n!==0)||!report.advisories||
      Array.isArray(report.advisories)||Object.keys(report.advisories).length!==0)return fail();
    return true;
  }catch{return fail();}
}
function verifyInstalled(){
  const source=path.join(SDK_RESTORE_ROOT,'source');
  for(const [name,pin] of Object.entries(RESTORE_INPUT_PINS))if(name!==manifestName){const b=readWithin(source,path.posix.basename(name));if(b.length!==pin[0]||sha(b)!==pin[1])return fail();}
  const pins={
    'firebase-admin/package.json':'7218ed3b779d8dce4581a51a5a554ff6cb12ea310916d9abe73336e5447f8000',
    'firebase-functions/package.json':'abf948edce3e9c6da26008569b03c1f7218ee857820e45d3c5f53e1304eac5e0',
    'firebase-admin/lib/index.js':'75839b6601d5fbf0854ae2049e7868a713aee340b0a4d65e7ba83291a2f7c9cd',
    'firebase-admin/lib/app/index.js':'8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b',
    'firebase-admin/lib/firestore/index.js':'6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98',
    'firebase-admin/lib/auth/index.js':'54bda799ba9b930882cc0efdf48b7c1f2f8440e6c4ed094796a734c3f19206f2',
    'firebase-admin/lib/storage/index.js':'79417dd5feab71114e4d6d504fac1282c559c631b878b783e5c52f556d69416b',
    'firebase-functions/lib/v2/providers/https.js':'d04105582d3f850c4e4729c94963a4f832fd2f4826e689de0bf67e11a3c0a964',
    'firebase-functions/lib/params/index.js':'90496b7e39236b80a73f48d58869682aa0f6ef09f54235714fb63160796e7890',
    'firebase-functions/lib/v2/options.js':'bc4c28b3060367ad14a9bce2fffdea18ef79e79c7ffda84e653d9e19e0f27fcb',
    'firebase-functions/lib/params/types.js':'3a66c9fb62e31ab35744c6070ea5f13eded9bca9a5a22e7461b46e693dc258b7'};
  for(const [name,pin] of Object.entries(pins))if(sha(readWithin(source,'node_modules/'+name))!==pin)return fail();
  if(sha(readWithin(source,'node_modules/.pnpm/lock.yaml'))!==RESTORE_INPUT_PINS['functions-employee-link/pnpm-lock.yaml'][1])return fail();
  const loader=createRequire(path.join(source,'package.json'));
  for(const [specifier,target] of [['firebase-admin','firebase-admin/lib/index.js'],['firebase-functions/v2/https','firebase-functions/lib/v2/providers/https.js']])
    if(fs.realpathSync(loader.resolve(specifier))!==fs.realpathSync(path.join(source,'node_modules',target)))return fail();
  const functionsPackage=fs.realpathSync(path.join(source,'node_modules/firebase-functions/package.json'));
  if(fs.realpathSync(createRequire(functionsPackage).resolve('firebase-admin'))!==fs.realpathSync(loader.resolve('firebase-admin')))return fail();
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    const mode=process.argv[2];if(process.argv.length!==3)fail();
    if(mode==='--verify-inputs'){buildSdkRestoreInputs();console.log('P8_SDK_RESTORE_INPUTS_PASS');}
    else{
      if(process.env.PAL_SDK_RESTORE_EXECUTOR!=='CONTROL_ROOM')fail();
      const stat=fs.lstatSync(SDK_RESTORE_ROOT);if(!stat.isDirectory()||stat.isSymbolicLink())fail();
      if(mode==='--prepare-approved'){
        if(fs.existsSync(SDK_RESTORE_ROOT+'/source')||fs.existsSync(SDK_RESTORE_ROOT+'/tool'))fail();
        const plan=buildSdkRestoreInputs();
        emitSdkRestoreInputs(plan,(name,bytes)=>{const dest=path.join(SDK_RESTORE_ROOT,name);
          fs.mkdirSync(path.dirname(dest),{recursive:true});fs.writeFileSync(dest,bytes,{flag:'wx'});
          if(sha(readWithin(SDK_RESTORE_ROOT,name))!==sha(bytes))return fail();});
        console.log('P8_SDK_RESTORE_PREPARE_PASS');
      }else if(mode==='--verify-installed-and-audit'){
        verifyInstalled();validateSdkRestoreAudit(JSON.parse(readWithin(SDK_RESTORE_ROOT,'fixture-zero.stdout',2097152)));
        console.log('P8_SDK_RESTORE_METADATA_AND_AUDIT_PASS');
      }
      else fail();
    }
  }catch{console.log('P8_SDK_RESTORE_INPUTS_FAIL');process.exitCode=1;}
}
