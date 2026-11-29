// Guarded import-only qualification. Never initializes an app or emulator.
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {requireBrowserDemoScope} from '../tests/security-emulator/package8-linked-field-browser-matrix.mjs';
const ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-browser-grpc-probe-r01';
const LOCK='eb607cc791c4e14b4d3897116ac7264c949d874669a8ab4f04ddc5c7da0b3df7';
const sha=b=>createHash('sha256').update(b).digest('hex');
const deny=()=>{throw Error('P8_BROWSER_SDK_SMOKE_DENIED');};
export function composeBrowserSdkPort(rules,client){
  try{
    const result={};
    for(const [module,names] of [[rules,['initializeTestEnvironment','assertFails','assertSucceeds']],
      [client,['doc','getDoc','setDoc','updateDoc','deleteDoc','collection','getDocs','runTransaction','deleteField']]]){
      if(!module||typeof module!=='object')return deny();
      for(const name of names){const d=Object.getOwnPropertyDescriptor(module,name);
        if(!d||!Object.hasOwn(d,'value')||typeof d.value!=='function')return deny();
        result[name]=d.value;
      }
    }
    return Object.freeze(result);
  }catch{return deny();}
}
export async function guardedBrowserSdkImport({env,verify,importer}){
  requireBrowserDemoScope(env); // Before filesystem verification or SDK resolution.
  for(const key of ['NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','NPM_TOKEN','NODE_AUTH_TOKEN'])
    if(env[key])return deny();
  try{
    const urls=verify();
    const rules=await importer(urls[0]);
    const client=await importer(urls[1]);
    const port=composeBrowserSdkPort(rules,client);
    verify(); // Recheck selected source/lock/receipt after module evaluation.
    return port;
  }catch{return deny();}
}
export function verifyRetainedCandidate(){
  const base=fs.realpathSync(ROOT);
  const read=relative=>{
    const file=path.join(ROOT,relative),real=fs.realpathSync(file),rel=path.relative(base,real),stat=fs.lstatSync(file);
    if(!rel||path.isAbsolute(rel)||rel==='..'||rel.startsWith('..'+path.sep)||!stat.isFile()||stat.isSymbolicLink()||stat.size>100000)return deny();
    return fs.readFileSync(file);
  };
  for(const name of ['candidate/pnpm-lock.yaml','candidate/node_modules/.pnpm/lock.yaml'])if(sha(read(name))!==LOCK)return deny();
  const receipt=JSON.parse(read('resolved-lock-receipt.json'));
  if(receipt.candidateLockSha256!==LOCK||receipt.packageVersions!==88)return deny();
  const audit=JSON.parse(read('stages/audit/cli.stdout'));
  if(audit.status!=='NO_REPORTED_ADVISORIES_NOT_SOURCE_PROVENANCE'||audit.candidateLockSha256!==LOCK||
    audit.packageNames!==87||audit.packageVersions!==88||!Array.isArray(audit.findings)||audit.findings.length||
    JSON.stringify(audit.counts)!==JSON.stringify({info:0,low:0,moderate:0,high:0,critical:0}))return deny();
  const urls=[];
  for(const [name,version,key,entry,hash] of [
    ['@firebase/rules-unit-testing','4.0.1','.','dist/esm/index.esm.js','8eaaee93fc65e106043e90eb36c1f6ec6bee9d77766cb3d20e9dbfe4a5b4f376'],
    ['firebase','11.10.0','./firestore','firestore/dist/index.mjs','c6b9b4bd6553605a0fff8fe7a687da24af08ffe8785936ff9cfb66f9fa2c70bb']]){
    const prefix='candidate/node_modules/'+name+'/',meta=JSON.parse(read(prefix+'package.json'));
    if(meta.name!==name||meta.version!==version||meta.exports?.[key]?.node?.import!=='./'+entry||sha(read(prefix+entry))!==hash)return deny();
    urls.push(pathToFileURL(fs.realpathSync(path.join(ROOT,prefix+entry))).href);
  }
  return urls;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    if(process.argv.length!==3||process.argv[2]!=='--approved-sdk-import-only')deny();
    await guardedBrowserSdkImport({env:process.env,verify:verifyRetainedCandidate,importer:url=>import(url)});
    console.log('P8_BROWSER_SDK_IMPORT_PASS|NO_INITIALIZATION|NOT_RULES_COMPATIBILITY');
  }catch{console.log('P8_BROWSER_SDK_IMPORT_FAIL');process.exitCode=1;}
}
