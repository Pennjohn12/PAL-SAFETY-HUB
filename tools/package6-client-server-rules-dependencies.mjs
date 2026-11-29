// Exact one-attempt dependency acquisition helper. Main actions require the
// separately approved supervisor. No SDK is imported, even after installation.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {gunzipSync} from 'node:zlib';
import {buildSameVersionRunProposal,REPAIRED_LOCK} from './package6-client-server-rules-run-proposal.mjs';
import {parsePackageSection,requestAdvisories,summarizeAdvisories} from './package8-browser-sdk-advisory-check.mjs';
const repo=fileURLToPath(new URL('../',import.meta.url));
export const ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-same-version-sdk-r01';
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_SAME_VERSION_DEPENDENCIES_DENIED');};
function pinned(name,bytes,pin){const file=path.join(repo,name),s=fs.lstatSync(file);if(!s.isFile()||s.isSymbolicLink()||s.size!==bytes)return deny();const value=fs.readFileSync(file);if(value.length!==bytes||sha(value)!==pin)return deny();return value;}
function safeName(name){
  if(typeof name!=='string'||!name||name.includes('\\')||name.includes(':')||name.startsWith('/')||name.split('/').some(p=>!p||p==='.'||p==='..'||/[. ]$/.test(p)||/^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(p)))return deny();
  return name;
}
export function unpackPinnedPnpm(archive,manifestBytes){
  if(!Buffer.isBuffer(archive)||archive.length!==8776044||sha(archive)!=='b9e49603540d04107b98e93917a30e6114970d403c23e40309a44ea9c2bca7fd'
    ||!Buffer.isBuffer(manifestBytes)||manifestBytes.length!==130612||sha(manifestBytes)!=='2fc10013c08b69ab483a1863a35c2c35cb3507846ad46d9f96fe6eefa5b8e66c')return deny();
  const expected=JSON.parse(manifestBytes),values={};if(Object.keys(expected).length!==891)return deny();
  const tar=gunzipSync(archive,{maxOutputLength:134217728});
  const string=(h,a,b)=>h.subarray(a,b).toString('utf8').replace(/\0.*$/s,'');
  let at=0,longName=null;while(at+512<=tar.length){
    const h=tar.subarray(at,at+512);if(h.every(v=>v===0)){if(!tar.subarray(at).every(v=>v===0))return deny();break;}
    const mode=string(h,156,157);if(mode!=='0'&&mode!==''&&mode!=='L')return deny();
    const checksum=string(h,148,156).trim();if(!/^[0-7]+$/.test(checksum))return deny();
    const sum=h.reduce((n,v,i)=>n+(i>=148&&i<156?32:v),0);if(sum!==parseInt(checksum,8))return deny();
    const sizeText=string(h,124,136).trim();if(!/^[0-7]+$/.test(sizeText))return deny();const size=parseInt(sizeText,8);
    const prefix=string(h,345,500),headerName=(prefix?prefix+'/':'')+string(h,0,100);
    if(mode==='L'){
      if(longName!==null||headerName!=='././@LongLink'||size<101||size>4096||at+512+size>tar.length)return deny();
      const value=tar.subarray(at+512,at+512+size);if(value.at(-1)!==0||value.subarray(0,-1).includes(0))return deny();
      longName=value.subarray(0,-1).toString('utf8');at+=512+Math.ceil(size/512)*512;continue;
    }
    const raw=longName??headerName;longName=null;
    if(!raw.startsWith('package/'))return deny();const name=safeName(raw.slice(8));
    const entry=expected[name];if(!entry||Object.hasOwn(values,name)||size!==entry.size||at+512+size>tar.length)return deny();
    const value=tar.subarray(at+512,at+512+size);if(sha(value)!==entry.sha256)return deny();values[name]=value;
    at+=512+Math.ceil(size/512)*512;
  }
  if(longName!==null||Object.keys(values).length!==891||Object.keys(expected).some(name=>!Object.hasOwn(values,name)))return deny();
  return values;
}
export function candidateAdvisoryGraph(lock){
  if(typeof lock!=='string'||sha(lock)!==REPAIRED_LOCK)return deny();
  const graph=parsePackageSection(lock.slice(lock.indexOf('\npackages:\n')+11,lock.indexOf('\nsnapshots:\n')));
  if(Object.keys(graph).length!==87||Object.values(graph).reduce((n,v)=>n+v.length,0)!==88||JSON.stringify(graph['@grpc/grpc-js'])!=='["1.14.5"]')return deny();
  return graph;
}
function contained(file){const relative=path.relative(fs.realpathSync(ROOT),fs.realpathSync(file));if(relative.startsWith('..')||path.isAbsolute(relative))return deny();}
function regular(file,max=100000){contained(file);const s=fs.lstatSync(file);if(!s.isFile()||s.isSymbolicLink()||s.size>max)return deny();return fs.readFileSync(file);}
function writeNew(file,value){
  contained(path.dirname(file));if(fs.existsSync(file))return deny();fs.writeFileSync(file,value,{flag:'wx'});
  if(!regular(file,134217728).equals(Buffer.from(value)))return deny();
}
function guard(){
  if(process.env.PAL_P6_SAME_VERSION_DEPENDENCIES!=='ONE_APPROVED_R01'||!/^\d+$/.test(process.env.PAL_P6_DEPENDENCY_WORKER_PID??'')||Number(process.env.PAL_P6_DEPENDENCY_WORKER_PID)!==process.ppid)return deny();
  for(const key of ['NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','NPM_TOKEN','NODE_AUTH_TOKEN','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY'])if(process.env[key])return deny();
  if(process.version!=='v22.23.2'||sha(fs.readFileSync(process.execPath))!=='0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4')return deny();
  const stat=fs.lstatSync(ROOT);if(!stat.isDirectory()||stat.isSymbolicLink()||fs.realpathSync(ROOT)!==path.resolve(ROOT))return deny();
}
function verifyInputs(){
  const p=buildSameVersionRunProposal();for(const [name,value] of Object.entries(p.dependencyFiles))if(!regular(path.join(ROOT,'candidate',name)).equals(Buffer.from(value)))return deny();
  return p;
}
function prepare(){
  const p=buildSameVersionRunProposal();
  const values=unpackPinnedPnpm(pinned('output/package8-private-toolchain-8f275be/pnpm-11.19.0.tgz',8776044,'b9e49603540d04107b98e93917a30e6114970d403c23e40309a44ea9c2bca7fd'),
    pinned('output/package8-private-toolchain-8f275be/pnpm-files.json',130612,'2fc10013c08b69ab483a1863a35c2c35cb3507846ad46d9f96fe6eefa5b8e66c'));
  for(const folder of ['pnpm','candidate'])if(fs.existsSync(path.join(ROOT,folder)))return deny();
  for(const [folder,files] of [['pnpm',values],['candidate',p.dependencyFiles]]){
    fs.mkdirSync(path.join(ROOT,folder));for(const [name,value] of Object.entries(files)){
      safeName(name);const file=path.join(ROOT,folder,name);fs.mkdirSync(path.dirname(file),{recursive:true});writeNew(file,value);
    }
  }
  writeNew(path.join(ROOT,'resolved-lock-receipt.json'),JSON.stringify({candidateLockSha256:REPAIRED_LOCK,packageVersions:88,sourceVersion:p.manifest.sourceVersion,dependencyPins:p.manifest.dependencyPins})+'\n');
}
async function audit(){
  const p=verifyInputs(),graph=candidateAdvisoryGraph(p.dependencyFiles['pnpm-lock.yaml']);
  const body=await requestAdvisories(graph),{lockSha256,...summary}=summarizeAdvisories(body,graph);
  writeNew(path.join(ROOT,'advisory-result.json'),JSON.stringify({candidateLockSha256:REPAIRED_LOCK,...summary})+'\n');
  if(summary.findings.length)return deny();
}
function verifyInstalled(){
  const p=verifyInputs(),candidate=path.join(ROOT,'candidate');
  const audit=JSON.parse(regular(path.join(ROOT,'advisory-result.json'),2097152));
  if(audit.candidateLockSha256!==REPAIRED_LOCK||audit.status!=='NO_REPORTED_ADVISORIES_NOT_SOURCE_PROVENANCE'||audit.packageNames!==87||audit.packageVersions!==88||audit.findings.length!==0)return deny();
  if(!regular(path.join(candidate,'node_modules/.pnpm/lock.yaml')).equals(Buffer.from(p.dependencyFiles['pnpm-lock.yaml'])))return deny();
  for(const [name,version,relative] of [['firebase','11.10.0','node_modules/firebase/package.json'],['@firebase/rules-unit-testing','4.0.1','node_modules/@firebase/rules-unit-testing/package.json'],
    ['@grpc/grpc-js','1.14.5','node_modules/.pnpm/@grpc+grpc-js@1.14.5/node_modules/@grpc/grpc-js/package.json']]){
    const value=JSON.parse(regular(path.join(candidate,relative),262144));if(value.name!==name||value.version!==version)return deny();
  }
  const entrypoints=['node_modules/firebase/firestore/dist/index.mjs','node_modules/firebase/storage/dist/index.mjs','node_modules/firebase/app/dist/index.mjs',
    'node_modules/@firebase/rules-unit-testing/dist/esm/index.esm.js'].map(name=>{const value=regular(path.join(candidate,name),1048576);return {path:name,bytes:value.length,sha256:sha(value)};});
  const files=[],seen=new Set();let bytes=0;
  function walk(dir){
    contained(dir);const actual=fs.realpathSync(dir);if(seen.has(actual))return;seen.add(actual);
    for(const row of fs.readdirSync(dir,{withFileTypes:true})){
      const file=path.join(dir,row.name);contained(file);const stat=fs.statSync(file);
      if(stat.isDirectory())walk(file);else if(stat.isFile()){
        if(files.length>=50000||stat.size>67108864||(bytes+=stat.size)>536870912)return deny();
        const value=regular(file,67108864);files.push({path:path.relative(candidate,fs.realpathSync(file)).replaceAll('\\','/'),bytes:value.length,sha256:sha(value)});
      }else return deny();
    }
  }walk(path.join(candidate,'node_modules'));files.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
  writeNew(path.join(ROOT,'installed-source-inventory.json'),JSON.stringify({candidateLockSha256:REPAIRED_LOCK,files})+'\n');
  writeNew(path.join(ROOT,'installed-receipt.json'),JSON.stringify({candidateLockSha256:REPAIRED_LOCK,sourceVersion:p.manifest.sourceVersion,
    entrypoints,fileCount:files.length,totalBytes:bytes,inventorySha256:sha(JSON.stringify(files)),sdkImported:false,emulatorsStarted:false,compatibilityProven:false})+'\n');
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    guard();if(process.argv.length!==3)deny();
    const mode=process.argv[2];if(mode==='--prepare')prepare();else if(mode==='--audit')await audit();else if(mode==='--verify-installed')verifyInstalled();else deny();
    console.log('P6_SAME_VERSION_DEPENDENCIES_STEP_PASS');
  }catch{console.log('P6_SAME_VERSION_DEPENDENCIES_STEP_DENIED');process.exitCode=1;}
}
