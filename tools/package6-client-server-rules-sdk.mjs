// Prepared SDK loader. Source inspection is local only. Import/init requires the
// separately approved paired-engine supervisor and its exact demo boundary.
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {isBuiltin,registerHooks} from 'node:module';
import {REPAIRED_LOCK,SAME_VERSION,SYNTHETIC_PROJECT} from './package6-client-server-rules-run-proposal.mjs';
export const SAME_VERSION_SDK_ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-same-version-sdk-r01';
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_SAME_VERSION_SDK_DENIED');};
export const SDK_RECEIPT_PINS=Object.freeze({
  'installed-receipt.json':[981,'052622b7a7b892a80c397518a0121d193088f16f5fcf20b5699c20db7bc84b37'],
  'installed-source-inventory.json':[1772686,'a5e98fc19f0a34635a8a58bc109475e85fbdcbef6cb258b0b02d7048943b16ab'],
  'advisory-result.json':[430,'2c7543e8d2e4862a4d75e2ecd1968ccacefd92e99f4e74f40cd93b1586b039a3'],
  'resolved-lock-receipt.json':[561,'8026079dd34d51a47203fd1631ffe65869bf7930e721f7a0ba589bd2d8e630b8']
});
for(const value of Object.values(SDK_RECEIPT_PINS))Object.freeze(value);
export function requireSameVersionRulesScope(env){
  if(!env||env.PAL_APPROVED_P6_SAME_VERSION_RULES!=='CONTROL_ROOM_ONE_RUN'||env.GCLOUD_PROJECT!==SYNTHETIC_PROJECT||env.GOOGLE_CLOUD_PROJECT!==SYNTHETIC_PROJECT
    ||env.FIRESTORE_EMULATOR_HOST!=='127.0.0.1:8097'||env.FIREBASE_STORAGE_EMULATOR_HOST!=='127.0.0.1:9201')return deny();
  for(const key of ['NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','NODE_USE_ENV_PROXY',
    'GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','FIREBASE_TOKEN',
    'FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST','NPM_TOKEN','NODE_AUTH_TOKEN','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'])if(env[key])return deny();
}
export function verifySameVersionSdkSource(){
  const root=fs.realpathSync(SAME_VERSION_SDK_ROOT),candidate=path.join(root,'candidate');
  if(root!==path.resolve(SAME_VERSION_SDK_ROOT)||fs.lstatSync(SAME_VERSION_SDK_ROOT).isSymbolicLink())return deny();
  const read=(file,max=2097152)=>{
    const real=fs.realpathSync(file),relative=path.relative(root,real),stat=fs.lstatSync(file);
    if(!relative||relative.startsWith('..')||path.isAbsolute(relative)||!stat.isFile()||stat.isSymbolicLink()||stat.size>max)return deny();
    const value=fs.readFileSync(file);if(value.length!==stat.size)return deny();return value;
  };
  const receipts={};for(const [name,[bytes,pin]]of Object.entries(SDK_RECEIPT_PINS)){
    const value=read(path.join(root,name));if(value.length!==bytes||sha(value)!==pin)return deny();receipts[name]=JSON.parse(value);
  }
  const receipt=receipts['installed-receipt.json'],inventory=receipts['installed-source-inventory.json'],audit=receipts['advisory-result.json'];
  if(receipt.sourceVersion!==SAME_VERSION||receipt.candidateLockSha256!==REPAIRED_LOCK||receipt.sdkImported!==false||receipt.emulatorsStarted!==false
    ||inventory.candidateLockSha256!==REPAIRED_LOCK||inventory.files.length!==8171||receipt.fileCount!==8171||receipt.totalBytes!==104907268
    ||sha(JSON.stringify(inventory.files))!=='288f9c9119a8f9f979e411dd6243993e6fbace59af86393c2516defa08d01345'
    ||audit.status!=='NO_REPORTED_ADVISORIES_NOT_SOURCE_PROVENANCE'||audit.packageNames!==87||audit.packageVersions!==88||audit.findings.length)return deny();
  for(const name of ['pnpm-lock.yaml','node_modules/.pnpm/lock.yaml'])if(sha(read(path.join(candidate,name)))!==REPAIRED_LOCK)return deny();
  // The acquisition already inventoried all 8,171 files. Verify its exact
  // immutable inventory, every package resolution manifest and each evaluated
  // module at load; do not repeatedly hash unused maps/docs within the run cap.
  const admitted=new Map();let bytes=0,metadataFiles=0;
  for(const entry of inventory.files){
    if(typeof entry.path!=='string'||entry.path.includes('\\')||entry.path.split('/').some(p=>!p||p==='.'||p==='..')||!entry.path.startsWith('node_modules/')
      ||!Number.isSafeInteger(entry.bytes)||entry.bytes<0||entry.bytes>67108864||!/^[a-f0-9]{64}$/.test(entry.sha256))return deny();
    const file=path.resolve(candidate,entry.path);bytes+=entry.bytes;
    const prior=admitted.get(file);if(prior&&(prior.bytes!==entry.bytes||prior.sha256!==entry.sha256))return deny();admitted.set(file,entry);
    if(path.basename(file)==='package.json'){
      const value=read(file,67108864);if(value.length!==entry.bytes||sha(value)!==entry.sha256)return deny();metadataFiles++;
    }
  }
  if(bytes!==104907268)return deny();
  const urls=[];
  for(const [name,version,key,entry]of [['@firebase/rules-unit-testing','4.0.1','.','dist/esm/index.esm.js'],
    ['firebase','11.10.0','./firestore','firestore/dist/index.mjs'],['firebase','11.10.0','./storage','storage/dist/index.mjs']]){
    const prefix=path.join(candidate,'node_modules',name),meta=JSON.parse(read(path.join(prefix,'package.json')));
    if(meta.name!==name||meta.version!==version||meta.exports?.[key]?.node?.import!=='./'+entry)return deny();
    const real=fs.realpathSync(path.join(prefix,entry));if(!admitted.has(real))return deny();urls.push(pathToFileURL(real).href);
  }
  function admit(url){
    if(isBuiltin(url))return;
    if(typeof url!=='string'||!url.startsWith('file:'))return deny();
    const real=fs.realpathSync(fileURLToPath(url)),entry=admitted.get(real);if(!entry)return deny();
    const value=read(real,67108864);if(value.length!==entry.bytes||sha(value)!==entry.sha256)return deny();
  }
  for(const url of urls)admit(url);
  return {urls,admit,fileCount:8171,metadataFilesVerified:metadataFiles,sourceVersion:SAME_VERSION,
    mode:'PINNED_ACQUISITION_INVENTORY_PLUS_RESOLUTION_MANIFESTS_AND_ON_LOAD_BYTES'};
}
export function composeSameVersionSdkPort(rules,firestore,storage){
  const result={};
  for(const [module,names]of [[rules,['initializeTestEnvironment']],
    [firestore,['doc','getDoc','setDoc','updateDoc','deleteDoc','collection','getDocs','runTransaction','deleteField','arrayUnion','serverTimestamp']],
    [storage,['ref','getMetadata','getBytes','getDownloadURL','uploadBytes','deleteObject']]]){
    if(!module||typeof module!=='object')return deny();
    for(const name of names){const d=Object.getOwnPropertyDescriptor(module,name);if(!d||!Object.hasOwn(d,'value')||typeof d.value!=='function'||Object.hasOwn(result,name))return deny();result[name]=d.value;}
  }return Object.freeze(result);
}
export async function importSameVersionSdk({env,verify=verifySameVersionSdkSource,importer=url=>import(url),hooks=registerHooks}){
  requireSameVersionRulesScope(env);const source=verify();let registration;
  try{
    registration=hooks({resolve(specifier,context,next){const value=next(specifier,context);source.admit(value.url);return value;},
      load(url,context,next){source.admit(url);return next(url,context);}});
    const modules=[];for(const url of source.urls)modules.push(await importer(url));
    const api=composeSameVersionSdkPort(...modules);verify();
    let closed=false;return {api,sourceVersion:source.sourceVersion,close(){if(closed)return;registration.deregister();closed=true;}};
  }catch{registration?.deregister();return deny();}
}
