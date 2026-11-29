// PREPARED ONLY. Native creation requires a fresh explicit one-run approval.
// No SDK, package manager, credential, network or process modules are imported.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {digest,validateRepairManifest,createLayoutRepairController} from './package6-retained-layout-repair-model.mjs';
import {buildRetainedProviderSourceManifest} from './package6-retained-provider-source.mjs';
export const REPAIR_ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-retained-layout-repair-r01';
export const REPAIR_POLICY=Object.freeze({
  root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules',
  pin:'6415a5c1aa041e1c3bc43ca612cca8d3d5a69fc0039cf37d6ab2c7d621e3f239',files:3112,links:754,
  empty:Object.freeze([
    '.pnpm/fast-xml-builder@1.3.1/node_modules/fast-xml-builder/src/prettifyJs2Xml.js',
    '.pnpm/fast-xml-parser@5.11.1/node_modules/fast-xml-parser/src/v6/Report.js',
    '.pnpm/firebase-functions@7.4.0_firebase-admin@14.5.0/node_modules/firebase-functions/lib/common/params.js',
    '.pnpm/firebase-functions@7.4.0_firebase-admin@14.5.0/node_modules/firebase-functions/lib/function-configuration.js',
    '.pnpm/firebase-functions@7.4.0_firebase-admin@14.5.0/node_modules/firebase-functions/lib/types/global.d.js',
    '.pnpm/node-domexception@1.0.0/node_modules/node-domexception/.history/index_20210527203842.js',
    '.pnpm/node-domexception@1.0.0/node_modules/node-domexception/.history/test_20210527205603.js'
  ])
});
const MANIFEST='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-upload-provider-sdk-r01/retained-source.json';
const NODE='C:/Users/JVPAN/AppData/Local/PAL-Security-Tools/node-v22.23.2/node-v22.23.2-win-x64/node.exe';
const fail=code=>{throw Object.assign(Error('P6_LAYOUT_REPAIR_DENIED'),{code});};
const safeCode=e=>['SCOPE','MANIFEST','PATH','DIRECTORY','ABSENCE','PRESENT','FILE_SHAPE','FILE_CONTENT','LINK_READBACK','STATE','STICKY','BUDGET','JOURNAL','INVENTORY'].includes(e?.code)?e.code:'IO';
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  let primary=null,closure=null,journal=null,stage='SCOPE',count=0,total=0;const started=Date.now();
  const budget=()=>{if(Date.now()-started>=270000)fail('BUDGET');};
  try{
    if(process.platform!=='win32'||process.argv.length!==3||process.argv[2]!=='--approved-p6-retained-layout-repair'||process.version!=='v22.23.2'||path.resolve(process.execPath)!==path.resolve(NODE)||digest(fs.readFileSync(NODE))!=='0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4')fail('SCOPE');
    const env=process.env;
    if(env.PAL_P6_PROVIDER_MODE!=='NO_RPC'||!/^[a-f0-9]{64}$/.test(env.PAL_P6_PROVIDER_NONCE??'')||path.resolve(env.PAL_P6_PROVIDER_PROOF_PATH??'')!==path.resolve(REPAIR_ROOT,'source.pid.json'))fail('SCOPE');
    for(const key of ['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'])if(env[key])fail('SCOPE');
    const proof=Buffer.from(JSON.stringify({version:1,pid:process.pid,parentPid:process.ppid,nonce:env.PAL_P6_PROVIDER_NONCE,phase:'SOURCE',executable:process.execPath}));
    if(proof.length>512)fail('SCOPE');const proofFd=fs.openSync(env.PAL_P6_PROVIDER_PROOF_PATH,'wx',0o600);try{if(fs.writeSync(proofFd,proof)!==proof.length)fail('JOURNAL');fs.fsyncSync(proofFd);}finally{fs.closeSync(proofFd);}
    stage='MANIFEST';const ms=fs.lstatSync(MANIFEST);if(!ms.isFile()||ms.isSymbolicLink()||ms.size>1048576||path.resolve(fs.realpathSync(MANIFEST))!==path.resolve(MANIFEST))fail('MANIFEST');
    const raw=fs.readFileSync(MANIFEST),manifest=JSON.parse(raw),plan=validateRepairManifest(manifest,REPAIR_POLICY);
    journal=fs.openSync(path.join(REPAIR_ROOT,'repair.jsonl'),'wx',0o600);
    const record=e=>{budget();const line=Buffer.from(JSON.stringify({sequence:count,...e})+'\n');if(count>=2048||line.length>512||total+line.length>524288)fail('JOURNAL');if(fs.writeSync(journal,line)!==line.length)fail('JOURNAL');fs.fsyncSync(journal);count++;total+=line.length;};
    const io={lstatSync:fs.lstatSync,realpathSync:fs.realpathSync,readFileSync:fs.readFileSync,
      createJunction:(target,p)=>fs.symlinkSync(target,p,'junction'),
      createEmptyExclusive:p=>{let fd=null,error=null;try{fd=fs.openSync(p,'wx',0o600);fs.fsyncSync(fd);}catch(e){error=e;}finally{if(fd!==null)try{fs.closeSync(fd);}catch{closure='EMPTY_FILE_CLOSE';}}if(error)throw error;if(closure)fail('JOURNAL');}};
    const controller=createLayoutRepairController({plan,io,record,checkBudget:budget});
    stage='PREFLIGHT';controller.preflight();record({kind:'PREFLIGHT_PASS',files:3105,empty:7,links:754});
    // Recheck the immutable authority receipt before the first mutation.
    if(digest(fs.readFileSync(MANIFEST))!==digest(raw))fail('MANIFEST');
    stage='RESTORE';controller.restore();stage='POSTFLIGHT';controller.postflight();
    stage='INVENTORY';const actual=buildRetainedProviderSourceManifest(fs,()=>budget());
    if(JSON.stringify(actual)!==JSON.stringify(manifest)||digest(fs.readFileSync(MANIFEST))!==digest(raw))fail('INVENTORY');
    record({kind:'POSTFLIGHT_PASS',files:3112,links:754});budget();
  }catch(e){primary=stage+'_'+safeCode(e);}
  finally{if(journal!==null)try{fs.closeSync(journal);}catch{closure='JOURNAL_CLOSE';}}
  if(primary||closure){console.log('P6_LAYOUT_REPAIR_FAIL|PRIMARY_'+(primary??'NONE')+'|CLOSURE_'+(closure??'PASS'));process.exitCode=1;}
  else console.log('P6_LAYOUT_REPAIR_PASS|EMPTY_FILES_7|LINKS_754|SOURCE_FILES_3112|NO_SDK|CLOSURE_PASS');
}
