// Source-only preparation of the next approval. Does not start any SDK/engine,
// create the runtime root, probe a port, contact a service or change permissions.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {LOCAL_RULES as C,digest,normalize,requireLocalPlan} from './package6-client-server-rules-local-host-source.mjs';
import {inventoryInstalledStorageSource} from './package6-client-server-rules-local-host.mjs';
import {buildClientServerRulesCompatibility,COMPATIBILITY_INPUT_PINS} from './package6-client-server-rules-compatibility.mjs';
import {PROPOSAL_PINS} from './package6-client-server-rules-run-proposal.mjs';
import {SAME_VERSION_SDK_ROOT,SDK_RECEIPT_PINS,verifySameVersionSdkSource} from './package6-client-server-rules-sdk.mjs';
import {createExecutionFixture} from '../tests/security-emulator/package6-client-server-rules-matrix.mjs';
const stop=reason=>{throw Error('P6_EXECUTION_PLAN_'+reason);};
const native={
 node:['C:/Users/JVPAN/AppData/Local/PAL-Security-Tools/node-v22.23.2/node-v22.23.2-win-x64/node.exe',86997320,'0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'],
 java:['C:/Users/JVPAN/AppData/Local/PAL-Security-Tools/jdk-21.0.12.1-verified/jdk-21.0.12.1+1/bin/java.exe',50016,'1f41cc782de7ddd8824376568f9011413d710cf225047906106d2a01a0e3f7a9'],
 firestoreJar:['C:/Users/JVPAN/.cache/firebase/emulators/cloud-firestore-emulator-v1.19.8.jar',63634791,'9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'],
 storageJar:['C:/Users/JVPAN/.cache/firebase/emulators/cloud-storage-rules-runtime-v1.1.3.jar',52892936,'0cd52db6f6271d62078f805220706377c849220b73bd68aa27078d977df9c900'],
 powershell:['C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe',301360,'2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233']
};
export function sourcePin(name){
 const full=path.resolve(name),stat=fs.lstatSync(full);
 if(!stat.isFile()||stat.isSymbolicLink()||fs.realpathSync(full)!==full)stop('PLAIN_FILE');
 const bytes=fs.readFileSync(full);return {path:normalize(full),bytes:bytes.length,sha256:digest(bytes)};
}
export function collectLocalSourceClosure(entries){
 const found=new Map(),base=path.resolve(C.repo);
 function visit(file){
  const full=path.resolve(file),relative=path.relative(base,full);if(relative.startsWith('..')||path.isAbsolute(relative))stop('LOCAL_IMPORT');
  if(found.has(full))return;found.set(full,sourcePin(full));const text=fs.readFileSync(full,'utf8');
  // Runtime preparation files use static ESM declarations, not nonliteral
  // local import expressions. Firebase's separately pinned dynamic import is
  // governed by its own synchronous admission hook after approval.
  const imports=[...text.matchAll(/(?:^|\n)\s*(?:import|export)\s+(?:[^;]*?\sfrom\s*)?['"]([^'"]+)['"]/g)].map(m=>m[1]);
  for(const name of imports){if(name.startsWith('node:'))continue;if(!name.startsWith('.'))stop('EXTERNAL_STATIC_IMPORT');visit(path.resolve(path.dirname(full),name));}
 }
 entries.forEach(visit);return [...found.values()].sort((a,b)=>a.path.localeCompare(b.path));
}
export function buildPairedExecutionPlan(){
 const snapshot=buildClientServerRulesCompatibility(),fixture=createExecutionFixture();
 if(snapshot.manifest.versionSha256!==C.version||digest(JSON.stringify(fixture))!=='e3a43424631f58a0b883b83f5fa99d6b06430fbddf01793ddb07fc7dd933a01d')stop('VERSION');
 const sdk=verifySameVersionSdkSource(),pins=new Map();
 const add=pin=>{const key=pin.path.toLowerCase(),prior=pins.get(key);if(prior&&JSON.stringify(prior)!==JSON.stringify(pin))stop('DUPLICATE_PIN');pins.set(key,pin);};
 for(const [name,bytes,sha256]of Object.values(native)){const pin=sourcePin(name);if(pin.bytes!==bytes||pin.sha256!==sha256)stop('RUNTIME_PIN');add(pin);}
 const matrix=C.repo+'/tests/security-emulator/package6-client-server-rules.emulator.test.mjs';
 const local=collectLocalSourceClosure([matrix,C.repo+'/tools/package6-client-server-rules-local-host.mjs',fileURLToPath(import.meta.url)]);
 local.forEach(add);
 for(const name of [...Object.keys(COMPATIBILITY_INPUT_PINS),...Object.keys(PROPOSAL_PINS)])add(sourcePin(C.repo+'/'+name));
 add(sourcePin(C.repo+'/tools/package6-client-server-rules-local-run.ps1'));
 for(const name of [...Object.keys(SDK_RECEIPT_PINS),'candidate/pnpm-lock.yaml','candidate/node_modules/.pnpm/lock.yaml'])add(sourcePin(SAME_VERSION_SDK_ROOT+'/'+name));
 const installed=inventoryInstalledStorageSource();installed.forEach(add);
 const plan={schemaVersion:1,project:C.project,root:C.root,version:C.version,ports:{firestore:8097,webchannel:8098,websocket:9151,storage:9201},
  matrixMs:120000,supervisorMs:240000,...Object.fromEntries(Object.entries(native).map(([k,v])=>[k,v[0]])),
  cliEntry:'C:/Users/JVPAN/.cache/firebase/tools/lib/node_modules/firebase-tools/lib/emulator/storage/index.js',
  registryEntry:'C:/Users/JVPAN/.cache/firebase/tools/lib/node_modules/firebase-tools/lib/emulator/registry.js',matrix,
  files:[...pins.values()].sort((a,b)=>a.path.localeCompare(b.path)),rules:{firestore:snapshot.rules,storage:snapshot.storage},
  fixture:{owner:fixture.owner,logicalSha256:digest(JSON.stringify(fixture)),expected:fixture.expected,
    firestorePaths:fixture.firestore.paths,storagePaths:fixture.storage.paths},
  sourceEvidence:{localSourceFiles:local.length,installedCliSourceFiles:installed.length,installedCliSourceAttestation:'OBSERVED_INSTALLED_BYTES_NOT_OFFICIAL_ARCHIVE_PROVENANCE',
    sdkInventoryFiles:sdk.fileCount,sdkVerificationMode:sdk.mode,documentServerBundleSha256:'0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7'},
  limits:{attempts:1,streamBytes:2097152,newPrivateRoot:true,externalNetwork:false,credentials:false,nativeBrowser:false,realSignIn:false,
    serverSdkOrHttp:false,cloud:false,deployment:false,configuredRulesChanged:false,existingRootCleanup:false,
    cleanup:'EXACT_OWNED_SYNTHETIC_DOCUMENT_AND_OBJECT_SLOTS_ONLY',onMismatch:'STOP_PRESERVE_EVIDENCE_NO_RETRY'},
  approvalStatus:'REQUIRES_EXACT_USER_APPROVAL',executionStatus:'NOT_RUN',checklistComplete:false};
 return requireLocalPlan(plan);
}
