// SOURCE PREPARATION ONLY. Returns a fresh child/proof/supervisor in memory.
// No SDK evaluation, client, key generation, process, directory or file writes.
// qualifyDocumentFirestoreHostBindings is a FUTURE separately approved host
// operation; current tests invoke it only with injected memory model ports.
// Fresh r02 only. Consumed r01 source/evidence are preserved at checkpoint
// 5ba8145e4251c111d05e3fd5a53d6e574c5007bc and must never be repinned or retried.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {buildDocumentProviderR04} from './package6-document-provider-r04-source.mjs';
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_FIRESTORE_QUALIFICATION_SOURCE_DENIED');};
const once=(source,before,after)=>{if(source.split(before).length!==2)return deny();return source.replace(before,()=>after);};
const replaceCount=(source,before,after,count)=>{if(source.split(before).length!==count+1)return deny();return source.split(before).join(after);};
const FLAGS=Object.freeze({nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
export const DOCUMENT_FIRESTORE_QUALIFICATION_PINS=Object.freeze({
  'package6-document-provider-r04-source.mjs':[3986,'e5cd6d4f27671bbcd08c6f5354b37329db82ec69fab4fce0d060ba38ab6a116d'],
  'package6-document-provider-r04-check.mjs':[18653,'c8345c44a8618b41c5ee9709f19c4eedd0a4f3a69bb9fb3560b34a1692dea19b'],
  'package6-document-provider-r04-proof.ps1':[7988,'5279b04928972128d0bb0e5f1a997faf4ce8b64fdd1141c986e8fafa27e21fd9'],
  'package6-document-provider-r04-run.ps1':[21236,'5e63bdf7a83ba1b1abdb6ebe85c38bf445c0c1e7d27793a40cf980d2f02dd2db'],
  'package6-document-flow-runtime-firestore-loader-source.mjs':[17112,'6904902c357d23a65cda33939f22e9173b862d6c30875eac8087ff54e38bd82a'],
  'package6-document-flow-runtime-firestore-host-source.mjs':[16135,'680533508b7d6e8005830c5510e9b240691e88e1aa218fd0060e694f2bfd6331'],
  'package6-document-flow-runtime-firestore-entry-source.mjs':[7622,'be915fc6a0eb9c9c2f9c6f33584a348636ab41366726e32ea934eca2b430b245'],
  'package6-document-flow-runtime-firestore-factory-source.mjs':[18975,'39c550b85a9d293e58af58534f4dc69ced28118950c41285422693a3223a7e85'],
  'package6-document-flow-runtime-transaction-hook-source.mjs':[19565,'7cc278ea9a0034926be7499b42b4eff687299ef3e57f66b33611ac0c927f3057'],
  'package6-document-flow-runtime-add-hook-source.mjs':[10852,'64cd1106b6b7d49de2c2028f14da5294fc75aa29d7de4eff264c034d3f3a2ceb'],
  'package6-document-flow-runtime-update-hook-source.mjs':[7581,'54dbf4bb688bb578413e065f34eae124263ed462f3f61deee9ce6d627cd37fbb']
});
for(const pin of Object.values(DOCUMENT_FIRESTORE_QUALIFICATION_PINS))Object.freeze(pin);
function own(value,key){if(!value||types.isProxy(value))return deny();const d=Object.getOwnPropertyDescriptor(value,key);if(!d||!Object.hasOwn(d,'value'))return deny();return d.value;}
const guardCodes=['LOAD_ALIAS_DRIFT','LOAD_RESOLUTION','LOAD_UNPINNED_FILE','LOAD_CONTENT_DRIFT','LOAD_GUARD_DENIAL'];

// No ambient credential search is allowed. The generated future child supplies
// a fresh memory-only synthetic PEM explicitly, before constructing this client.
// No registration, ledger seeding, transactions, references, RPC or document
// journey are invoked. Preparation/termination is the narrow new qualification.
export async function qualifyDocumentFirestoreHostBindings({loader,credential}){
  let stage='SCOPE',primary=null,guardFailure=null,closure=[],db,host,terminated=false,prepared=false;
  try{
    if(!credential||Object.getPrototypeOf(credential)!==Object.prototype||!Object.isFrozen(credential)
      ||Reflect.ownKeys(credential).sort().join('|')!=='client_email|private_key'
      ||own(credential,'client_email')!=='synthetic-firestore-host@example.invalid'
      ||typeof own(credential,'private_key')!=='string'||!credential.private_key.startsWith('-----BEGIN PRIVATE KEY-----\n')
      ||!credential.private_key.endsWith('-----END PRIVATE KEY-----\n')||credential.private_key.length>8192)return deny();
    stage='INSTALL';loader.install();
    stage='EXPORTS';const modules=loader.collect();if(Object.keys(modules).length!==15)return deny();loader.assertCurrent();
    const loaded=loader.diagnostic();
    if(loaded.phase!=='COLLECTED'||loaded.unsafe||loaded.pending!==0||loaded.requiredExports!==15||loaded.ownedHookCount!==4||loaded.restoredHookCount!==0)return deny();
    const Firestore=own(own(modules,'index.js'),'Firestore');if(typeof Firestore!=='function'||types.isProxy(Firestore))return deny();
    stage='CLIENT';db=new Firestore({projectId:'pal-safety-hub-staging',databaseId:'(default)',credentials:credential,preferRest:false,maxIdleChannels:0});
    if(Object.getPrototypeOf(db)!==Firestore.prototype||own(db,'_projectId')!=='pal-safety-hub-staging'||own(db,'_databaseId')!=='(default)'
      ||own(own(db,'_settings'),'credentials')!==credential||Object.hasOwn(db._settings,'keyFilename')||Object.hasOwn(db._settings,'authClient'))return deny();
    loader.assertCurrent();stage='HOST';host=loader.prepareHost({db,qualificationMaxAttempts:1});
    if(host.diagnostic().phase!=='PREPARED'||host.diagnostic().unsafe||typeof host.valueContract.snapshotValue!=='function')return deny();
    prepared=true;stage='POSTFLIGHT';loader.assertCurrent();
  }catch(error){primary=stage;
    try{const code=own(error,'code');if(guardCodes.includes(code))guardFailure=code;}catch{}
  }finally{
    try{if(host)host.close();}catch{closure.push('HOST_CLOSE');}
    try{if(db){await db.terminate();terminated=true;}}catch{closure.push('CLIENT_TERMINATE');}
    try{loader.assertCurrent();}catch{closure.push('LOADER_POSTFLIGHT');}
    try{loader.close();}catch{closure.push('LOADER_CLOSE');}
    try{const d=loader.diagnostic();if(d.unsafe||d.phase!=='CLOSED'||d.pending!==0||d.restoredHookCount!==d.ownedHookCount
      ||(prepared&&(d.ownedHookCount!==4||d.restoredHookCount!==4)))closure.push('LOADER_RESTORATION');}catch{closure.push('LOADER_DIAGNOSTIC');}
  }
  if(primary||closure.length||!prepared||!terminated){
    const error=Error('P6_FIRESTORE_HOST_PRIMARY_'+(primary||'NONE')+'|CLOSURE_'+(closure.length?'FAILED':'PASS'));
    if(guardFailure)error.code=guardFailure;throw error;
  }
  return Object.freeze({...FLAGS,exports:15,hostPrepared:1,clientClosed:1,restoredHooks:4,backendCalls:0,journeyQualified:false});
}

const read=name=>fs.readFileSync(new URL('./'+name,import.meta.url));
export function buildDocumentFirestoreQualificationSource(reader=read){
  const inputs={};
  for(const [name,[bytes,pin]]of Object.entries(DOCUMENT_FIRESTORE_QUALIFICATION_PINS)){
    const value=reader(name);if(!Buffer.isBuffer(value)||value.length!==bytes||sha(value)!==pin)return deny();inputs[name]=value.toString('utf8');
  }
  const prior=buildDocumentProviderR04(reader);
  if(prior.child!==inputs['package6-document-provider-r04-check.mjs']||prior.proof!==inputs['package6-document-provider-r04-proof.ps1']
    ||prior.runner!==inputs['package6-document-provider-r04-run.ps1'])return deny();
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r02',basename='package6-document-firestore-host-r02';
  const qualifierUrl=new URL('./package6-document-flow-runtime-firestore-qualification-source.mjs',import.meta.url).href;
  const loaderUrl=new URL('./package6-document-flow-runtime-firestore-loader-source.mjs',import.meta.url).href;
  let child=once(prior.child,"pal-p6-document-provider-sdk-r04';","pal-p6-document-firestore-host-r02';");
  child=once(child,"import {qualifyDocumentInitiationNativeProviders} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-document-initiation-provider-qualifier.mjs';",
    `import {qualifyDocumentFirestoreHostBindings} from '${qualifierUrl}';\nimport {createDocumentFirestoreLoader} from '${loaderUrl}';`);
  child=once(child,"'--approved-p6-document-provider-sdk'","'--approved-p6-document-firestore-host'");
  child=once(child,'P6_DOCUMENT_PROVIDER_PRIMARY_(SOURCE|APP|PROVIDERS|REGISTRATION|DISABLED|NONE)','P6_FIRESTORE_HOST_PRIMARY_(SCOPE|INSTALL|EXPORTS|CLIENT|HOST|POSTFLIGHT|NONE)');
  const start=child.indexOf("      sourceGuard=createProviderCoveredLoadGuard({moduleApi:Module,retained});"),end=child.indexOf('\n    }\n  }catch(error)',start);
  if(start<0||end<start||child.indexOf('sourceGuard=createProviderCoveredLoadGuard',start+20)>=0)return deny();
  const native=`      sourceGuard=createProviderCoveredLoadGuard({moduleApi:Module,retained});
      const loader=createDocumentFirestoreLoader({moduleApi:Module,sourceGuard,retained,io:fs,isBuiltin});
      stage='SYNTHETIC_CERT';let privateKey=generateKeyPairSync('rsa',{modulusLength:2048,publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}}).privateKey;
      let credential=Object.freeze({client_email:'synthetic-firestore-host@example.invalid',private_key:privateKey});privateKey=null;
      try{stage='QUALIFICATION';await qualifyDocumentFirestoreHostBindings({loader,credential});}finally{credential=null;}
      if(guard.blocked()!==0)deny();stage='POSTFLIGHT';verifyPayrollReviewSdkInputs();if(sha(JSON.stringify(buildDocumentInitiationSource()))!=='0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7')deny();sourceGuard.postflight();
      const counts=sourceGuard.negativeCounts();console.log('P6_DOCUMENT_FIRESTORE_HOST_PASS|EXPORTS_15|HOST_PREPARED_1|CLIENT_CLOSED_1|HOOKS_RESTORED_4|NO_RPC|JOURNEY_UNQUALIFIED|ABSENT_SUPPORTS_COLOR_'+counts.supportsColor+'|ABSENT_GAX_METADATA_'+counts.gaxMetadata);`;
  child=child.slice(0,start)+native+child.slice(end);
  child=replaceCount(child,'P6_DOCUMENT_PROVIDER_FAIL|','P6_DOCUMENT_FIRESTORE_HOST_FAIL|',1);
  let proof=replaceCount(prior.proof,'pal-p6-document-provider-sdk-r04','pal-p6-document-firestore-host-r02',1);
  proof=once(proof,'# Fresh document r04 proposal:','# Fresh Firestore host r02 proposal:');
  let runner=replaceCount(prior.runner,'package6-document-provider-r04-run.ps1',basename+'-run.ps1',1);
  runner=replaceCount(runner,'pal-p6-document-provider-sdk-r04','pal-p6-document-firestore-host-r02',1);
  runner=replaceCount(runner,'package6-document-provider-r04-check.mjs',basename+'-check.mjs',2);
  runner=replaceCount(runner,'package6-document-provider-r04-proof.ps1',basename+'-proof.ps1',2);
  runner=replaceCount(runner,'ApprovedP6DocumentProviderSdkCheck','ApprovedP6DocumentFirestoreHostCheck',2);
  runner=once(runner,'--approved-p6-document-provider-sdk','--approved-p6-document-firestore-host');
  runner=once(runner,prior.manifest.childBytes+" '"+prior.manifest.childSha256+"'",Buffer.byteLength(child)+" '"+sha(child)+"'");
  runner=replaceCount(runner,prior.manifest.proofBytes+" '"+prior.manifest.proofSha256+"'",Buffer.byteLength(proof)+" '"+sha(proof)+"'",2);
  runner=once(runner,'P6_DOCUMENT_PROVIDER_PASS\\|NATIVE_BINDINGS_3\\|ROUTES_11\\|DISABLED_11\\|NO_RPC\\|APPS_0',
    'P6_DOCUMENT_FIRESTORE_HOST_PASS\\|EXPORTS_15\\|HOST_PREPARED_1\\|CLIENT_CLOSED_1\\|HOOKS_RESTORED_4\\|NO_RPC\\|JOURNEY_UNQUALIFIED');
  runner=runner.replaceAll('P6_DOCUMENT_PROVIDER_SDK_','P6_DOCUMENT_FIRESTORE_HOST_').replaceAll('fresh document r04 root','fresh Firestore host r02 root')
    .replaceAll('Fresh proposed document r04 source budget','Fresh proposed Firestore host r02 source budget');
  const extraPins=Object.entries(DOCUMENT_FIRESTORE_QUALIFICATION_PINS).filter(([name])=>name.startsWith('package6-document-flow-'))
    .map(([name,[bytes,sha256]])=>({path:'tools/'+name,bytes,sha256}));
  const ownBytes=reader('package6-document-flow-runtime-firestore-qualification-source.mjs');
  if(!Buffer.isBuffer(ownBytes)||ownBytes.length>32768)return deny();
  extraPins.push({path:'tools/package6-document-flow-runtime-firestore-qualification-source.mjs',bytes:ownBytes.length,sha256:sha(ownBytes)});
  runner=once(runner,'  function Require-ReviewSources {\n','  function Require-ReviewSources {\n'+extraPins.map(row=>
    "    Require-OwnedFile (Join-Path $repo '"+row.path.replaceAll('/','\\')+"') "+row.bytes+" '"+row.sha256+"'\n").join(''));
  return Object.freeze({child,proof,runner,manifest:Object.freeze({...FLAGS,
    state:'SOURCE_PREPARED_NEW_QUALIFICATION_NOT_APPROVED_NOT_EXECUTED',approved:false,executed:false,materialized:false,rootCreated:false,attemptMarkerCreated:false,
    root,basename,sourceLimitMs:120000,sdkLimitMs:30000,sourceBytesPerStream:1048576,sdkBytesPerStream:65536,
    childBytes:Buffer.byteLength(child),childSha256:sha(child),proofBytes:Buffer.byteLength(proof),proofSha256:sha(proof),runnerBytes:Buffer.byteLength(runner),runnerSha256:sha(runner),
    predecessorPins:DOCUMENT_FIRESTORE_QUALIFICATION_PINS,extraPins:Object.freeze(extraPins),
    bundleSha256:prior.manifest.bundleSha256,files:44,routes:11,
    proposedScope:'One fresh two-phase local NO_RPC attempt: source inventory plus native retained-loader/15-export/explicit synthetic-credential client/host preparation and closure. No route registration repeat, writes, transactions, backend, real credentials, SDK mutation or journey acceptance.',
    notProven:Object.freeze(['TRANSPORT_AND_BACKEND','DURABLE_JOURNAL','ENABLED_DOCUMENT_JOURNEY','OWNERSHIP_AND_CLEANUP']),
    requiredBeforeApproval:Object.freeze(['MATERIALIZE_AND_VERIFY_EXACT_NEW_CHILD_PROOF_RUNNER_PINS','VERIFY_FRESH_ROOT_ABSENT_AND_CURRENT_TOOL_TRUST',
      'EXPLICIT_APPROVAL_FOR_SYNTHETIC_MEMORY_KEY_AND_NATIVE_HOOK_CLIENT_METHODS','BOUNDED_ONE_RUN_WITH_POSITIVE_PROCESS_SHUTDOWN_NO_RETRY'])
  })});
}
