// Emit inactive source only. Never import the returned runner during preparation.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildDocumentSessionCollectionHostSource} from './package6-document-session-collection-host-source.mjs';
import {buildDocumentJourneySessionAttachmentSource} from './package6-document-journey-session-attachment-source.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
export function buildDocumentSessionCollectionRunnerSource(){
 const admission=buildDocumentSessionCollectionHostSource(),shared=buildDocumentJourneySessionAttachmentSource();
 const prior=fs.readFileSync(new URL('./package6-document-firestore-host-r04-check.mjs',import.meta.url));
 if(hash(prior)!=='58822d8154d734d07501b2bf48d2a0cf424b2f9f44cd54b29e8716a67ca8c0ea')throw Error('P6_COLLECTION_RUNNER_SOURCE_PIN');
 const text=prior.toString('utf8'),start=text.indexOf('const RETAINED_IDENTITY_PIN='),end=text.indexOf('export function providerFailureOutput(');
 if(start<0||end<start)throw Error('P6_COLLECTION_RUNNER_SOURCE_SHAPE');
 // Preserve the exact reviewed covered-load function, without the old executable
 // main, receipt writes, synthetic-key generation or absolute repository imports.
 const sdkLine=text.split(/\r?\n/).find(line=>line.startsWith('const sdk='));
 if(!sdkLine)throw Error('P6_COLLECTION_RUNNER_SOURCE_SHAPE');
 const guard=`import fs from 'node:fs';\nimport path from 'node:path';\nimport {isBuiltin} from 'node:module';\nimport {createHash} from 'node:crypto';\nimport {verifyRetainedSourceIdentity} from './package6-retained-source-identity.mjs';\n`+sdkLine+'\n'+text.slice(start,end);
 const denySource=fs.readFileSync(new URL('./package8-native-sdk-network-deny.mjs',import.meta.url),'utf8');
 const entry='package6-document-session-collection-runner.generated.mjs';
 const source=`// INACTIVE exported runner. No automatic main, native collection or receipt.
import {isBuiltin,syncBuiltinESMExports} from 'node:module';
import net from 'node:net';import tls from 'node:tls';import http from 'node:http';import https from 'node:https';
import http2 from 'node:http2';import dgram from 'node:dgram';import dns from 'node:dns';import child from 'node:child_process';import workers from 'node:worker_threads';
import {createHash} from 'node:crypto';
import {admitDocumentSessionCollectionHost} from './${admission.manifest.entry}';
import {createDocumentJourneySessionLoader} from './package6-document-journey-session-loader.generated.mjs';
import {createProviderCoveredLoadGuard} from './package6-document-session-covered-load.generated.mjs';
import {verifyRetainedSourceIdentity} from './package6-retained-source-identity.mjs';
import {installNativeSdkNetworkDeny} from './package8-native-sdk-network-deny.mjs';
const receipt='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r04/retained-source.json';
const receiptHash='627b0eb5e754c4298eaaffd1418e83e6aa0f0ce545e2875098099753dded20ee';
const deny=()=>Error('P6_SESSION_COLLECTION_RUNNER_DENIED');
let attempted=false;
export async function collectDocumentSessionClasses(input){
 if(attempted)throw deny();attempted=true;
 let host,network,guard,loader,clock,source,lease,installAttempted=false,failed=false;
 const closure=[];
 const check=()=>{host.assertCaptured();if(network.blocked()!==0)throw deny();guard?.postflight();};
 try{
  // This does not manufacture GO approval or fresh-process ownership. A future
  // exact supervisor must establish both before calling this export.
  host=admitDocumentSessionCollectionHost(input);
  const slots=[],add=(owner,keys)=>keys.forEach(key=>slots.push({owner,key}));
  add(net.Socket.prototype,['connect']);add(net.Server.prototype,['listen']);add(tls,['connect']);
  for(const owner of [http,https])add(owner,['request','get']);add(http2,['connect']);add(dgram,['createSocket']);
  for(const owner of [dns,dns.promises])add(owner,['lookup','resolve','resolve4','resolve6','reverse']);
  add(child,['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork']);add(workers,['Worker']);add(globalThis,['fetch']);
  network=installNativeSdkNetworkDeny(slots);syncBuiltinESMExports();check();
  const io=host.sourceIo,s=io.lstatSync(receipt);
  if(!s.isFile()||s.isSymbolicLink()||s.size!==657554||io.realpathSync(receipt).replaceAll('\\\\','/').toLowerCase()!==receipt.toLowerCase())throw deny();
  const bytes=io.readFileSync(receipt);
  if(!Buffer.isBuffer(bytes)||bytes.length!==657554||createHash('sha256').update(bytes).digest('hex')!==receiptHash)throw deny();
  const retained=JSON.parse(bytes.toString('utf8'));
  if(verifyRetainedSourceIdentity(retained).identitySha256!=='e65f1674749998c4ff057745a8003fbda48a4fe03a714a6b830e683182c014f8')throw deny();
  guard=createProviderCoveredLoadGuard({moduleApi:host.moduleApi,retained,io,builtin:isBuiltin});
  loader=createDocumentJourneySessionLoader({moduleApi:host.moduleApi,sourceGuard:guard,retained,io,isBuiltin});
  installAttempted=true;host.installLoader(loader);check();
  loader.collect();check();loader.collectSession();check();
  clock=loader.prepareSessionClock(host.clockInputs);clock.now();
  source=loader.prepareSessionSource();source.preloadCjs();check();
  lease=await source.collectExports();check();
  if(lease.assertCurrent()!==true)throw deny();
  const d=loader.diagnostic();if(d.requiredExports!==15||d.requiredSessionExports!==6||d.hostPrepared)throw deny();
 }catch{failed=true;}
 finally{
  // Each owned closure gets its own attempt; never skip containment restoration
  // because another close threw. No cache clearing, process kill or file removal.
  for(const [name,close]of [['ESM_LEASE',()=>lease?.close()],['ESM_SOURCE',()=>source?.close()],['CLOCK',()=>clock?.close()],['LOADER',()=>{if(installAttempted)host.closeLoader();}]]){
   try{close();}catch{failed=true;closure.push(name);}
  }
  try{if(host&&network)check();else failed=true;}catch{failed=true;closure.push('POSTFLIGHT');}
 }
 if(failed)throw deny();
 const d=loader.diagnostic(),e=source.diagnostic(),c=clock.diagnostic();
 if(d.phase!=='CLOSED'||d.unsafe||d.restoredHookCount!==4||!e.closed||e.unsafe||e.hookInstalled||e.collectorPending||!c.closed||c.unsafe||c.active||network.blocked()!==0)throw deny();
 return Object.freeze({scope:'COLLECTION_ONLY',requiredExports:15,sessionClasses:6,esmCollected:e.collected,restoredHooks:4,blocked:0,closureFailures:closure.length,
  authConstructed:false,transportAttached:false,dataOperations:0,nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
}
`;
 const files={...shared.files,...admission.files,'package6-document-session-covered-load.generated.mjs':guard,'package8-native-sdk-network-deny.mjs':denySource,[entry]:source};
 return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({entry,files:Object.entries(files).map(([path,s])=>({path,bytes:Buffer.byteLength(s),sha256:hash(s)})),coveredLoadOriginalSha256:hash(prior),coveredLoadSliceSha256:hash(text.slice(start,end)),scope:'INACTIVE_COLLECTION_RUNNER_SOURCE_ONLY',executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,missing:['FRESH_OWNED_CHILD_AND_ESM_CACHE','EXACT_SUPERVISOR_GO_APPROVAL_AND_PINNED_CANDIDATE','NATIVE_COLLECTION_AND_HOOK_QUALIFICATION','BOUNDED_PROCESS_OUTPUT_AND_VERIFIED_SHUTDOWN']})});
}
