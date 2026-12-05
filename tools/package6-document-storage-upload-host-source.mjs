// SOURCE builder only. Derives a NEW Upload-only child/proof/supervisor in
// memory from the reviewed guards. Never writes, installs, imports an SDK,
// creates evidence roots or invokes a child. Existing Firestore r02 unchanged.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildDocumentFirestoreQualificationSource} from './package6-document-flow-runtime-firestore-qualification-source.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const deny=()=>{throw Error('P6_STORAGE_UPLOAD_HOST_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)return deny();return s.replace(a,()=>b);};
const count=(s,a,b,n)=>{if(s.split(a).length!==n+1)return deny();return s.split(a).join(b);};
const flags=Object.freeze({nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
export const DOCUMENT_STORAGE_UPLOAD_QUALIFICATION_PINS=Object.freeze({
  'package6-document-flow-runtime-storage-upload-loader-source.mjs':[17969,'09e8727cf854e4857d6e060a1425e88465ab76aca2e7d7e95831f12c7b69027b'],
  'package6-document-flow-runtime-storage-upload-host-source.mjs':[10073,'96f2ce746cd05e41761ed62011dd8db84f4866f51cb72f4e161bfc1b39a48de5'],
  'package6-document-flow-runtime-storage-upload-qualification-source.mjs':[9219,'d0652cd854b3872d78d6b48388e6844f74d094ba498a3a11d3ecbe40e7d8c935'],
  'package6-document-flow-runtime-put-observer-source.mjs':[18697,'7e37bdf0c00d2241dd1e4f4fc5ef665c2fc32014d9ae06de7b7a749e57ed5c68'],
  'package6-document-upload-writer-start-source.mjs':[7317,'2ab079e29582ae77783015d1f722382aca9d5e7b177807c74172ec0e45bd666f'],
  'package6-document-upload-reader-containment-source.mjs':[8453,'6cf819cbfb67bda6d3a69e300ef3446be4cce22dfe87155271aa1c5d4f5e18d1'],
  'package6-document-upload-upstream-wait-source.mjs':[5972,'ff83ae6a6eeb4e8d01290315263d2a89aef6ef1cc7dc1cc0b5ec27ffea907576'],
  'package6-document-flow-runtime-put-contract.mjs':[9642,'0929319955330657268d7ec6ef9c49d7d9547d1e9e5b18c981fe9321ffb011d4'],
  'package6-document-flow-runtime-session-contract.mjs':[9614,'a5cb355475e194ba2f07b3f76692e3a79440b24cefbf6a1abe2a0d5b9a575d02'],
  'package6-document-flow-runtime-object-plan.mjs':[4547,'6a650868b09e561341db93e53521489c168869ada69a167f7d6389b7ea5083ed'],
  'package6-document-flow-runtime-journal.mjs':[13334,'414f211e54080a550c6896fa30a069c9340d4ca69fab9bcc46010ff52dbc1f1e'],
  'package6-document-flow-runtime-plan.mjs':[4004,'a91350da9fa6591e48b603ccaf9b80dda1779c2423b9aa914d8adb56f52285f8']
});
for(const pin of Object.values(DOCUMENT_STORAGE_UPLOAD_QUALIFICATION_PINS))Object.freeze(pin);
const read=name=>fs.readFileSync(new URL('./'+name,import.meta.url));
export function buildDocumentStorageUploadQualificationSource(reader=read){
  for(const [name,[bytes,pin]]of Object.entries(DOCUMENT_STORAGE_UPLOAD_QUALIFICATION_PINS)){
    const b=reader(name);if(!Buffer.isBuffer(b)||b.length!==bytes||sha(b)!==pin)return deny();
  }
  const prior=buildDocumentFirestoreQualificationSource(reader);
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-storage-upload-host-r01';
  const basename='package6-document-storage-upload-host-r01';
  let child=count(prior.child,'pal-p6-document-firestore-host-r02','pal-p6-document-storage-upload-host-r01',1);
  child=once(child,'{qualifyDocumentFirestoreHostBindings}','{qualifyDocumentStorageUploadBindings}');
  child=once(child,'package6-document-flow-runtime-firestore-qualification-source.mjs','package6-document-flow-runtime-storage-upload-qualification-source.mjs');
  child=once(child,'{createDocumentFirestoreLoader}','{createDocumentStorageUploadLoader}');
  child=once(child,'package6-document-flow-runtime-firestore-loader-source.mjs','package6-document-flow-runtime-storage-upload-loader-source.mjs');
  child=once(child,'--approved-p6-document-firestore-host','--approved-p6-document-storage-upload-host');
  const a=child.indexOf('      const loader=createDocumentFirestoreLoader('),b=child.indexOf("      if(guard.blocked()!==0)deny();stage='POSTFLIGHT';",a);
  if(a<0||b<a)return deny();
  child=child.slice(0,a)+
    "      const loader=createDocumentStorageUploadLoader({moduleApi:Module,sourceGuard,retained,io:fs,isBuiltin});\n"+
    "      stage='QUALIFICATION';await qualifyDocumentStorageUploadBindings({loader});\n"+child.slice(b);
  child=child.replaceAll('P6_DOCUMENT_FIRESTORE_HOST_','P6_DOCUMENT_STORAGE_UPLOAD_HOST_');
  child=once(child,'P6_FIRESTORE_HOST_PRIMARY_(SCOPE|INSTALL|EXPORTS|CLIENT|HOST|POSTFLIGHT|NONE)',
    'P6_STORAGE_UPLOAD_HOST_PRIMARY_(INSTALL|EXPORTS|SYNTHETIC_SETUP|HOST|UPLOAD|POSTFLIGHT|NONE)');
  child=once(child,'EXPORTS_15|HOST_PREPARED_1|CLIENT_CLOSED_1|HOOKS_RESTORED_4|NO_RPC|JOURNEY_UNQUALIFIED',
    'EXPORTS_1|UPLOAD_1|INJECTED_AUTH_1|INJECTED_RESPONSE_1|MEMORY_BYTES_9|HOOKS_RESTORED_4|NO_HTTP|JOURNEY_UNQUALIFIED');
  let proof=count(prior.proof,'pal-p6-document-firestore-host-r02','pal-p6-document-storage-upload-host-r01',1);
  proof=once(proof,'# Fresh Firestore host r02 proposal:','# Fresh Storage Upload-only r01 proposal:');
  let runner=prior.runner.replaceAll('package6-document-firestore-host-r02',basename)
    .replaceAll('pal-p6-document-firestore-host-r02','pal-p6-document-storage-upload-host-r01')
    .replaceAll('ApprovedP6DocumentFirestoreHostCheck','ApprovedP6DocumentStorageUploadHostCheck')
    .replaceAll('--approved-p6-document-firestore-host','--approved-p6-document-storage-upload-host')
    .replaceAll('P6_DOCUMENT_FIRESTORE_HOST_','P6_DOCUMENT_STORAGE_UPLOAD_HOST_');
  runner=once(runner,prior.manifest.childBytes+" '"+prior.manifest.childSha256+"'",Buffer.byteLength(child)+" '"+sha(child)+"'");
  runner=count(runner,prior.manifest.proofBytes+" '"+prior.manifest.proofSha256+"'",Buffer.byteLength(proof)+" '"+sha(proof)+"'",2);
  runner=once(runner,'EXPORTS_15\\|HOST_PREPARED_1\\|CLIENT_CLOSED_1\\|HOOKS_RESTORED_4\\|NO_RPC\\|JOURNEY_UNQUALIFIED',
    'EXPORTS_1\\|UPLOAD_1\\|INJECTED_AUTH_1\\|INJECTED_RESPONSE_1\\|MEMORY_BYTES_9\\|HOOKS_RESTORED_4\\|NO_HTTP\\|JOURNEY_UNQUALIFIED');
  runner=runner.replaceAll('fresh Firestore host r02 root','fresh Storage Upload-only r01 root')
    .replaceAll('Fresh proposed Firestore host r02 source budget','Fresh proposed Storage Upload-only r01 source budget');
  runner=once(runner,'# PREPARED ONLY. Requires a NEW explicit approval including synthetic memory-only\n# key generation, fresh Storage Upload-only r01 root and120s/30s budgets with bounded probes.',
    '# PREPARED ONLY. Requires NEW explicit approval for one native Upload constructor\n# with injected memory-only auth/response, no keys or credentials, fresh Upload-only\n# r01 root and 120s/30s budgets with bounded probes. Not an HTTP or journey test.');
  const extraPins=Object.entries(DOCUMENT_STORAGE_UPLOAD_QUALIFICATION_PINS).map(([name,[bytes,sha256]])=>({path:'tools/'+name,bytes,sha256}));
  const own=reader('package6-document-storage-upload-host-source.mjs');if(!Buffer.isBuffer(own)||own.length>32768)return deny();
  extraPins.push({path:'tools/package6-document-storage-upload-host-source.mjs',bytes:own.length,sha256:sha(own)});
  runner=once(runner,'  function Require-ReviewSources {\n','  function Require-ReviewSources {\n'+extraPins.map(r=>
    "    Require-OwnedFile (Join-Path $repo '"+r.path.replaceAll('/','\\')+"') "+r.bytes+" '"+r.sha256+"'\n").join(''));
  return Object.freeze({child,proof,runner,manifest:Object.freeze({...flags,
    state:'UPLOAD_ONLY_SOURCE_PREPARED_UNAPPROVED_UNRUN',approved:false,executed:false,materialized:false,rootCreated:false,attemptMarkerCreated:false,
    root,basename,sourceLimitMs:120000,sdkLimitMs:30000,sourceBytesPerStream:1048576,sdkBytesPerStream:65536,
    childBytes:Buffer.byteLength(child),childSha256:sha(child),proofBytes:Buffer.byteLength(proof),proofSha256:sha(proof),runnerBytes:Buffer.byteLength(runner),runnerSha256:sha(runner),
    extraPins:Object.freeze(extraPins),predecessorPins:DOCUMENT_STORAGE_UPLOAD_QUALIFICATION_PINS,
    proposedScope:'ONE fresh two-phase local check: retained source inventory then one actual Upload constructor/public write/end/body/response-handler invocation with injected memory auth/response. No network, credentials, SDK auth/HTTP transport or real backend writes. Not a document-journey test.',
    syntheticOnly:Object.freeze({payloadBytes:9,precursorWrites:2,journalRows:7,responses:1}),
    notProven:Object.freeze(['GOOGLE_AUTH_GAXIOS_NODE_FETCH_RESPONSE_AND_HTTP','ESM_MODULE_PROVENANCE','REAL_JOURNAL_DURABILITY',
      'ENABLED_DOCUMENT_JOURNEY','OBJECT_OR_RECORD_OWNERSHIP','CLOUD_RESOURCES_AND_CLEANUP']),
    requiredBeforeApproval:Object.freeze(['MATERIALIZE_AND_VERIFY_EXACT_NEW_PINS','CHECK_FRESH_ROOT_AND_CURRENT_TOOL_TRUST',
      'EXPLICIT_ONE_RUN_NATIVE_UPLOAD_HOOK_APPROVAL','BOUNDED_POSITIVE_PROCESS_SHUTDOWN_NO_RETRY'])
  })});
}

