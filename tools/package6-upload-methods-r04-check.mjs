// ONE future separately approved provider-binding check. Never invoke merely
// to prepare source; --source-only also creates the approved process receipt.
import fs from 'node:fs';
import path from 'node:path';
import {createHash,generateKeyPairSync} from 'node:crypto';
import Module,{createRequire,syncBuiltinESMExports,isBuiltin} from 'node:module';
import {fileURLToPath} from 'node:url';
import {buildUploadScanQueueSource} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-upload-scan-queue-source.mjs';
import {qualifyUploadCopyClosureMethod} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-upload-flow-runtime-storage-closure-qualifier.mjs';
import {qualifyUploadOwnedMethods} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-upload-flow-runtime-owned-method-qualifier.mjs';
import {verifyPayrollReviewSdkInputs} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-payroll-review-sdk-check.mjs';
import {installNativeSdkNetworkDeny} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package8-native-sdk-network-deny.mjs';
import {buildRetainedProviderSourceManifest} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-retained-provider-source.mjs';
import {createProviderSourceTrace} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-provider-source-trace.mjs';
import {verifyRetainedSourceIdentity} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-retained-source-identity.mjs';
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-upload-methods-sdk-r04';
const sdk='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source';
const node='C:/Users/JVPAN/AppData/Local/PAL-Security-Tools/node-v22.23.2/node-v22.23.2-win-x64/node.exe';
const RETAINED_IDENTITY_PIN='e65f1674749998c4ff057745a8003fbda48a4fe03a714a6b830e683182c014f8';
const sha=value=>createHash('sha256').update(value).digest('hex'),deny=()=>{throw Error('P6_PROVIDER_CHECK_DENIED');};
export const providerRootMatches=(value,expected,platform=process.platform)=>{
  const resolve=platform==='win32'?v=>path.win32.resolve(v).toLowerCase():v=>path.resolve(v);
  return typeof value==='string'&&typeof expected==='string'&&resolve(value)===resolve(expected);
};
export const verifyProviderManifest=retained=>{const checked=verifyRetainedSourceIdentity(retained);if(checked.identitySha256!==RETAINED_IDENTITY_PIN)deny();return checked;};
const NEGATIVE_LOOKUPS=Object.freeze([
  Object.freeze({key:'supportsColor',request:'supports-color',parent:'.pnpm/debug@4.4.3/node_modules/debug/src/node.js',bytes:4728,
    sha256:'d7b26d7c92f8ea7794b77ce11f3c11cd18c9084df7c357e3c7025344fa28aac6'}),
  Object.freeze({key:'gaxMetadata',request:'../../package.json',parent:'.pnpm/google-gax@6.12.1/node_modules/google-gax/build/src/observability/metadataResolver.js',bytes:8806,
    sha256:'82af1bdeafbd9a5f177df7bdff37e02fcfaef505623bfaf14543ab5b7a228fdc'})
]);
export function createProviderCoveredLoadGuard({moduleApi,retained,io=fs,builtin=isBuiltin,hash=sha,platform=process.platform}){
  const canonical=value=>platform==='win32'?path.win32.resolve(value).toLowerCase():path.resolve(value);
  const coverage=new Map(retained.files.map(row=>[canonical(path.resolve(retained.root,row.path)),row])),loaded=new Map();let denials=0,firstDenial=null,firstEvidence=null,approvedAbsences=0;
  const negativeCounts={supportsColor:0,gaxMetadata:0};
  const resolveFilename=moduleApi._resolveFilename; // never trust a later resolver substitution
  const stop=code=>{throw Object.assign(Error('P6_PROVIDER_LOAD_GUARD_DENIED'),{code});};
  const check=(real,row,observe=()=>{})=>{
    observe('FILE_STAT');const s=io.lstatSync(real);observe('FILE_TYPE');if(!s.isFile()||s.isSymbolicLink())stop('LOAD_CONTENT_DRIFT');
    observe('FILE_SIZE');if(s.size!==row.bytes)stop('LOAD_CONTENT_DRIFT');observe('FILE_READ');const bytes=io.readFileSync(real);
    observe('FILE_HASH');if(hash(bytes)!==row.sha256)stop('LOAD_CONTENT_DRIFT');
  };
  const links=()=>{for(const row of retained.links){const alias=path.resolve(retained.root,row.path),expected=path.resolve(retained.root,row.target);
    if(!io.lstatSync(alias).isSymbolicLink()||canonical(io.realpathSync(alias))!==canonical(expected))stop('LOAD_ALIAS_DRIFT');}};
  links();const original=moduleApi._load;
  const ownValue=(value,key)=>{try{const d=Object.getOwnPropertyDescriptor(value??{},key);return d&&Object.hasOwn(d,'value')?d.value:null;}catch{return null;}};
  function approvedNegative(spec,parent,error,assertion){
    const approved=NEGATIVE_LOOKUPS.find(value=>value.request===spec);
    if(!approved||assertion!=='RESOLVE_FILENAME'||ownValue(error,'code')!=='MODULE_NOT_FOUND'||approvedAbsences>=16||hash!==sha)return null;
    const parentFile=ownValue(parent,'filename'),expected=path.resolve(retained.root,approved.parent);
    if(typeof parentFile!=='string'||canonical(parentFile)!==canonical(expected)||
      !providerRootMatches(retained.root,path.resolve(sdk,'node_modules'),platform))return false;
    try{
      verifyProviderManifest(retained); // exact approved snapshot, not a caller-supplied digest
      const row=coverage.get(canonical(expected));
      if(row?.path!==approved.parent||row.bytes!==approved.bytes||row.sha256!==approved.sha256||canonical(io.realpathSync(parentFile))!==canonical(expected))return false;
      check(parentFile,row);loaded.set(canonical(expected),{real:parentFile,row}); // recheck caller at postflight too
      return approved.key;
    }catch{return false;}
  }
  const load=function(spec,parent,isMain){
    if(!builtin(spec)){
      let code='LOAD_RESOLUTION',real=null,assertion='RESOLVE_FILENAME';try{
        const resolved=resolveFilename.call(moduleApi,spec,parent,isMain);assertion='REALPATH';real=io.realpathSync(resolved);
        assertion='COVERAGE';const name=canonical(real),row=coverage.get(name);
        if(!row){code='LOAD_UNPINNED_FILE';stop(code);}code='LOAD_CONTENT_DRIFT';
        if(!loaded.has(name)){check(real,row,value=>{assertion=value;});loaded.set(name,{real,row});}
      }catch(error){
        // Approved negative lookup only: propagate the SAME native exception.
        // Never call original loading, fabricate a module, or permit an unknown file.
        const negative=approvedNegative(spec,parent,error,assertion);
        if(negative){approvedAbsences++;negativeCounts[negative]++;throw error;}
        denials++;firstDenial??=code;
        if(firstEvidence===null){
          // Hash dependency identifiers only; never retain a provider exception,
          // absolute path, raw specifier, request body or credential value.
          const descriptor=(value,key)=>{try{const d=Object.getOwnPropertyDescriptor(value??{},key);return d&&Object.hasOwn(d,'value')?d.value:null;}catch{return null;}};
          const parentFile=descriptor(parent,'filename'),parentRow=typeof parentFile==='string'?coverage.get(canonical(parentFile)):null;
          const providerCode=descriptor(error,'code');
          firstEvidence=Object.freeze({version:1,code,assertion,resolution:code==='LOAD_RESOLUTION'?(providerCode==='MODULE_NOT_FOUND'?'MODULE_NOT_FOUND':'OTHER'):'RESOLVED',
            parentSha256:parentRow?.sha256??'NONE',specifierSha256:typeof spec==='string'?sha(spec):'NONE',
            targetSha256:typeof real==='string'?sha(canonical(real)):'NONE'});
        }
        stop(code);
      }
    }
    return original.call(this,spec,parent,isMain);
  };
  // Optional dependency catches must not erase the first fixed guard reason.
  // No raw path, specifier, provider exception or payload is exposed or accepted.
  return Object.freeze({load,denied:()=>denials,approvedAbsences:()=>approvedAbsences,negativeCounts:()=>Object.freeze({...negativeCounts}),failureEvidence:()=>firstEvidence,postflight(){if(denials)stop(firstDenial);links();for(const {real,row}of loaded.values())check(real,row);}});
}
export function providerFailureOutput(stage,error,evidence){
  const allowed=['SCOPE','PROCESS_PROOF','SOURCE','NETWORK_GUARD','LOAD_GUARD','SDK','SYNTHETIC_CERT','QUALIFICATION','POSTFLIGHT','LOAD_ALIAS_DRIFT','LOAD_RESOLUTION','LOAD_UNPINNED_FILE','LOAD_CONTENT_DRIFT','LOAD_GUARD_DENIAL'];
  try{const d=Object.getOwnPropertyDescriptor(error??{},'code');if(d&&Object.hasOwn(d,'value')&&['LOAD_ALIAS_DRIFT','LOAD_RESOLUTION','LOAD_UNPINNED_FILE','LOAD_CONTENT_DRIFT','LOAD_GUARD_DENIAL'].includes(d.value))stage=d.value;}catch{}
  const fixed=allowed.includes(stage)?stage:'SCOPE';let detail='';
  try{const d=Object.getOwnPropertyDescriptor(error??{},'message');
    if(d&&Object.hasOwn(d,'value')&&typeof d.value==='string'&&!/[\r\n]/.test(d.value)&&
      (/^P6_UPLOAD_COPY_CLOSURE_PRIMARY_(INITIAL|APP|PROVIDERS|COPY_SUCCESS|COPY_CONTINUATION|COPY_CANCELED|NONE)\|CLOSURE_(PASS|FAILED)$/.test(d.value)||/^P6_UPLOAD_OWNED_METHOD_PRIMARY_(INITIAL|APP|PROVIDER|CREATE|METADATA|OBSERVER_CLOSE|NONE)\|CLOSURE_(PASS|FAILED)\|ASSERTION_(NONE|INSTANCE|BIND|SAVE|RESULT|TAKE|OBSERVATION)$/.test(d.value)))detail='|'+d.value;
  }catch{}
  let association='';
  try{
    const keys=['version','code','assertion','resolution','parentSha256','specifierSha256','targetSha256'],v={};
    if(!evidence||Reflect.ownKeys(evidence).length!==keys.length)throw Error();
    for(const key of keys){const d=Object.getOwnPropertyDescriptor(evidence,key);if(!d||!Object.hasOwn(d,'value'))throw Error();v[key]=d.value;}
    if(v.version!==1||!['LOAD_RESOLUTION','LOAD_UNPINNED_FILE','LOAD_CONTENT_DRIFT'].includes(v.code)||
      !['RESOLVE_FILENAME','REALPATH','COVERAGE','FILE_STAT','FILE_TYPE','FILE_SIZE','FILE_READ','FILE_HASH'].includes(v.assertion)||
      (v.code==='LOAD_RESOLUTION'?!['RESOLVE_FILENAME','REALPATH'].includes(v.assertion):v.code==='LOAD_UNPINNED_FILE'?v.assertion!=='COVERAGE':!v.assertion.startsWith('FILE_'))||
      !['MODULE_NOT_FOUND','OTHER','RESOLVED'].includes(v.resolution)||
      (v.code==='LOAD_RESOLUTION'?v.resolution==='RESOLVED':v.resolution!=='RESOLVED')||
      ['parentSha256','specifierSha256','targetSha256'].some(key=>typeof v[key]!=='string'||! /^(?:[a-f0-9]{64}|NONE)$/.test(v[key])))throw Error();
    association='|LOAD_V1|'+v.code+'|'+v.assertion+'|'+v.resolution+'|P='+v.parentSha256+'|S='+v.specifierSha256+'|T='+v.targetSha256;
  }catch{} // A malformed diagnostic never echoes arbitrary values or alters denial.
  let identity='';try{const d=Object.getOwnPropertyDescriptor(error??{},'code');if(d&&Object.hasOwn(d,'value')&&['IDENTITY_SHAPE','IDENTITY_INTEGRITY','IDENTITY_PIN','IDENTITY_EXCLUDED_LIMIT'].includes(d.value))identity='|'+d.value;}catch{}
  return 'P6_UPLOAD_METHODS_FAIL|'+fixed+detail+identity+association;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  let stage='SCOPE',sourceTrace,sourceGuard,networkGuard;
  try{
    if(process.argv.length!==3||!['--source-only','--approved-p6-upload-methods-sdk'].includes(process.argv[2]))deny();
    const phase=process.argv[2]==='--source-only'?'SOURCE':'SDK',env=process.env;
    if(env.GCLOUD_PROJECT!=='pal-safety-hub-staging'||env.GOOGLE_CLOUD_PROJECT!==env.GCLOUD_PROJECT||env.PAL_P6_PROVIDER_MODE!=='NO_RPC'||env.METADATA_SERVER_DETECTION!=='none')deny();
    for(const key of ['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','FIRESTORE_EMULATOR_HOST','FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST','NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','NODE_USE_ENV_PROXY','NPM_TOKEN','NODE_AUTH_TOKEN','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'])if(env[key])deny();
    if(process.version!=='v22.23.2'||path.resolve(process.execPath)!==path.resolve(node)||sha(fs.readFileSync(process.execPath))!=='0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4')deny();
    if(!/^[a-f0-9]{64}$/.test(env.PAL_P6_PROVIDER_NONCE||'')||path.resolve(env.PAL_P6_PROVIDER_PROOF_PATH||'')!==path.resolve(root,phase.toLowerCase()+'.pid.json'))deny();
    stage='PROCESS_PROOF';const receipt=Buffer.from(JSON.stringify({version:1,pid:process.pid,parentPid:process.ppid,nonce:env.PAL_P6_PROVIDER_NONCE,phase,executable:process.execPath}));if(receipt.length>512)deny();
    const fd=fs.openSync(env.PAL_P6_PROVIDER_PROOF_PATH,'wx',0o600);try{if(fs.writeSync(fd,receipt)!==receipt.length)deny();fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
    if(phase==='SOURCE'){
      const traceFd=fs.openSync(path.join(root,'source.trace.jsonl'),'wx',0o600),start=process.hrtime.bigint();
      sourceTrace=createProviderSourceTrace({now:()=>Number((process.hrtime.bigint()-start)/1000000n),write:line=>{
        const bytes=Buffer.from(line);if(fs.writeSync(traceFd,bytes)!==bytes.length)deny();fs.fsyncSync(traceFd);
      }});sourceTrace.record('START');
      process.stdout.once('error',()=>{try{sourceTrace.record('FAILED');}catch{}process.exitCode=1;});
      // SOURCE diagnostics only; these listeners introduce no timers, retry or
      // forced exit. Missing EXIT after forced termination stays missing.
      process.once('beforeExit',()=>{try{sourceTrace.record('BEFORE_EXIT',{activeResources:process.getActiveResourcesInfo().length});}catch{process.exitCode=1;}});
      process.once('exit',code=>{try{sourceTrace.record('EXIT',{code});}catch{process.exitCode=1;}finally{try{fs.closeSync(traceFd);}catch{process.exitCode=1;}}});
    }
    stage='SOURCE';verifyPayrollReviewSdkInputs();sourceTrace?.record('INPUTS_VERIFIED');
    const bundle=buildUploadScanQueueSource();if(sha(JSON.stringify(bundle))!=='70ffd9b352863995f959f8cf1dd66946ae0ed76fcb0efa9cfe71b768e3207726')deny();const manifestPath=path.join(root,'retained-source.json');sourceTrace?.record('BUNDLE_BUILT');
    const readOwned=(file,maximum)=>{const stat=fs.lstatSync(file);if(!stat.isFile()||stat.isSymbolicLink()||stat.size>maximum||path.dirname(fs.realpathSync(file))!==fs.realpathSync(root))deny();return fs.readFileSync(file);};
    let retained;
    if(phase==='SOURCE'){
      retained=buildRetainedProviderSourceManifest(fs,totals=>sourceTrace.record('INVENTORY_PROGRESS',totals));
      sourceTrace.record('INVENTORY_COMPLETE',Object.fromEntries(['entries','directories','files','links','sourceBytes'].map(key=>[key,retained.totals[key]])));
      verifyProviderManifest(retained);const data=Buffer.from(JSON.stringify(retained));if(data.length>1048576)deny();
      const fd=fs.openSync(manifestPath,'wx',0o600);try{if(fs.writeSync(fd,data)!==data.length)deny();fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
      sourceTrace.record('MANIFEST_PERSISTED');
    }else retained=JSON.parse(readOwned(manifestPath,1048576).toString('utf8'));
    const identity=verifyProviderManifest(retained);const summary={bundleSha256:sha(JSON.stringify(bundle)),retainedSha256:retained.manifestSha256,retainedIdentitySha256:identity.identitySha256};
    if(phase==='SOURCE'){
      sourceTrace.record('SUMMARY_QUEUED',{activeResources:process.getActiveResourcesInfo().length});
      process.stdout.write(JSON.stringify(summary)+'\n',error=>{try{
        if(error){sourceTrace.record('FAILED');process.exitCode=1;}
        else sourceTrace.record('SUMMARY_FLUSHED',{activeResources:process.getActiveResourcesInfo().length});
      }catch{process.exitCode=1;}});
    }
    else{
      const previous=readOwned(path.join(root,'source.stdout'),1048576).toString('utf8');if(JSON.stringify(JSON.parse(previous))!==JSON.stringify(summary))deny();
      stage='NETWORK_GUARD';const builtins=createRequire(import.meta.url),slots=[];
      const add=(owner,keys)=>keys.forEach(key=>{if(typeof owner[key]!=='function')deny();slots.push({owner,key});});
      add(builtins('node:net').Socket.prototype,['connect']);add(builtins('node:net').Server.prototype,['listen']);add(builtins('node:tls'),['connect']);
      for(const name of ['node:http','node:https'])add(builtins(name),['request','get']);add(builtins('node:http2'),['connect']);add(builtins('node:dgram'),['createSocket']);
      for(const owner of [builtins('node:dns'),builtins('node:dns').promises])add(owner,['lookup','resolve','resolve4','resolve6','reverse']);
      add(builtins('node:child_process'),['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork']);add(builtins('node:worker_threads'),['Worker']);add(globalThis,['fetch']);
      const guard=networkGuard=installNativeSdkNetworkDeny(slots);syncBuiltinESMExports();
      // Pin source snapshot once, then hash every actually loaded covered file
      // before loading and again afterward. This is not a fresh vulnerability
      // audit, deferred-data-read inventory or OS-level isolation attestation.
      stage='LOAD_GUARD';
      if(!providerRootMatches(retained.root,path.resolve(sdk,'node_modules'))||!Array.isArray(retained.files)||!Array.isArray(retained.links))deny();
      sourceGuard=createProviderCoveredLoadGuard({moduleApi:Module,retained});
      Object.defineProperty(Module,'_resolveFilename',{value:Module._resolveFilename,writable:false,configurable:false});
      Object.defineProperty(Module,'_load',{value:sourceGuard.load,writable:false,configurable:false});
      stage='SDK';const load=createRequire(sdk+'/package.json'),apps=load('firebase-admin/app'),firestore=load('firebase-admin/firestore'),storage=load('firebase-admin/storage');
      stage='SYNTHETIC_CERT';let privateKey=generateKeyPairSync('rsa',{modulusLength:2048,publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}}).privateKey;
      const credential=apps.cert({projectId:'pal-safety-hub-staging',clientEmail:'synthetic-provider@example.invalid',privateKey});privateKey=null;
      stage='QUALIFICATION';await qualifyUploadCopyClosureMethod({apps,storage,Timestamp:firestore.Timestamp,syntheticCredential:credential});
      await qualifyUploadOwnedMethods({apps,storage,Timestamp:firestore.Timestamp,syntheticCredential:credential});
      if(guard.blocked()!==0)deny();stage='POSTFLIGHT';verifyPayrollReviewSdkInputs();if(sha(JSON.stringify(buildUploadScanQueueSource()))!=='70ffd9b352863995f959f8cf1dd66946ae0ed76fcb0efa9cfe71b768e3207726')deny();sourceGuard.postflight();
      const counts=sourceGuard.negativeCounts();console.log('P6_UPLOAD_METHODS_PASS|METHOD_CASES_5|INTERCEPTED_REPLIES_4|STREAM_BYTES_9|CONTINUATION_DENIAL_1|CANCEL_DENIAL_1|NO_STORAGE_RPC|APPS_0|ABSENT_SUPPORTS_COLOR_'+counts.supportsColor+'|ABSENT_GAX_METADATA_'+counts.gaxMetadata);
    }
  }catch(error){try{sourceTrace?.record('FAILED');}catch{}const counts=sourceGuard?.negativeCounts();console.log(providerFailureOutput(stage,error,sourceGuard?.failureEvidence())+(counts?'|ABSENT_SUPPORTS_COLOR_'+counts.supportsColor+'|ABSENT_GAX_METADATA_'+counts.gaxMetadata:'')+'|GUARD_ATTEMPTS_'+(networkGuard?networkGuard.blocked():'UNAVAILABLE'));process.exitCode=1;}
}
