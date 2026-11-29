// Source-only preparation. Reuses retained source guards; no SDK evaluation,
// loader installation, app construction, listener, network or process spawn.
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {verifySameVersionSdkSource,SAME_VERSION_SDK_ROOT} from './package6-client-server-rules-sdk.mjs';
import {verifyRetainedSourceIdentity} from './package6-retained-source-identity.mjs';
import {createProviderCoveredLoadGuard} from './package6-document-firestore-host-r04-check.mjs';
import {createDocumentFirestoreLoader} from './package6-document-flow-runtime-firestore-loader-source.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
const deny=()=>{throw Error('P6_DOCUMENT_CLIENT_NATIVE_SOURCE_DENIED');};
const freeze=v=>{if(v&&typeof v==='object'){for(const x of Object.values(v))freeze(x);Object.freeze(v);}return v;};
const SERVER_ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules';
const SERVER_RECEIPT='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r04/retained-source.json';
const CLIENT_ROOT=SAME_VERSION_SDK_ROOT+'/candidate';
const provider='.pnpm/firebase-functions@7.4.0_firebase-admin@14.5.0/node_modules/firebase-functions/';
const client='.pnpm/';
// Exact Node ESM closure reviewed from current imports and package exports.
// No Auth, Messaging or AppCheck implementation may be added implicitly.
const CLIENT_FILES=freeze([
  ['firebase@11.10.0/node_modules/firebase/app/dist/index.mjs','app'],
  ['firebase@11.10.0/node_modules/firebase/functions/dist/index.mjs','functions'],
  ['@firebase+app@0.13.2/node_modules/@firebase/app/dist/esm/index.esm2017.js','app-core'],
  ['@firebase+functions@0.12.9_@firebase+app@0.13.2/node_modules/@firebase/functions/dist/esm/index.esm2017.js','functions-core'],
  ['@firebase+component@0.6.18/node_modules/@firebase/component/dist/esm/index.esm2017.js','component'],
  ['@firebase+logger@0.4.4/node_modules/@firebase/logger/dist/esm/index.esm2017.js','logger'],
  ['@firebase+util@1.12.1/node_modules/@firebase/util/dist/node-esm/index.node.esm.js','util'],
  ['@firebase+util@1.12.1/node_modules/@firebase/util/dist/postinstall.mjs','inert-defaults'],
  ['idb@7.1.1/node_modules/idb/build/index.js','idb'],
  ['idb@7.1.1/node_modules/idb/build/wrap-idb-value.js','idb-wrap']
]);
const GUARDS=freeze({
  'package6-client-server-rules-sdk.mjs':'7657166ed8fe4a65a78d8c7973407577801c0a9f16f7335dfffcd21abec51bfc',
  'package6-document-firestore-host-r04-check.mjs':'58822d8154d734d07501b2bf48d2a0cf424b2f9f44cd54b29e8716a67ca8c0ea',
  'package6-document-flow-runtime-firestore-loader-source.mjs':'6904902c357d23a65cda33939f22e9173b862d6c30875eac8087ff54e38bd82a'
});
function plainRead(file){const s=fs.lstatSync(file);if(!s.isFile()||s.isSymbolicLink()||s.size>4194304)deny();const b=fs.readFileSync(file);if(b.length!==s.size)deny();return b;}
const canonical=file=>path.win32.resolve(file).toLowerCase();

// Must be enforced in the future fresh client process BEFORE any Firebase load.
// Explicit options do not neutralize the SDK's automatic emulator defaults.
export function assertDocumentClientDefaultsAbsent({global,env}){
  if(!global||!env||![typeof global,typeof env].every(type=>type==='object'))deny();
  for(const [object,keys]of [[global,['__FIREBASE_DEFAULTS__','self','window','document','indexedDB']],
    [env,['__FIREBASE_DEFAULTS__','FIREBASE_DEFAULTS','FIREBASE_CONFIG','FIREBASE_AUTH_EMULATOR_HOST','FIREBASE_APPCHECK_DEBUG_TOKEN']]]){
    // The native SDK uses normal property lookup, including inherited values.
    // Inspect descriptors without executing getters or Proxy traps.
    let target=object,depth=0;
    while(target!==null){
      if(types.isProxy(target)||++depth>8)deny();
      for(const key of keys){const d=Object.getOwnPropertyDescriptor(target,key);if(d&&(!Object.hasOwn(d,'value')||d.value!==undefined&&d.value!==''))deny();}
      target=Object.getPrototypeOf(target);
    }
  }
  return true;
}

export function prepareDocumentServerClientNativeSource(){
  for(const [name,pin]of Object.entries(GUARDS))if(hash(plainRead(fileURLToPath(new URL(name,import.meta.url))))!==pin)deny();
  const saved=plainRead(SERVER_RECEIPT);if(saved.length!==657554||hash(saved)!=='627b0eb5e754c4298eaaffd1418e83e6aa0f0ce545e2875098099753dded20ee')deny();
  const retained=JSON.parse(saved),serverIdentity=verifyRetainedSourceIdentity(retained);
  if(retained.root!==SERVER_ROOT)deny();
  const source=verifySameVersionSdkSource(); // Existing read-only acquisition/metadata checks, not its demo-only importer.
  const inventory=JSON.parse(plainRead(SAME_VERSION_SDK_ROOT+'/installed-source-inventory.json'));
  const clientRows=new Map(inventory.files.map(row=>[row.path,row]));
  const readPinned=(root,relative,row)=>{
    const name=path.resolve(root,relative);if(!row||canonical(fs.realpathSync(name))!==canonical(name))deny();
    const bytes=plainRead(name);if(bytes.length!==row.bytes||hash(bytes)!==row.sha256)deny();
    return {path:name.replaceAll('\\','/'),bytes:bytes.length,sha256:row.sha256};
  };
  const clients=CLIENT_FILES.map(([relative,role])=>{
    const name='node_modules/'+client+relative,pin=readPinned(CLIENT_ROOT,name,clientRows.get(name));
    const url=pathToFileURL(pin.path).href;source.admit(url);return {...pin,url,role};
  });
  const nativeNames=[provider+'lib/v2/providers/https.js',provider+'lib/common/providers/https.js',provider+'package.json',
    '.pnpm/express@5.2.1/node_modules/express/index.js','.pnpm/express@5.2.1/node_modules/express/lib/express.js','.pnpm/express@5.2.1/node_modules/express/package.json'];
  const servers=nativeNames.map(name=>readPinned(SERVER_ROOT,name,retained.files.find(row=>row.path===name)));
  const functionsMeta=JSON.parse(plainRead(servers[2].path)),expressMeta=JSON.parse(plainRead(servers[5].path));
  if(functionsMeta.version!=='7.4.0'||functionsMeta.exports?.['./v2/https']?.require!=='./lib/v2/providers/https.js'
    ||functionsMeta.dependencies?.express!=='^5.2.1'||expressMeta.version!=='5.2.1'||Object.hasOwn(expressMeta,'main'))deny();
  // This exact Express package intentionally omits main; Node's conventional
  // index.js entry above is pinned, not an invented package declaration.
  const permitted=new Set(clients.map(row=>canonical(fileURLToPath(row.url))));
  const manifest=freeze({scope:'RETAINED_SOURCE_AND_API_CONTRACT_ONLY',serverIdentity:serverIdentity.identitySha256,
    clientInventorySha256:'288f9c9119a8f9f979e411dd6243993e6fbace59af86393c2516defa08d01345',
    serverEntries:servers,clientClosure:clients,guardPins:GUARDS,
    serverExports:['onCall','onRequest','HttpsError'],clientExports:['getApps','initializeApp','deleteApp','getFunctions','connectFunctionsEmulator','httpsCallable'],
    processSplitRequired:true,applicationProject:'pal-safety-hub-staging',clientFunctionsPort:8099,
    incompatibilities:[
      'The old paired SDK importer requires demo identity and Firestore/Storage8097/9201. Its source verifier is reusable; its scoped execution authority is NOT.',
      'The existing native server loader admits only its retained server root and observed CommonJS cache. Load the client closure in a separate owned fresh process; do not weaken that loader.',
      'Firestore9.3.1 retains staging/default identity. This label authorizes no cloud connection; only an independently owned local backend can serve the future test.',
      'Firebase getFunctions consults automatic emulator defaults before explicit connectFunctionsEmulator. Reject global/environment defaults before native loading.',
      'Functions context consults optional Auth/Messaging/AppCheck providers. Only the exact ten-file client closure may load, with no previously registered components.'
    ],nativeQualified:false,executionReady:false,loadedGraphProven:false,
    missing:['QUALIFIED_NATIVE_EXPORT_ASSOCIATION','SEPARATE_OWNED_CLIENT_AND_SERVER_PROCESSES','FINITE_WITNESSED_FIXTURE_AND_CLEANUP','FRESH_EXACT_EXECUTION_APPROVAL']});
  return Object.freeze({manifest,
    admitClient(url){if(typeof url!=='string'||!url.startsWith('file:')||!permitted.has(canonical(fileURLToPath(url))))deny();source.admit(url);},
    clientPostflight(){verifySameVersionSdkSource();for(const row of clients)source.admit(row.url);},
    createServerSourceBinding({moduleApi,io,builtin}){
      const guard=createProviderCoveredLoadGuard({moduleApi,retained,io,builtin});
      const loader=createDocumentFirestoreLoader({moduleApi,sourceGuard:guard,retained,io,isBuiltin:builtin});
      return Object.freeze({guard,loader}); // Neither installs nor evaluates anything.
    }
  });
}
