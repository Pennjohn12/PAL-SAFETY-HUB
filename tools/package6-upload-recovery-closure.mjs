// Reachable source/layout inventory only. Does not load SDKs, initialize an app,
// generate an executable archive or claim the configured dependency lock is qualified.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';
import {buildUploadReceiptCandidate} from './package6-upload-receipt-candidate.mjs';
import {buildRetentionContainmentCandidate} from './package6-retention-containment-candidate.mjs';
import {buildUploadScanQueueSource} from './package6-upload-scan-queue-source.mjs';
const ROOT=fileURLToPath(new URL('../',import.meta.url));
const ENTRY='functions-public-intake/index.js';
const EXTERNALS=new Set(['firebase-admin','firebase-admin/firestore','firebase-functions/v2/https','firebase-functions/v2/scheduler','firebase-functions/params']);
const BUILTINS=new Set(['crypto','node:crypto','node:util']);
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_UPLOAD_CLOSURE_DENIED');};
function readSource(name){
  const file=path.join(ROOT,name),relative=path.relative(fs.realpathSync(ROOT),fs.realpathSync(file)),stat=fs.lstatSync(file);
  if(!relative||relative.startsWith('..')||path.isAbsolute(relative)||stat.isSymbolicLink()||!stat.isFile()||stat.size>1048576)return deny();
  return fs.readFileSync(file);
}
// Separate from the legacy entry below: this exact generated factory takes
// injected providers and never imports firebase-admin or initializes an app.
// Conservative require inventory for reviewed/pinned source, not a general JS
// verifier, dependency audit, provenance certificate or executable host.
export function inspectUploadRecoveryFactoryClosure(bundle){
  const entry='functions-public-intake/public-upload-recovery-runtime-candidate.js';
  const expectedPaths=['initial-scan-policy.js','public-upload-finalizer-candidate.js','public-upload-finalizer-runtime-candidate.js',
    'public-upload-receipt-candidate.js','public-upload-recovery-runtime-candidate.js','sensitive-vault-policy.js'].map(name=>'functions-public-intake/'+name).sort();
  if(bundle?.manifest?.entry!==entry||bundle.manifest.factory!=='createUploadRecoveryRuntimeCandidate'||bundle.manifest.executionReady!==false||
    !bundle.files||JSON.stringify(Object.keys(bundle.files).sort())!==JSON.stringify(expectedPaths)||!Array.isArray(bundle.manifest.files)||bundle.manifest.files.length!==expectedPaths.length)return deny();
  const rows=new Map();
  for(const row of bundle.manifest.files){
    if(!row||rows.has(row.path)||!expectedPaths.includes(row.path)||typeof bundle.files[row.path]!=='string'||
      Buffer.byteLength(bundle.files[row.path])>1048576||row.bytes!==Buffer.byteLength(bundle.files[row.path])||row.sha256!==sha(bundle.files[row.path]))return deny();
    rows.set(row.path,row);
  }
  const visited=new Set(),builtins=new Set(),edges=[];
  function visit(name){
    if(visited.has(name))return;visited.add(name);
    if(!Object.hasOwn(bundle.files,name))return deny();const source=bundle.files[name];
    new vm.Script('(function(require,module,exports){'+source+'\n})'); // PARSE ONLY
    for(const spec of inspectLegacyRequires(source)){
      if(spec==='crypto'||spec==='node:crypto'){builtins.add(spec);continue;}
      if(!spec.startsWith('./')||/[\\:\r\n\0]/.test(spec))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));if(!path.posix.extname(target))target+='.js';
      if(!expectedPaths.includes(target))return deny();edges.push(Object.freeze({from:name,to:target}));visit(target);
    }
  }
  visit(entry);if(visited.size!==expectedPaths.length)return deny();
  const files=Object.freeze(Object.fromEntries(expectedPaths.map(name=>[name,bundle.files[name]])));
  return Object.freeze({files,manifest:Object.freeze({entry,factory:bundle.manifest.factory,callableFactory:'createUploadRecoveryCallableCandidate',
    scannerProcessorMethod:'createScannerProcessor',state:'INACTIVE_FACTORY_CLOSURE_NOT_NATIVE_DEPENDENCY_HTTP_STORAGE_OR_SCANNER_QUALIFIED',
    executionReady:false,entryInitializesSdk:false,nativeDependencyQualified:false,
    builtinSpecifiers:Object.freeze([...builtins].sort()),externalSpecifiers:Object.freeze([]),edges:Object.freeze(edges),
    files:Object.freeze(expectedPaths.map(name=>Object.freeze({...rows.get(name)}))),bundleSha256:sha(JSON.stringify(files))})});
}
export function buildUploadRecoveryFactoryClosure(){return inspectUploadRecoveryFactoryClosure(buildUploadScanQueueSource());}
export function buildUploadRecoveryClosure(){
  const candidate=buildUploadReceiptCandidate(),retention=buildRetentionContainmentCandidate();
  const files={},external=new Set(),overrides={[ENTRY]:candidate.source,'functions-public-intake/sensitive-vault-retention.js':retention.source};
  function visit(name){
    if(Object.hasOwn(files,name))return;
    const source=Object.hasOwn(overrides,name)?overrides[name]:readSource(name).toString('utf8');files[name]=source;
    if(name.endsWith('.json')){JSON.parse(source);return;}
    new vm.Script('(function(require,module,exports){'+source+'\n})'); // parse, never evaluate
    for(const spec of inspectLegacyRequires(source)){
      if(BUILTINS.has(spec))continue;
      if(EXTERNALS.has(spec)){external.add(spec);continue;}
      if(!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(target.startsWith('../')||target.startsWith('/')||!/^functions(?:-public-intake|-employee-link)?\//.test(target))return deny();
      if(!path.posix.extname(target))target+='.js';visit(target);
    }
  }
  visit(ENTRY);
  const dependencyInputs=['functions-public-intake/package.json','functions-public-intake/pnpm-lock.yaml'].map(name=>{
    const bytes=readSource(name);return Object.freeze({path:name,bytes:bytes.length,sha256:sha(bytes)});
  });
  // A preserved sibling layout cannot use the old main=index.js at its root.
  // Prepare the root descriptor in memory only; no dependency adoption/install.
  const originalPackage=JSON.parse(readSource('functions-public-intake/package.json').toString('utf8'));
  if(originalPackage.main!=='index.js'||originalPackage.engines?.node!=='22'||originalPackage.private!==true)return deny();
  const rootPackage={...originalPackage,name:'pal-package6-upload-recovery-candidate',main:ENTRY};
  files['package.json']=JSON.stringify(rootPackage,null,2)+'\n';
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({entry:ENTRY,
    state:'INACTIVE_SOURCE_CLOSURE_NOT_DEPENDENCY_SDK_OR_RUNTIME_QUALIFIED',retention:retention.state,
    runtimeLayout:Object.freeze({rootMain:ENTRY,sourceOnly:true,entryInitializesSdk:true,
      lockState:'INVENTORIED_NOT_AUDITED_OR_ADOPTED',executionReady:false}),
    externalSpecifiers:Object.freeze([...external].sort()),dependencyInputs:Object.freeze(dependencyInputs),
    files:Object.freeze(Object.keys(files).sort().map(name=>Object.freeze({path:name,bytes:Buffer.byteLength(files[name]),sha256:sha(files[name])})))})});
}
