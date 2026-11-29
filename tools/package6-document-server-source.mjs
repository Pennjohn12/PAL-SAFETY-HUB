// Current in-memory source closure only. No SDK import, artifact, application
// initialization, endpoint activation, native provider or network execution.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {buildVaultRoutesSource} from './package6-vault-routes-source.mjs';
import {buildUploadScanQueueSource} from './package6-upload-scan-queue-source.mjs';
import {buildMinimizedPublicIntakeSource} from './package6-public-intake-view-source.mjs';
import {buildMinimizedPublicIntakeUpdateSource} from './package6-public-intake-update-source.mjs';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';
const PREFIX='functions-public-intake/',ENTRY=PREFIX+'document-journey-host-candidate.js';
export const DOCUMENT_HOST_PINS=Object.freeze({
  'document-journey-host-candidate.js':'ef0f371d39b43aa04b5741cd32e439685b3b949909a68782a008c1210043075b',
  'initial-scan-server-candidate.js':'81fc020975bb3887aa2d53db69fa62f142076adbf48a9e1655fb591b7eda7e17',
  'initial-scan-private-http-candidate.js':'9ebe7af0e12d5022673a493d5fe127ce4aa888c442ad2f5d3b48081f5ede44d3',
  'scanner-certificate-https-candidate.js':'887b739fb39aa80c29b6e25397b5c19ece4ef5f5cdb1925eadcd370ea3df3a5c',
  'scanner-oidc-provider-candidate.js':'3a61de6553ae4b17602d39bef13360d09d74f7634a609a2bc554d1aa138ba72d',
  'scanner-oidc-request-verifier-candidate.js':'83a40c07a1cb0b2c8feb6f5ab0ee51219b31dfdc90764e0b179f9903a70af55a',
  'initial-scan-http-runtime-candidate.js':'6ba77750228278550026f1ead896831c89b044138f7a337f18a09db3fd448ba1'
});
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_DOCUMENT_SOURCE_DENIED');};
function diskRead(name){
  if(!Object.hasOwn(DOCUMENT_HOST_PINS,name))return deny();
  const root=fileURLToPath(new URL('../',import.meta.url)),file=path.join(root,PREFIX,name),stat=fs.lstatSync(file),relative=path.relative(fs.realpathSync(root),fs.realpathSync(file));
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>65536||!relative||relative.startsWith('..')||path.isAbsolute(relative))return deny();return fs.readFileSync(file);
}
export function buildDocumentServerSource(read=diskRead){
  const vault=buildVaultRoutesSource(),upload=buildUploadScanQueueSource(),reader=buildMinimizedPublicIntakeSource(),writer=buildMinimizedPublicIntakeUpdateSource();
  const pool={},files={};
  function add(name,source){if(Object.hasOwn(pool,name)&&pool[name]!==source)return deny();pool[name]=source;}
  for(const input of [vault.files,upload.files,{[reader.manifest.entry]:reader.source,[writer.manifest.entry]:writer.source}])for(const [name,source]of Object.entries(input))add(name,source);
  for(const [name,pin]of Object.entries(DOCUMENT_HOST_PINS)){
    const raw=read(name);if(!Buffer.isBuffer(raw)||raw.length>65536||sha(raw)!==pin)return deny();add(PREFIX+name,raw.toString('utf8'));
  }
  function visit(name){
    if(Object.hasOwn(files,name))return;if(!Object.hasOwn(pool,name))return deny();files[name]=pool[name];
    if(name.endsWith('.json')){JSON.parse(files[name]);return;}
    new vm.Script(files[name]);
    for(const spec of inspectLegacyRequires(files[name])){
      if(['crypto','node:crypto','node:util'].includes(spec))continue;
      if(!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(target.startsWith('../')||target.startsWith('/'))return deny();if(!path.posix.extname(target))target+='.js';visit(target);
    }
  }
  visit(ENTRY);
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({entry:ENTRY,factory:'createDocumentJourneyHostCandidate',
    state:'INACTIVE_SAME_APP_SOURCE_CLOSURE_NOT_NATIVE_OR_DEPLOYMENT_QUALIFIED',executionReady:false,
    routes:Object.freeze([...vault.manifest.routes,'getPublicIntakeV2','updatePublicIntakeV2','finalizePublicIntakeUploadV2','recordInitialScanResultV1']),
    missingRuntimeEvidence:Object.freeze(['real pinned SDK/Node provider construction and closure','current trusted project/buckets/scanner/audience/service-account configuration','private HTTP IAM/header/certificate transport enforcement','same-version actual Auth/MFA/HTTP/Firestore/Storage/browser acceptance']),
    files:Object.freeze(Object.keys(files).sort().map(name=>Object.freeze({path:name,bytes:Buffer.byteLength(files[name]),sha256:sha(files[name])})))})});
}
