// Source preparation only. No SDK evaluation, endpoint registration or IO run.
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildUploadReceiptCandidate} from './package6-upload-receipt-candidate.mjs';
const COMBINED = '5f96d3f7a5a2a49598dc4e5ffdc1bce06ed520a130e1eb39df76707d2025b90e';
const INPUTS = Object.freeze({
  'functions-public-intake/public-upload-receipt-candidate.js': '43cdde1dea79eb085be37795d63b83bc4cc18f894629e73b30fe254a6af04f80',
  'functions-public-intake/sensitive-vault-policy.js': '1bbef2cc6f2b4664182a46bd5521f9d61a695f87bab36f3dd82d8120562d95d6'
});
const ENTRY = 'functions-public-intake/public-upload-receipt-reader-candidate.js';
const hash = value => createHash('sha256').update(value).digest('hex');
const deny = () => {throw Error('P6_RECEIPT_READER_SOURCE_DRIFT');};
function between(source, start, end) {
  if (source.split(start).length !== 2) return deny();
  const a = source.indexOf(start), b = source.indexOf(end, a + start.length);
  if (b <= a) return deny(); return source.slice(a, b).trim();
}
export function buildUploadReceiptReaderSource(readSource = () => buildUploadReceiptCandidate().source,
  readFile = name => fs.readFileSync(new URL('../' + name, import.meta.url))) {
  const combined = readSource();
  if (typeof combined !== 'string' || hash(combined) !== COMBINED) return deny();
  const files = {}, inputs = [{path: 'combined-inactive-finalizer-source', bytes: Buffer.byteLength(combined), sha256: COMBINED}];
  for (const [name, pin] of Object.entries(INPUTS)) {
    const bytes = readFile(name); if (!Buffer.isBuffer(bytes) || hash(bytes) !== pin) return deny();
    files[name] = bytes.toString('utf8'); inputs.push({path: name, bytes: bytes.length, sha256: pin});
  }
  const helpers = [['function text(', 'function hashToken('], ['function hashToken(', 'function safeEqualHex('],
    ['function safeEqualHex(', 'function safeFileName('], ['function vaultRef(', 'async function writeVaultAudit('],
    ['function accessState(', 'function publicView(']].map(([a, b]) => between(combined, a, b));
  const closed = combined.match(/const CLOSED_STATUSES = [^;]+;/g);
  if (closed?.length !== 1) return deny();
  const route = between(combined, 'exports.finalizePublicIntakeUploadV2 =', 'exports.getSensitiveIntakeVaultV1 =');
  const opening = 'async request => {', branch = "  if (grant.state !== 'issued' || grant.usedAt) return confirmCommittedUpload();";
  if (route.split(opening).length !== 2 || route.split(branch).length !== 2) return deny();
  const prefix = route.slice(route.indexOf(opening) + opening.length, route.indexOf(branch));
  // The exact mutable suffix is excluded, not hidden behind a caller flag.
  const source = `'use strict';
const crypto=require('node:crypto');
const {replayUploadCompletionReceipt}=require('./public-upload-receipt-candidate');
function createUploadReceiptReaderCandidate(options){
  const keys=['readDocument','HttpsError','readActivationMode','readProjectId'];
  if(!options||typeof options!=='object'||Array.isArray(options)||Reflect.ownKeys(options).length!==keys.length)throw Error('P6_RECEIPT_READER_PORTS_DENIED');
  const p={};for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d?.enumerable||!Object.hasOwn(d,'value')||typeof d.value!=='function')throw Error('P6_RECEIPT_READER_PORTS_DENIED');p[key]=d.value;}
  const HttpsError=p.HttpsError;
  const fail=()=>{throw new HttpsError('failed-precondition','The protected upload remains unconfirmed.');};
  const gate=()=>{if(p.readProjectId()!=='pal-safety-hub-staging'||p.readActivationMode()!=='enabled'||p.readProjectId()!=='pal-safety-hub-staging')return fail();};
  const db={collection(name){
    gate();if(!['newHireIntakes','publicIntakeUploadAuthorizations','sensitiveIntakeVaults'].includes(name))return fail();
    return {doc(id){if(typeof id!=='string'||!/^[A-Za-z0-9_-]{1,180}$/.test(id)||/[\\r\\n]/.test(id))return fail();
      return {async get(){gate();const snap=await p.readDocument(name,id);gate();return snap;}};}};
  }};
  ${closed[0]}
  ${helpers.join('\n')}
  const execute=async request=>{${prefix}
    if(grant.state==='issued'||!grant.usedAt)return fail();
    return confirmCommittedUpload();
  };
  return Object.freeze({async confirm(request){
    try{gate();const result=await execute(request);gate();
      return Object.freeze({...result,record:Object.freeze({...result.record})});
    }catch{return fail();}
  }});
}
module.exports={createUploadReceiptReaderCandidate};
`;
  new vm.Script(source, {filename: ENTRY}); // parse only
  files[ENTRY] = source;
  return Object.freeze({source, files: Object.freeze(files), manifest: Object.freeze({entry: ENTRY,
    factory: 'createUploadReceiptReaderCandidate', state: 'INACTIVE_READ_ONLY_HISTORICAL_RECEIPT_NOT_RELOAD_RECOVERY',
    executionReady: false, inputs: Object.freeze(inputs.map(Object.freeze)),
    files: Object.freeze(Object.entries(files).map(([path, text]) => Object.freeze({path, bytes: Buffer.byteLength(text), sha256: hash(text)})))})});
}
