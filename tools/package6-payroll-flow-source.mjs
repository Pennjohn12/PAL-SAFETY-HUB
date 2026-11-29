// Exact in-memory source closure; no SDK import, artifact writes or adoption.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import * as crypto from 'node:crypto';
import * as util from 'node:util';
import {buildPayrollFlowCandidate} from './package6-payroll-flow-candidate.mjs';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
export const PAYROLL_FLOW_PINS=Object.freeze({
  "functions/sensitive-payroll-crew-service.js": "71c557f51471071b5d4a5e5db390c96ad873ccb9366ed8a4475daa787b0f7d27",
  "functions/sensitive-payroll-review-service.js": "31b6338cc04393895dc357b1d1b067a15e78d37b781779c14939a16ff3f45413",
  "functions/linked-field-session-service.js": "65765eb6e4d34596e629e2c8c6eaac05cebaa09a150c85a61d5cd4cfb6e628bc",
  "functions/employee-link-policy.js": "13765bbf1f1030125309bbf114e689dfccdd10fe18a710b2afb2ac1cf86b417f",
  "functions/two-person-approval-policy.js": "6334fda3553fab1c02614110a93361d1152cc81c5301d0cbc9a020c9b7ffec4e",
  "functions/incident-reviewer-production-binding.js": "3de550530d8b83b36267805c77182351139639c8c5b9d2af5a9ace878da7ad98",
  "functions/incident-reviewer-access.js": "1da4205f0941b41582d55ccefb1677a45f8b58cab1bde87ecce07e5feb34f3a6",
  "functions-employee-link/privileged-auth-policy.js": "6716c1fa0c75bdfb2bbb2b9adbe52915354f3fb2d54b927b5895804786135046",
  "functions/linked-field-facts-reader.js": "0ce4b82076617bd14ec5b25962c1aa57b57ad6a4b38fb50354b46045d0445ad8",
  "functions/linked-identity-pair-projection.js": "227373e2b3519e4aacb215a08c6d539092245a182533a814ad813ccda819486e",
  "functions/linked-field-form-catalog.json": "2519926321780e1b35a9d491968a929195ac0ca847c740208fb9a40294f48b3a",
  "functions/linked-field-snapshot-providers.js": "c40f921824174d5e1c0f2e30ae9a046cf8891a89cc87c7082f25cb70f432ae57",
  "functions/linked-field-project-normalizer.js": "b0daa55e5a6b6500738f4a7aaf05262683a80ea521e41f0076cb6226b2b03b3e",
  "functions/linked-project-policy.js": "b8a5045c1468460387d25c9769371bf77eeb52136a827a42dd87991ea7f97bcd",
  "functions/linked-field-record-receipts.js": "8c295932a57de7a195bc341456467aa5994571bd3a0adf9dd9475222bb6d3673",
  "functions/linked-field-form-payload.js": "66dfe5a5d605914be954bab584f73b15a99304f2d5e9154bb3b1a5ab54435a96",
  "functions/linked-field-history-transaction.js": "05f074b228bf90d4f49dbeb1f36ed297548823163812c00ad84829acec1913db",
  "functions/linked-field-history-policy.js": "871360ddd27d72f4891685e326a2aa2e976dc8756b0cfc5397807ccddf65a3ae",
  "functions/linked-field-completion-policy.js": "59059d6fa8e62836ba30b7044274a5acacf956edee227caac2205adf3ea88e3c",
  "functions/linked-field-submission-production-binding.js": "1cf5554e1acd6d930651c40fc20a3dee8745a40d30d66cbfe373e3834c2b5148",
  "functions/linked-field-submission-transaction.js": "ab415c1c7690368019b1d49eb5e717a26833d3d2fd41b576984a4684fb843b08",
  "functions/linked-field-request-contract.js": "1c1cf2eb1a0a4d5552201e648fb87d584e4461436550a36f70e06211b64af55c",
  "functions/linked-field-production-read-binding.js": "b0ae1eae034e93cf4f43a89b5e511f346121fb2f3d40d1e442cf3fd32437d315",
  "functions/linked-field-firestore-authorization.js": "0329d25228c7859b8669111eb46c20281f098b7920714ffcbcc5c2ef18f89a66",
  "functions/linked-field-authorization.js": "1aefedb6affd42ec78fc6127825a43c6a90fcdd2dbd5431c39671732c20c9156",
  "functions/linked-field-submission-binding.js": "a989de651afc37b75ad27e523fa6a76edf1fd738623eab1d2c5a6e3ea21bb174",
  "functions-employee-link/activation-mode.js": "156b286eeefea0545a256f9c791359313e7b71c7a696419f80f61ea31bc20702",
  "functions-employee-link/callable-error.js": "53c212f40e2e7137f0d0fe14b6d7bf86a9b58e3f7000a7b3b4c1cddde199d2aa",
  "functions-public-intake/sensitive-vault-policy.js": "1bbef2cc6f2b4664182a46bd5521f9d61a695f87bab36f3dd82d8120562d95d6",
  "functions/sensitive-payroll-review-policy.js": "f6f16c2f50d92375fa0c0de3c36d4cad02506b084db5ad6e605f376accf3fce6",
  "functions/public-capability-policy.js": "8e880e27a170d9468664312da68e6de37a35e31996b7c3d5ec1ade517ee7035a",
  "functions/sensitive-ordinary-projection.js": "7732ed9531d2affea959f3494a36c441947de6c865e615a1235d226df7b64cca"
});
const sha=raw=>createHash('sha256').update(raw).digest('hex');
const deny=()=>{throw Error('P6_FLOW_CLOSURE_DENIED');};
function diskRead(name){
  if(!Object.hasOwn(PAYROLL_FLOW_PINS,name))return deny();
  const file=path.join(root,name),stat=fs.lstatSync(file),relative=path.relative(fs.realpathSync(root),fs.realpathSync(file));
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>262144||!relative||relative.startsWith('..')||path.isAbsolute(relative))return deny();
  return fs.readFileSync(file);
}
export function buildPayrollFlowSource(read=diskRead){
  const candidate=buildPayrollFlowCandidate(),files={};
  for(const [name,pin]of Object.entries(PAYROLL_FLOW_PINS)){
    const raw=read(name);if(!Buffer.isBuffer(raw)||raw.length>262144||sha(raw)!==pin)return deny();files[name]=raw.toString('utf8');
  }
  files['functions/p6-inactive-flow.js']=candidate.source;
  const reachable=new Set();
  function visit(name){
    if(reachable.has(name))return;reachable.add(name);
    if(!Object.hasOwn(files,name))return deny();
    if(name.endsWith('.json')){JSON.parse(files[name]);return;}
    for(const spec of inspectLegacyRequires(files[name])){
      if(['crypto','node:crypto','node:util'].includes(spec))continue;
      if(!spec.startsWith('.')||spec.includes('\\\\')||spec.includes(':'))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(target.startsWith('../')||target.startsWith('/'))return deny();
      if(!path.posix.extname(target))target+='.js';visit(target);
    }
  }
  visit('functions/p6-inactive-flow.js');
  if(reachable.size!==Object.keys(files).length)return deny();
  const manifest=Object.freeze({entry:'functions/p6-inactive-flow.js',state:candidate.state,
    factory:'createSensitivePayrollFlow',operations:Object.freeze(['createPayrollCrewSessionV1','getSensitivePayrollReviewV1','recordPayrollCheckoutV1','submitDailyAccess']),
    files:Object.freeze(Object.keys(files).sort().map(name=>Object.freeze({path:name,bytes:Buffer.byteLength(files[name]),sha256:sha(files[name])})))});
  return Object.freeze({files:Object.freeze(files),manifest});
}

// Local policy evaluation only. SDK-shaped providers remain injected by the
// separately approved runtime. No ambient require, arbitrary path or SDK load.
export function loadPayrollFlowSource(bundle){
  const current=buildPayrollFlowSource();
  if(!util.isDeepStrictEqual(bundle,current))return deny();
  const cache=new Map();
  function load(name){
    if(cache.has(name))return cache.get(name).exports;
    if(!Object.hasOwn(bundle.files,name))return deny();
    const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(bundle.files[name]);
    else{
      const local=spec=>{
        if(spec==='crypto'||spec==='node:crypto')return crypto;
        if(spec==='node:util')return util;
        if(typeof spec!=='string'||!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
        let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
        if(target.startsWith('../')||target.startsWith('/'))return deny();
        if(!path.posix.extname(target))target+='.js';return load(target);
      };
      new Function('require','module','exports',bundle.files[name])(local,module,module.exports);
    }
    return module.exports;
  }
  const result=load(current.manifest.entry);
  if(Object.keys(result).join('|')!=='createSensitivePayrollFlow'||typeof result.createSensitivePayrollFlow!=='function')return deny();
  return Object.freeze({createSensitivePayrollFlow:result.createSensitivePayrollFlow});
}

