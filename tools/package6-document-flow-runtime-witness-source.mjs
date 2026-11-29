// Inactive derivation of the reviewed upload/payroll commit seam. No SDK import,
// client construction, transport, journal IO or ownership/cleanup authority.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import vm from 'node:vm';
import {buildUploadFlowWitnessSource} from './package6-upload-flow-runtime-witness-source.mjs';

const DATABASE = 'projects/pal-safety-hub-staging/databases/(default)';
const deny = () => {throw Error('P6_DOCUMENT_COMMIT_CAPTURE_DENIED');};
const hash = text => createHash('sha256').update(text).digest('hex');
const typedPrototype = Object.getPrototypeOf(Uint8Array.prototype);
const typedGet = key => Object.getOwnPropertyDescriptor(typedPrototype, key).get;
const byteLength = typedGet('byteLength'), backingBuffer = typedGet('buffer');
const at = typedPrototype.at;
const resizable = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'resizable')?.get;
const nativeThen = Promise.prototype.then;

export function documentCommitJournalReturn(value, kind) {
  if (types.isPromise(value)) {
    // Do not await, race or read .then. Only the ordinary builtin Promise
    // shape can be observed without consulting an input constructor/species.
    // Exotic Promise constructors remain unsupported, never inspected/invoked.
    if (!types.isProxy(value) && Object.getPrototypeOf(value) === Promise.prototype
      && !Object.hasOwn(value, 'constructor')) Reflect.apply(nativeThen, value, [undefined, () => undefined]);
    return deny();
  }
  if (kind === 'after') {if (value !== undefined) return deny(); return;}
  if (kind !== 'before' || !value || types.isProxy(value) || Object.getPrototypeOf(value) !== Object.prototype
    || Reflect.ownKeys(value).length !== 0 || !Object.isFrozen(value)) return deny();
  return value;
}

// This is a deliberately bounded BUILTIN BYTE CONTRACT, not a finding about the
// native transaction container. Unknown/native subclasses fail closed. No
// input iterator, constructor, species, toJSON, codec or property getter runs.
function transactionBytes(value) {
  if (!value || types.isProxy(value) || !types.isUint8Array(value)) return deny();
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Buffer.prototype && prototype !== Uint8Array.prototype) return deny();
  const buffer = Reflect.apply(backingBuffer, value, []);
  if (!types.isArrayBuffer(buffer) || types.isSharedArrayBuffer(buffer)
    || (resizable && Reflect.apply(resizable, buffer, []))) return deny();
  const length = Reflect.apply(byteLength, value, []);
  if (!Number.isInteger(length) || length < 1 || length > 65536 || Reflect.ownKeys(value).length !== length) return deny();
  const bytes = [];
  for (let i = 0; i < length; i++) {
    const d = Object.getOwnPropertyDescriptor(value, String(i));
    if (!d?.enumerable || !Object.hasOwn(d, 'value') || d.value !== Reflect.apply(at, value, [i])) return deny();
    bytes.push(d.value);
  }
  return [prototype === Buffer.prototype ? 'buffer' : 'uint8', Buffer.from(bytes).toString('hex')];
}

// Clone own data descriptors into private containers before validating grammar.
// Tagged projections preserve member presence/order, number/string and -0.
// Only the digest and fixed path/count projection escape this function.
function snapshot(input, request) {
  let nodes = 0, strings = 0; const stack = new Set();
  function clone(value, depth, transaction = false) {
    if (++nodes > 8192 || depth > 32) return deny();
    if (transaction) {const bytes = transactionBytes(value); return {value: bytes, tag: ['transaction', ...bytes]};}
    if (value === null) return {value, tag: ['null']};
    if (typeof value === 'string') {
      strings += value.length;
      if (value.length > 32768 || strings > 524288) return deny();
      return {value, tag: ['string', value]};
    }
    if (typeof value === 'boolean') return {value, tag: ['boolean', value]};
    if (typeof value === 'number') {
      if (!Number.isFinite(value)) return deny();
      return {value, tag: ['number', Object.is(value, -0) ? '-0' : value]};
    }
    if (!value || typeof value !== 'object' || types.isProxy(value) || stack.has(value)) return deny();
    stack.add(value);
    try {
      const prototype = Object.getPrototypeOf(value), keys = Reflect.ownKeys(value);
      if (keys.length > 8192 || keys.some(key => typeof key !== 'string')) return deny();
      if (Array.isArray(value)) {
        const length = Object.getOwnPropertyDescriptor(value, 'length')?.value;
        if (prototype !== Array.prototype || !Number.isInteger(length) || length > 8192 || keys.length !== length + 1) return deny();
        const copy = [], tags = [];
        for (let i = 0; i < length; i++) {
          const d = Object.getOwnPropertyDescriptor(value, String(i));
          if (!d?.enumerable || !Object.hasOwn(d, 'value')) return deny();
          const row = clone(d.value, depth + 1); copy.push(row.value); tags.push(row.tag);
        }
        return {value: copy, tag: ['array', tags]};
      }
      if (prototype !== Object.prototype && prototype !== null) return deny();
      const copy = Object.create(null), tags = [];
      for (const key of keys) {
        strings += key.length;
        if (key.length > 1024 || strings > 524288) return deny();
        const d = Object.getOwnPropertyDescriptor(value, key);
        if (!d?.enumerable || !Object.hasOwn(d, 'value')) return deny();
        const row = clone(d.value, depth + 1, request && depth === 0 && key === 'transaction');
        copy[key] = row.value; tags.push([key, row.tag]);
      }
      return {value: copy, tag: [prototype === null ? 'null-record' : 'record', tags]};
    } finally {stack.delete(value);}
  }
  const result = clone(input, 0), text = JSON.stringify(result.tag);
  if (Buffer.byteLength(text) > 1048576) return deny();
  return {value: result.value, sha256: hash(text)};
}

const record = value => value && typeof value === 'object' && !Array.isArray(value) && Object.getPrototypeOf(value) === null;
function keys(value, required, optional = []) {
  if (!record(value) || required.some(key => !Object.hasOwn(value, key))
    || Object.keys(value).some(key => !required.includes(key) && !optional.includes(key))) return deny();
}
function fieldPath(value) {if (typeof value !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$/.test(value)) return deny();}
function timestamp(value) {
  keys(value, [], ['seconds', 'nanos']);
  if (Object.hasOwn(value, 'seconds') && (typeof value.seconds !== 'string' || !/^-?(?:0|[1-9][0-9]{0,11})$/.test(value.seconds)
    || BigInt(value.seconds) < -62135596800n || BigInt(value.seconds) > 253402300799n)) return deny();
  if (Object.hasOwn(value, 'nanos') && (!Number.isInteger(value.nanos) || value.nanos < 0 || value.nanos > 999999999)) return deny();
}
function fields(value) {
  if (!record(value)) return deny();
  for (const [key, item] of Object.entries(value)) {if (!key.length || key.length > 1024) return deny(); protoValue(item);}
}
function protoValue(value) {
  keys(value, [], ['stringValue', 'booleanValue', 'integerValue', 'doubleValue', 'nullValue', 'mapValue', 'arrayValue', 'timestampValue']);
  const entries = Object.entries(value); if (entries.length !== 1) return deny();
  const [key, data] = entries[0];
  if (key === 'stringValue') {if (typeof data !== 'string') return deny();}
  else if (key === 'booleanValue') {if (typeof data !== 'boolean') return deny();}
  else if (key === 'integerValue') {if (!Number.isSafeInteger(data) || Object.is(data, -0)) return deny();}
  else if (key === 'doubleValue') {if (typeof data !== 'number' || !Number.isFinite(data)) return deny();}
  else if (key === 'nullValue') {if (data !== 'NULL_VALUE') return deny();}
  else if (key === 'timestampValue') timestamp(data);
  else if (key === 'mapValue') {keys(data, [], ['fields']); if (Object.hasOwn(data, 'fields')) fields(data.fields);}
  else if (key === 'arrayValue') {keys(data, [], ['values']); if (Object.hasOwn(data, 'values')) {if (!Array.isArray(data.values)) return deny(); for (const item of data.values) protoValue(item);}}
}

export function captureDocumentCommitRequest(input) {
  const {value, sha256} = snapshot(input, true);
  keys(value, ['database', 'writes'], ['transaction']);
  if (value.database !== DATABASE || !Array.isArray(value.writes) || value.writes.length > 3) return deny();
  const paths = [];
  for (const write of value.writes) {
    keys(write, ['update'], ['updateMask', 'updateTransforms', 'currentDocument']);
    keys(write.update, ['name', 'fields']); fields(write.update.fields);
    const name = write.update.name, prefix = DATABASE + '/documents/';
    if (typeof name !== 'string' || !name.startsWith(prefix) || name.length > 2048) return deny();
    const path = name.slice(prefix.length);
    if (!/^[A-Za-z0-9_-]+\/[A-Za-z0-9_-]+$/.test(path) || paths.includes(path)) return deny();
    paths.push(path);
    if (Object.hasOwn(write, 'updateMask')) {
      keys(write.updateMask, [], ['fieldPaths']);
      if (Object.hasOwn(write.updateMask, 'fieldPaths')) {
        const mask = write.updateMask.fieldPaths;
        if (!Array.isArray(mask) || new Set(mask).size !== mask.length) return deny();
        for (const field of mask) fieldPath(field);
        // A mask-only deleted FIELD is valid; it never permits document delete.
      }
    }
    if (Object.hasOwn(write, 'currentDocument')) {
      keys(write.currentDocument, ['exists']);
      if (typeof write.currentDocument.exists !== 'boolean') return deny();
      // Canonical application does not supply lastUpdateTime. Transaction
      // concurrency remains bound by the ROOT transaction bytes, not invented.
    }
    if (Object.hasOwn(write, 'updateTransforms')) {
      if (!Array.isArray(write.updateTransforms)) return deny(); const seen = new Set();
      for (const transform of write.updateTransforms) {
        keys(transform, ['fieldPath', 'setToServerValue']); fieldPath(transform.fieldPath);
        if (transform.setToServerValue !== 'REQUEST_TIME' || seen.has(transform.fieldPath)) return deny();
        seen.add(transform.fieldPath);
      }
    }
  }
  return Object.freeze({sha256, paths: Object.freeze(paths), writeCount: paths.length, transaction: Object.hasOwn(value, 'transaction')});
}

export function captureDocumentCommitResponse(input) {
  // Response shape/versions/transforms are checked by the unchanged reviewed
  // witness. Unknown native value classes are refused, never coerced. This
  // digest adds association, not proof of backend provenance or ownership.
  return snapshot(input, false).sha256;
}

const once = (source, from, to) => {if (source.split(from).length !== 2) return deny(); return source.replace(from, () => to);};
export function buildDocumentFlowWitnessSource(read) {
  const base = buildUploadFlowWitnessSource(read); let source = base.source;
  source = once(source, "'RPC','RESPONSE'", "'REQUEST_CAPTURE','JOURNAL_BEFORE','JOURNAL_AFTER','STABILITY','RESPONSE_CAPTURE','RPC','RESPONSE'");
  source = once(source, 'function installUnderlyingUploadCommitWitness(db,{allowed,fromProto}){',
    `function installUnderlyingUploadCommitWitness(db,{allowed,fromProto,journal}){
  const port=name=>{const d=Object.getOwnPropertyDescriptor(journal??{},name);if(!d||!Object.hasOwn(d,'value')||typeof d.value!=='function')throw Error('P6_DOCUMENT_WITNESS_PORT_DENIED');return (...args)=>Reflect.apply(d.value,journal,args);};
  const before=port('before'),after=port('after'); let unsafe=false;
  const safe=condition=>{if(!condition){unsafe=true;throw Error('P6_DOCUMENT_WITNESS_DENIED');}};`);
  source = once(source, 'const writes=describe(args[1],point);', "point('REQUEST_CAPTURE');const capturedRequest=captureDocumentCommitRequest(args[1]);safe(!unsafe&&responses.length===0);const writes=describe(args[1],point);");
  source = once(source, "if(!active||args[0]!=='commit'){assert.equal(this,db);return Reflect.apply(original,this,args);}",
    "if(args[0]!=='commit'){safe(!unsafe&&this===db);return Reflect.apply(original,this,args);}safe(active&&!unsafe);");
  source = once(source, "point('RPC');sent=true;", `let journalToken=null;
      point('JOURNAL_BEFORE');if(writes.length)journalToken=documentCommitJournalReturn(before({kind:'JOURNEY_WRITE',paths:[...capturedRequest.paths],requestSha256:capturedRequest.sha256}),'before');
      point('STABILITY');
      safe(!unsafe&&active&&pending===1&&captureDocumentCommitRequest(args[1]).sha256===capturedRequest.sha256);
      point('RPC');sent=true;`);
  source = once(source, 'const results=checkPayrollCommitResponse(', "point('STABILITY');safe(!unsafe&&captureDocumentCommitRequest(args[1]).sha256===capturedRequest.sha256);point('RESPONSE_CAPTURE');const responseSha256=captureDocumentCommitResponse(response);\n      const results=checkPayrollCommitResponse(");
  source = once(source, "if(writes.length===0){point('CAPTURE');", "if(writes.length===0){safe(!unsafe&&active&&captureDocumentCommitRequest(args[1]).sha256===capturedRequest.sha256&&captureDocumentCommitResponse(response)===responseSha256);point('CAPTURE');");
  source = once(source, "})};point('CAPTURE');responses.push(receipt);", `})};
      point('STABILITY');safe(!unsafe&&active&&captureDocumentCommitRequest(args[1]).sha256===capturedRequest.sha256&&captureDocumentCommitResponse(response)===responseSha256);
      point('JOURNAL_AFTER');documentCommitJournalReturn(after(journalToken,responseSha256),'after');
      point('STABILITY');
      safe(!unsafe&&active&&pending===1&&captureDocumentCommitRequest(args[1]).sha256===capturedRequest.sha256&&captureDocumentCommitResponse(response)===responseSha256);
      point('CAPTURE');responses.push(receipt);`);
  source = once(source, "}catch(error){diagnostic=", "}catch(error){unsafe=true;diagnostic=");
  source = once(source, 'begin(){assert.equal(active,false);assert.equal(pending,0);', 'begin(){safe(!unsafe&&!active&&pending===0);');
  source = once(source, 'take(){assert.ok(active);assert.equal(pending,0);assert.ok(responses.length<=1);', 'take(){safe(!unsafe&&active&&pending===0&&responses.length<=1);');
  source = once(source, 'cancel(){assert.equal(pending,0);', 'cancel(){safe(pending===0);');
  source = once(source, 'diagnostic:()=>diagnostic', 'diagnostic:()=>Object.freeze({...diagnostic,unsafe,executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})');
  source = once(source, 'export function installUploadFlowCommitWitness(db,{env,allowed,fromProto}){', 'export function installDocumentFlowCommitWitness(db,{env,allowed,fromProto,journal}){');
  source = once(source, 'return installUnderlyingUploadCommitWitness(db,{allowed,fromProto});', 'return installUnderlyingUploadCommitWitness(db,{allowed,fromProto,journal});');
  // Parse only. Capture/return guards must be bound by an eventual reviewed
  // host; model tests inject these actual local functions and fake ports only.
  new vm.Script(source.replace("import assert from 'node:assert/strict';", '').replace(/^export /gm, ''));
  return Object.freeze({source, manifest: Object.freeze({...base.manifest, sha256: hash(source),
    scope:'FULL_OBSERVED_COMMIT_DTO_MODEL_NOT_NATIVE_PROOF', transactionBytes:'EXACT_BUFFER_OR_UINT8_MODEL_ONLY_MAX_65536',
    maxRequestWrites:3, executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
}
