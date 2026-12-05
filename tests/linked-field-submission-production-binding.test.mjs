import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createRequire} from 'node:module';
import {spawnSync} from 'node:child_process';
const require=createRequire(import.meta.url);
const {createLinkedFieldTimestampProviders:create}=require('../functions/linked-field-submission-production-binding');
class Timestamp {
  constructor(seconds,nanoseconds){this._seconds=seconds;this._nanoseconds=nanoseconds;}
  get seconds(){return this._seconds;}
  get nanoseconds(){return this._nanoseconds;}
}
class FieldValue {static serverTimestamp(){return new ServerTimestamp();}}
class ServerTimestamp extends FieldValue {}

test('fixed timestamp providers preserve exact nanoseconds with captured SDK-shaped getters and sentinel factory',()=>{
  const provider=create({Timestamp,FieldValue});assert.ok(Object.isFrozen(provider));
  assert.ok(provider.serverTimestamp() instanceof ServerTimestamp);
  assert.deepEqual(provider.readTimestamp(new Timestamp(100,123456789)),{seconds:100,nanoseconds:123456789});
  assert.notDeepEqual(provider.readTimestamp(new Timestamp(100,123456789)),provider.readTimestamp(new Timestamp(100,123456790)));
  assert.ok(Object.isFrozen(provider.readTimestamp(new Timestamp(0,0))));
  assert.deepEqual(provider.readTimestamp(new Timestamp(253402300799,999999999)),{seconds:253402300799,nanoseconds:999999999});
});

test('fixed timestamp providers reject maps, subclass/shadow/getter/extra fields and invalid values without calling stored methods',()=>{
  const provider=create({Timestamp,FieldValue}),denied=value=>assert.throws(()=>provider.readTimestamp(value),/^Error: LINKED_FIELD_SUBMISSION_PROVIDER_DENIED$/);
  let calls=0;
  class Other extends Timestamp {}
  for(const value of [null,{},new Date(),{seconds:100,nanoseconds:1},new Other(100,1),new Timestamp(-1,0),
    new Timestamp(100,'1'),new Timestamp(100,1.5),new Timestamp(100,1e9),new Timestamp(NaN,0)])denied(value);
  for(const field of ['_seconds','_nanoseconds']){
    const value=new Timestamp(100,1);Object.defineProperty(value,field,{get(){calls++;return 1;}});denied(value);
  }
  for(const field of ['seconds','nanoseconds','toMillis','toJSON']){
    const value=new Timestamp(100,1);Object.defineProperty(value,field,{get(){calls++;return ()=>1;}});denied(value);
  }
  const symbol=new Timestamp(100,1);symbol[Symbol('private')]=true;denied(symbol);
  assert.equal(calls,0);
  class BadFieldValue {static serverTimestamp(){throw new Error('private token email path');}}
  assert.throws(()=>create({Timestamp,FieldValue:BadFieldValue}).serverTimestamp(),/^Error: LINKED_FIELD_SUBMISSION_PROVIDER_DENIED$/);
  class MapFieldValue {static serverTimestamp(){return {};}}
  assert.throws(()=>create({Timestamp,FieldValue:MapFieldValue}).serverTimestamp(),/LINKED_FIELD_SUBMISSION_PROVIDER_DENIED/);
});

test('exact production factory closes over fixed providers and rejects override/options accessors before adapter construction',()=>{
  const source=fs.readFileSync(new URL('../functions/linked-field-submission-production-binding.js',import.meta.url),'utf8');
  let constructions=0,captured;
  const context=vm.createContext({module:{exports:{}},require:name=>{
    if(name === './linked-field-completion-policy') return {reviewInspection:'fixed-reviewed-policy'};
    assert.equal(name,'./linked-field-submission-transaction');
    return {createLinkedFieldSubmissionTransaction:options=>{constructions++;captured=options;return Object.freeze({submit:'recording-only'});}};
  }});
  vm.runInContext(source,context,{timeout:200});
  // Create options inside its own realm so exact plain-object checks remain meaningful.
  context.Timestamp=Timestamp;context.FieldValue=FieldValue;
  vm.runInContext('options={db:{},authApi:{},Timestamp,FieldValue};',context);
  assert.equal(context.module.exports.createLinkedFieldSubmissionProductionBinding(context.options).submit,'recording-only');
  assert.equal(constructions,1);assert.equal(captured.reviewInspection,'fixed-reviewed-policy');
  assert.deepEqual(JSON.parse(JSON.stringify(captured.readTimestamp(new Timestamp(100,1)))),{seconds:100,nanoseconds:1});
  assert.ok(captured.serverTimestamp() instanceof ServerTimestamp);
  for(const code of ["({...options,readTimestamp:()=>({seconds:1,nanoseconds:0})})",'({...options,extra:true})',
    "({...options,reviewInspection:()=>({complete:true})})",
    "Object.defineProperty({...options},'authApi',{get(){throw Error('private');}})",
    '(()=>{const o={...options};delete o.Timestamp;return o;})()']){
    assert.throws(()=>context.module.exports.createLinkedFieldSubmissionProductionBinding(vm.runInContext(code,context)),/LINKED_FIELD_SUBMISSION_PROVIDER_DENIED/);
  }
  assert.equal(constructions,1);
  assert.doesNotMatch(source,/firebase-admin|initializeApp|console\.|fetch\(|toMillis\(/);
  for(const entry of ['../functions/index.js','../functions-employee-link/index.js'])assert.doesNotMatch(fs.readFileSync(new URL(entry,import.meta.url),'utf8'),/linked-field-submission-production-binding/);
});

test('retained pinned SDK timestamp types qualify offline without creating an app or database client',()=>{
  const code=String.raw`
    const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
    const {createRequire}=require('node:module');let attempted=0;
    const stop=()=>{attempted++;throw Error('NETWORK_DENIED');};
    require('node:net').Socket.prototype.connect=stop;require('node:tls').connect=stop;
    for(const name of ['node:http','node:https']){const api=require(name);api.request=stop;api.get=stop;}
    const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-script-policy-3139c79-r03/candidate';
    const req=createRequire(path.join(root,'package.json'));
    function pin(file,size,sha){const actual=fs.realpathSync(file),rel=path.relative(fs.realpathSync(root),actual);
      assert.ok(rel&&!rel.startsWith('..')&&!path.isAbsolute(rel));const bytes=fs.readFileSync(actual);
      assert.equal(bytes.length,size);assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'),sha);}
    pin(req.resolve('firebase-admin/firestore'),5903,'6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98');
    const base=path.join(root,'node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src');
    pin(path.join(base,'timestamp.js'),11990,'a35eced6e8aa077c5ffb54083b1815dd6a71b9f15ba9eb7fa5770316966e7f42');
    pin(path.join(base,'field-value.js'),32535,'d4c79f4e605ff1d7068bceb1a1756454947151bcafcd39702a8cc81b73390212');
    const {Timestamp,FieldValue}=req('firebase-admin/firestore');
    const {createLinkedFieldTimestampProviders}=require('./functions/linked-field-submission-production-binding');
    const provider=createLinkedFieldTimestampProviders({Timestamp,FieldValue});
    assert.ok(provider.serverTimestamp() instanceof FieldValue);
    assert.deepEqual(provider.readTimestamp(new Timestamp(100,123456789)),{seconds:100,nanoseconds:123456789});
    assert.notDeepEqual(provider.readTimestamp(new Timestamp(100,123456789)),provider.readTimestamp(new Timestamp(100,123456790)));
    assert.throws(()=>provider.readTimestamp({seconds:100,nanoseconds:123456789}),/LINKED_FIELD_SUBMISSION_PROVIDER_DENIED/);
    assert.equal(attempted,0);process.stdout.write('RETAINED_SDK_TIMESTAMP_TYPES_PASS');
  `;
  const env={SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR};
  const result=spawnSync(process.execPath,['-e',code],{cwd:new URL('..',import.meta.url),env,
    encoding:'utf8',timeout:20000,maxBuffer:65536,windowsHide:true});
  assert.equal(result.status,0,result.stdout+result.stderr);assert.equal(result.stderr,'');
  assert.equal(result.stdout,'RETAINED_SDK_TIMESTAMP_TYPES_PASS');
});
