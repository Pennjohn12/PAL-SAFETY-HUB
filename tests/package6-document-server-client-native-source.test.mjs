// Local source reads only. No SDK import, native loader installation or process.
import test from 'node:test';
import assert from 'node:assert/strict';
import {prepareDocumentServerClientNativeSource,assertDocumentClientDefaultsAbsent} from '../tools/package6-document-server-client-native-source.mjs';
test('retained server entries and exact client closure reuse existing source admission without SDK evaluation',()=>{
  const prepared=prepareDocumentServerClientNativeSource(),m=prepared.manifest;
  assert.equal(m.clientClosure.length,10);assert.equal(m.serverEntries.length,6);assert.equal(m.processSplitRequired,true);
  assert.equal(m.nativeQualified,false);assert.equal(m.executionReady,false);assert.equal(m.loadedGraphProven,false);
  const entry=m.clientClosure.find(row=>row.role==='functions');prepared.admitClient(entry.url);
  assert.throws(()=>prepared.admitClient(entry.url.replace('/functions/','/auth/')),/NATIVE_SOURCE_DENIED/);
  assert.throws(()=>prepared.admitClient('node:fs'),/NATIVE_SOURCE_DENIED/);
  assert.throws(()=>prepared.admitClient('https://example.invalid/'),/NATIVE_SOURCE_DENIED/);
  assert.ok(Object.isFrozen(m.clientClosure));
});
test('automatic defaults and browser globals deny without consulting a getter',()=>{
  assert.equal(assertDocumentClientDefaultsAbsent({global:{},env:{}}),true);let called=0;
  for(const [where,key]of [['global','__FIREBASE_DEFAULTS__'],['global','self'],['global','document'],['global','indexedDB'],['env','FIREBASE_CONFIG'],['env','FIREBASE_AUTH_EMULATOR_HOST']]){
    const input={global:{},env:{}};Object.defineProperty(input[where],key,{get(){called++;return {};}});
    assert.throws(()=>assertDocumentClientDefaultsAbsent(input),/NATIVE_SOURCE_DENIED/);
    Object.defineProperty(input,'extra',{value:0});
  }
  assert.equal(called,0);
  assert.throws(()=>assertDocumentClientDefaultsAbsent({global:{__FIREBASE_DEFAULTS__:{}},env:{}}),/NATIVE_SOURCE_DENIED/);
  assert.throws(()=>assertDocumentClientDefaultsAbsent({global:{self:{__FIREBASE_DEFAULTS__:{}}},env:{}}),/NATIVE_SOURCE_DENIED/);
  assert.throws(()=>assertDocumentClientDefaultsAbsent({global:Object.create({__FIREBASE_DEFAULTS__:{}}),env:{}}),/NATIVE_SOURCE_DENIED/);
  assert.throws(()=>assertDocumentClientDefaultsAbsent({global:new Proxy({},{getPrototypeOf(){called++;return null;}}),env:{}}),/NATIVE_SOURCE_DENIED/);
  assert.equal(called,0);
});
