import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {verifyUploadFlowPreimportSources} from '../tools/package6-upload-flow-runtime-preimport.mjs';
const ROOT='C:\\Users\\JVPAN\\OneDrive\\Documents\\GitHub\\PAL-SAFETY-HUB';
function fixture(){
  // Read current pinned LOCAL sources only; never import inventory/host/SDK.
  const inventory=fs.readFileSync(path.win32.join(ROOT,'tools/package6-upload-flow-runtime-import-closure.mjs'));
  const pins=JSON.parse(inventory.toString().match(/export const UPLOAD_FLOW_IMPORT_SOURCE_PINS=Object\.freeze\((\{[\s\S]*?\})\);/)[1].replace(/,\r?\n\}$/,'\n}'));
  const files=new Map([['tools/package6-upload-flow-runtime-import-closure.mjs',inventory],...Object.keys(pins).map(name=>[name,fs.readFileSync(path.win32.join(ROOT,name))])]);
  const relative=value=>path.win32.relative(ROOT,value).replaceAll('\\','/');
  const hooks={read:()=>{},link:()=>false,resolve:value=>value};
  const io={realpathSync:value=>hooks.resolve(value),lstatSync(value){const name=relative(value),bytes=files.get(name);return {
    isSymbolicLink:()=>hooks.link(name),isDirectory:()=>!files.has(name),isFile:()=>files.has(name),size:bytes?.length};},
    readFileSync(value){hooks.read(relative(value));return files.get(relative(value));}};
  return {files,hooks,io};
}
test('bootstrap verifies all43 exact sources before importing any candidate and rechecks current bytes',()=>{
  const f=fixture(),checked=verifyUploadFlowPreimportSources(f.io);assert.equal(checked.verifiedSourceFiles,43);
  for(const key of ['sdkImported','candidateImported','executionReady','nativeQualified','sourceLocked'])assert.equal(checked[key],false);
  assert.equal(checked.assertCurrent(),true);assert.equal(Object.isFrozen(checked),true);
});
test('inventory drift is denied before reading its proposed pin table; candidate drift remains denied',()=>{
  const f=fixture();let reads=0;f.hooks.read=()=>reads++;
  const key='tools/package6-upload-flow-runtime-import-closure.mjs';f.files.set(key,Buffer.from(f.files.get(key).toString().replace('Source inventory','Changed source')));
  assert.throws(()=>verifyUploadFlowPreimportSources(f.io),/^Error: P6_UPLOAD_PREIMPORT_SOURCE_DENIED$/);assert.equal(reads,1);
  const g=fixture();g.files.set('tools/package6-upload-flow-runtime-host.mjs',Buffer.from('changed'));
  assert.throws(()=>verifyUploadFlowPreimportSources(g.io),/PREIMPORT_SOURCE_DENIED/);
});
test('parent links redirected sources and malformed IO deny without exposing paths or port errors',()=>{
  for(const option of ['link','resolve','read']){const f=fixture();
    if(option==='link')f.hooks.link=name=>name==='tools';
    if(option==='resolve')f.hooks.resolve=value=>value.endsWith('runtime-host.mjs')?value+'private':value;
    if(option==='read')f.io.readFileSync=()=>{throw Error('PRIVATE provider location');};
    assert.throws(()=>verifyUploadFlowPreimportSources(f.io),error=>error.message==='P6_UPLOAD_PREIMPORT_SOURCE_DENIED');
  }
});
test('source read caps and exact buffer lengths deny before admission',()=>{
  const oversized=fixture();let reads=0;oversized.hooks.read=()=>reads++;
  const stat=oversized.io.lstatSync;oversized.io.lstatSync=value=>({...stat(value),size:131073});
  assert.throws(()=>verifyUploadFlowPreimportSources(oversized.io),/PREIMPORT_SOURCE_DENIED/);assert.equal(reads,0);
  for(const transform of [bytes=>bytes.toString(),bytes=>Buffer.concat([bytes,Buffer.from('x')])]){
    const f=fixture(),read=f.io.readFileSync;f.io.readFileSync=value=>transform(read(value));
    assert.throws(()=>verifyUploadFlowPreimportSources(f.io),/PREIMPORT_SOURCE_DENIED/);
  }
});
test('a post-verification change poisons future readmission even if the bytes are restored',()=>{
  const f=fixture(),checked=verifyUploadFlowPreimportSources(f.io),key='tools/package6-upload-flow-runtime-host.mjs',before=f.files.get(key);
  f.files.set(key,Buffer.from('changed'));assert.throws(()=>checked.assertCurrent(),/PREIMPORT_SOURCE_DENIED/);
  f.files.set(key,before);assert.throws(()=>checked.assertCurrent(),/PREIMPORT_SOURCE_DENIED/);
});
test('caught synchronous IO reentry cannot produce a successful current-source observation',()=>{
  const f=fixture(),checked=verifyUploadFlowPreimportSources(f.io);let called=false;
  f.hooks.read=()=>{if(!called){called=true;assert.throws(()=>checked.assertCurrent(),/PREIMPORT_SOURCE_DENIED/);}};
  assert.throws(()=>checked.assertCurrent(),/PREIMPORT_SOURCE_DENIED/);assert.throws(()=>checked.assertCurrent(),/PREIMPORT_SOURCE_DENIED/);
});
