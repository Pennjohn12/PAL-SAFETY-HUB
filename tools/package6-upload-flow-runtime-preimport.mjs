// INACTIVE source-only bootstrap verifier. Imports ONLY builtins, never the
// candidate inventory/builders/host or SDK. A future approved executable must
// invoke it BEFORE those imports and pin this verifier itself independently.
// Hash rechecks are not an OS lock or an ESM loader/sandbox/transport guard.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
const ROOT='C:\\Users\\JVPAN\\OneDrive\\Documents\\GitHub\\PAL-SAFETY-HUB';
const INVENTORY='tools/package6-upload-flow-runtime-import-closure.mjs';
const INVENTORY_SHA='2223f1d124701f26fd8743304104fe96d87cb6de3c0d86f7faf5acb7ed215dfb';
const hash=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_UPLOAD_PREIMPORT_SOURCE_DENIED');};
const canonical=value=>path.win32.resolve(value).toLowerCase();
export function verifyUploadFlowPreimportSources(io=fs){
  // Injected IO is a TRUSTED test/host port, not a source-provenance proof.
  // No caller-supplied root, source body, pin map or import/evaluation callback.
  let busy=false,unsafe=false;
  const root=canonical(ROOT),records=new Map();
  const read=relative=>{
    if(busy||unsafe){unsafe=true;return deny();}busy=true;
    try{
      if(typeof relative!=='string'||! /^(?:tools|tests|functions-public-intake)\/[A-Za-z0-9_./-]+\.(?:mjs|js)$/.test(relative)
        ||relative.split('/').some(part=>!part||part==='.'||part==='..'))return deny();
      if(canonical(io.realpathSync(ROOT))!==root)return deny();
      let current=ROOT;const parts=relative.split('/');
      for(let index=0;index<parts.length;index++){
        current=path.win32.join(current,parts[index]);const stat=io.lstatSync(current);
        if(stat.isSymbolicLink()||canonical(io.realpathSync(current))!==canonical(current))return deny();
        if(index<parts.length-1){if(!stat.isDirectory())return deny();}
        else{
          if(!stat.isFile()||!Number.isSafeInteger(stat.size)||stat.size<1||stat.size>131072)return deny();
          const bytes=io.readFileSync(current);
          if(!Buffer.isBuffer(bytes)||bytes.length!==stat.size)return deny();
          if(unsafe)return deny();return Buffer.from(bytes);
        }
      }
      return deny();
    }catch{unsafe=true;return deny();}finally{busy=false;}
  };
  try{
    const inventory=read(INVENTORY);
    if(inventory.length!==17500||hash(inventory)!==INVENTORY_SHA)return deny();
    // Exact hash checked BEFORE parsing. No inventory import/builder invocation.
    const matches=[...inventory.toString('utf8').matchAll(/export const UPLOAD_FLOW_IMPORT_SOURCE_PINS=Object\.freeze\((\{[\s\S]*?\})\);/g)];
    // This EXACT hash-pinned object literal has one final trailing comma.
    // Remove only that fixed formatting feature, not general JavaScript syntax.
    if(matches.length!==1)return deny();const pins=JSON.parse(matches[0][1].replace(/,\r?\n\}$/,'\n}'));
    if(Object.keys(pins).length!==42)return deny();
    records.set(INVENTORY,{bytes:inventory.length,sha256:INVENTORY_SHA});
    for(const [name,expected]of Object.entries(pins)){
      if(typeof expected!=='string'||! /^[a-f0-9]{64}$/.test(expected))return deny();
      const bytes=read(name);if(hash(bytes)!==expected)return deny();
      records.set(name,{bytes:bytes.length,sha256:expected});
    }
    if(unsafe)return deny();
    return Object.freeze({
      inventorySha256:INVENTORY_SHA,verifiedSourceFiles:records.size,
      sdkImported:false,candidateImported:false,executionReady:false,nativeQualified:false,sourceLocked:false,
      // Invoke immediately before/after future import as additional observation;
      // it cannot exclude changes between checks or bind arbitrary loader reads.
      assertCurrent(){
        if(unsafe)return deny();
        try{for(const [name,expected]of records){const bytes=read(name);if(bytes.length!==expected.bytes||hash(bytes)!==expected.sha256)return deny();}
          if(unsafe)return deny();return true;
        }catch{unsafe=true;return deny();}
      }
    });
  }catch{unsafe=true;return deny();}
}
