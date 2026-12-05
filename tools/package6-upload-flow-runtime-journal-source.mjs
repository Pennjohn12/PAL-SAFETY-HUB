// SOURCE preparation only. Reads the reviewed payroll exemplar, never imports
// its SDK/emulator graph or opens a journal. Tests inject all filesystem ports.
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
const BASE='9f6c2468c82f1f14c7318decf05425cc86c94ceb1246919ed0892d1fa253792e';
const FILE='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-upload-flow-runtime-r01/OWNED_PATHS.ndjson';
const sha=value=>createHash('sha256').update(value).digest('hex');
export function buildUploadFlowJournalSource(read=()=>fs.readFileSync(new URL('../tests/security-emulator/package6-payroll-flow.emulator.test.mjs',import.meta.url))){
  const bytes=read();if(!Buffer.isBuffer(bytes)||bytes.length!==10319||sha(bytes)!==BASE)throw Error('P6_UPLOAD_JOURNAL_SOURCE_DENIED');
  const exemplar=bytes.toString('utf8').replaceAll('\r\n','\n');
  // Preserve the reviewed create-new, exact synchronous write and fsync ordering.
  for(const part of ["fs.openSync(path.join(runtimeRoot,'OWNED_PATHS.ndjson'),'wx',0o600)",
    'assert.equal(fs.writeSync(journalFd,bytes),bytes.length);fs.fsyncSync(journalFd);']){
    if(exemplar.split(part).length!==2)throw Error('P6_UPLOAD_JOURNAL_SOURCE_DENIED');
  }
  const source=`// INACTIVE: future host must independently qualify the private fresh root,
// source/tool pins and execution approval BEFORE supplying native IO ports.
const FILE=${JSON.stringify(FILE)};
export function createUploadFlowJournalWriter({file,io}){
  const fail=()=>{throw Error('P6_UPLOAD_JOURNAL_DENIED');};
  if(file!==FILE||!io||![Object.prototype,null].includes(Object.getPrototypeOf(io)))return fail();
  const ports={};for(const key of ['openSync','writeSync','fsyncSync','closeSync']){
    const d=Object.getOwnPropertyDescriptor(io,key);if(!d||!Object.hasOwn(d,'value')||typeof d.value!=='function')return fail();ports[key]=d.value;
  }
  let fd=null,busy=false,unsafe=false,closed=false,used=false,total=0,lines=0;
  const poison=()=>{unsafe=true;return fail();};
  function line(value){
    if(typeof value!=='string'||value.length>16384||!value.endsWith('\\n')||value.slice(0,-1).includes('\\n')||value.includes('\\r'))return poison();
    let row;try{row=JSON.parse(value);}catch{return poison();}
    if(!row||Array.isArray(row)||typeof row!=='object'||row.version!==1)return poison();
    if(!used?row.scope!=='P6_UPLOAD_FLOW_PLANNED_ONLY':!['PLANNED_AUDIT_WRITE','PLANNED_REWRITE','OBSERVED_REWRITE_RESPONSE',
      'PLANNED_SOURCE_CREATE','OBSERVED_SOURCE_CREATE','PLANNED_SOURCE_METADATA','OBSERVED_SOURCE_METADATA'].includes(row.kind))return poison();
    const bytes=Buffer.from(value);if(bytes.length>16384||total+bytes.length>131072||lines>=8)return poison();return bytes;
  }
  function persist(value,create){
    if(busy||unsafe||closed||(create?used:!used)||(!create&&fd===null))return poison();
    const bytes=line(value);busy=true;
    try{
      if(create){used=true;const opened=ports.openSync(FILE,'wx',0o600);if(!Number.isSafeInteger(opened)||opened<0)return poison();fd=opened;if(unsafe)return poison();}
      // No partial-write loop or retry: uncertainty poisons admission forever.
      if(ports.writeSync(fd,bytes)!==bytes.length||unsafe)return poison();
      ports.fsyncSync(fd);if(unsafe)return poison();total+=bytes.length;lines++;return true;
    }catch{return poison();}finally{busy=false;}
  }
  return Object.freeze({create:value=>persist(value,true),append:value=>persist(value,false),
    close(){if(busy)return poison();if(closed)return;closed=true;const owned=fd;fd=null;if(owned!==null)try{ports.closeSync(owned);}catch{return poison();}},
    diagnostic(){return Object.freeze({used,closed,unsafe,total,lines,executionReady:false,ownershipCredit:false,cleanupReady:false});}
  });
}
`;
  new vm.Script(source.replace(/^export /gm,''));
  return Object.freeze({source,manifest:Object.freeze({baseSha256:BASE,sha256:sha(source),file:FILE,
    maxLineBytes:16384,maxBytes:131072,maxLines:8,executionReady:false,durabilityQualified:false,cleanupReady:false})});
}
