// PURE received-text validation only. No IO, native runtime, credentials or
// default input source. Valid shape does not authenticate its claimed origin.
import {validateP6MetadataWorkerResult} from './package6-storage-metadata-supervisor.mjs';
const PREFIX='P6_STORAGE_TARGET_METADATA_R01|',SUFFIX='|DONE',CAP=32768;
const KEYS=['status','phase','primary','closure','postflight','evidence','diagnostic','processGroupAbsent','rootOwned','result','runtimeQualified','workflowAccepted','receiptState'];
const RECEIPT='REQUIRES_MATCHING_TERMINAL_NO_EVIDENCE_ERROR';
const fail=()=>{throw 0;};
function line(value){
  if(typeof value!=='string'||value.length>CAP||Buffer.byteLength(value,'utf8')>CAP)fail();
  const text=value.endsWith('\n')?value.slice(0,-1):value;
  if(!text||/[\r\n]/.test(text))fail();return text;
}
function report(json){
  const parsed=JSON.parse(json);
  // The exact parent emits JSON.stringify. Reject duplicate keys, ignored
  // whitespace, alternate numeric/escape spellings and concealed overwritten
  // fields rather than accepting JSON.parse's last-key-wins interpretation.
  if(JSON.stringify(parsed)!==json||!parsed||Object.getPrototypeOf(parsed)!==Object.prototype||
    Reflect.ownKeys(parsed).length!==KEYS.length||KEYS.some(key=>!Object.hasOwn(parsed,key)))fail();
  if(parsed.status!=='OBSERVED_METADATA_ONLY'||parsed.phase!=='POSTFLIGHT'||
    ['primary','closure','postflight','evidence'].some(key=>parsed[key]!==null)||
    parsed.processGroupAbsent!==true||parsed.rootOwned!==true||parsed.runtimeQualified!==false||
    parsed.workflowAccepted!==false||parsed.receiptState!==RECEIPT)fail();
  const diagnostic=parsed.diagnostic;
  if(!diagnostic||Object.getPrototypeOf(diagnostic)!==Object.prototype||Reflect.ownKeys(diagnostic).length!==2||
    !Object.hasOwn(diagnostic,'exitCode')||!Object.hasOwn(diagnostic,'stage')||diagnostic.exitCode!==0||diagnostic.stage!=='COMPLETE')fail();
  Object.freeze(diagnostic);
  const result=validateP6MetadataWorkerResult(Buffer.from(JSON.stringify(parsed.result),'utf8'));
  return Object.freeze(Object.fromEntries(KEYS.map(key=>[key,key==='result'?result:parsed[key]])));
}
function stable(value){
  if(Array.isArray(value))return '['+value.map(stable).join(',')+']';
  if(value&&typeof value==='object')return '{'+Object.keys(value).sort().map(key=>JSON.stringify(key)+':'+stable(value[key])).join(',')+'}';
  return JSON.stringify(value);
}
export function receiveP6StorageMetadataResult(options){
  try{
    if(!options||Object.getPrototypeOf(options)!==Object.prototype)fail();
    const keys=Reflect.ownKeys(options);
    if(!keys.includes('terminal')||keys.some(key=>key!=='terminal'&&key!=='persisted'))fail();
    const own=key=>{const d=Object.getOwnPropertyDescriptor(options,key);if(!d||!Object.hasOwn(d,'value'))fail();return d.value;};
    const terminal=line(own('terminal'));
    if(!terminal.startsWith(PREFIX)||!terminal.endsWith(SUFFIX))fail();
    const received=report(terminal.slice(PREFIX.length,-SUFFIX.length));
    const supplied=keys.includes('persisted');
    if(supplied&&stable(report(line(own('persisted'))))!==stable(received))fail();
    return Object.freeze({report:received,persistedReportMatched:supplied,
      sourceAuthenticated:false,promptVerified:false,diskReadbackVerified:false,
      runtimeQualified:false,workflowAccepted:false});
  }catch{throw Error('P6_METADATA_RECEIVER_DENIED');}
}
// A saved success alone is never sufficient. Matching supplied persisted text
// is comparison only, not proof of disk origin, fsync, process exit or prompt.
// External invocation/source pins and independent completion evidence remain
// mandatory. No retry, filesystem readback or acceptance authority is provided.
