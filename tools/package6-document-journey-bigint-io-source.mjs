// Exact-source IO compatibility successor only. No native filesystem operation
// on construction, no SDK loading, no directory creation or run authorization.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const pins=Object.freeze({
 'package6-document-journey-actor-io.mjs':'d48c2b021071167d8a0ad8173728cf226b139908e135beedfd744a396fcb280d',
 'package6-document-journey-native-journal-io.mjs':'d2f8f0157d89e4e39eaf4eaff88bb83d52c361183ab3c99f95fd8be65a016460'});
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r03';
const hash=v=>createHash('sha256').update(v).digest('hex');
function once(s,a,b){if(s.split(a).length!==2)throw Error('P6_BIGINT_IO_SOURCE_SHAPE');return s.replace(a,()=>b);}
export function buildDocumentJourneyBigIntIoSource(read=name=>fs.readFileSync(new URL('./'+name,import.meta.url))){
 const files={};
 for(const [name,pin]of Object.entries(pins)){
  const bytes=read(name);if(!Buffer.isBuffer(bytes)||hash(bytes)!==pin)throw Error('P6_BIGINT_IO_SOURCE_PIN');
  let s=bytes.toString('utf8'),actor=name==='package6-document-journey-actor-io.mjs';
  s=once(s,'pal-p6-document-journey-runtime-r01','pal-p6-document-journey-runtime-r03');
  const start=s.indexOf(' function stat('),end=s.indexOf('\n const same',start);if(start<0||end<=start)throw Error('P6_BIGINT_IO_SOURCE_SHAPE');
  s=s.slice(0,start)+` const statOptions=Object.freeze({bigint:true});
 function stat(value){
  const dev=own(value,'dev'),ino=own(value,'ino'),size=own(value,'size');
  // Native BigIntStats identities stay exact. Only bounded byte size becomes
  // a Number, after validation, for comparison with the existing byte counters.
  if(typeof dev!=='bigint'||dev<0n||typeof ino!=='bigint'||ino<=0n||typeof size!=='bigint'||size<0n||size>${actor?'12288':'131072'}n||method(value,'isFile')()!==true||method(value,'isSymbolicLink')()!==false)fail();
  return {dev,ino,size:Number(size)};
 }`+s.slice(end);
  const replacements=actor?[
   ['ops.fstatSync(owned)','ops.fstatSync(owned,statOptions)'],
   ['ops.lstatSync(ACTOR_JOURNAL_FILE)','ops.lstatSync(ACTOR_JOURNAL_FILE,statOptions)',2]
  ]:[
   ['operations.fstatSync(fd)','operations.fstatSync(fd,statOptions)'],
   ['operations.fstatSync(captured)','operations.fstatSync(captured,statOptions)'],
   ['operations.lstatSync(file)','operations.lstatSync(file,statOptions)',2]
  ];
  for(const [a,b,count=1]of replacements){if(s.split(a).length!==count+1)throw Error('P6_BIGINT_IO_STAT_CALLS');s=s.replaceAll(a,b);}
  files[name]=s;
 }
 return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({root,inputPins:pins,identity:'EXACT_NATIVE_BIGINT_DEV_INO',statOptions:Object.freeze({bigint:true}),
  actorMaxBytes:12288,journalMaxBytes:131072,files:Object.freeze(Object.entries(files).map(([name,s])=>Object.freeze({name,bytes:Buffer.byteLength(s),sha256:hash(s)}))),
  executionReady:false,nativeQualified:false,cleanupReady:false,ownershipCredit:false})});
}
