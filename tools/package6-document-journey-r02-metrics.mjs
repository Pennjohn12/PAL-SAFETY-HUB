// Bounded attribution only. Never caches verification or changes IO results.
// emit must use the owner's separate fixed-root writer, not these IO wrappers.
const phases=new Set(['START','LOADER_INSTALL','LOADER_COLLECT','PROVIDERS_PREPARE','CLIENT_CONSTRUCT','RUNTIME_PREPARE','ACTOR_PREPARE','ACTOR_SEED','CANONICAL_PREPARE','READY','FLOW_START','UNAUTHENTICATED_STATUS','EMPLOYEE_STATUS','OFFICE_APPROVAL_QUEUE','ISSUE','FINALIZE','FINALIZE_REPLAY','QUARANTINE_STATUS','SCAN','CLEAN_STATUS','APPROVAL_REQUEST','PENDING_QUEUE','APPROVE','EMPTY_QUEUE','APPROVED_STATUS','DOWNLOAD','VALIDATING','VALIDATED','CLOSING','CLOSED','FAILED']);
export function createDocumentJourneyR02Metrics({native,nowNs,phase,emit}){
 const names=['readFileSync','lstatSync','realpathSync'],methods=Object.fromEntries(names.map(k=>[k,Object.getOwnPropertyDescriptor(native,k)?.value]));
 if([...Object.values(methods),nowNs,phase,emit].some(f=>typeof f!=='function'))throw Error('P6_JOURNEY_METRICS_PORT');
 const totals=new Map();let calls=0,rows=0,bytes=0,truncated=false,reportingFailed=false,emissionFailed=false,last=null,closed=false,origin,phaseStart;
 const allowances={phase:{rows:0,bytes:0,maxRows:63,maxBytes:114688},periodic:{rows:0,bytes:0,maxRows:64,maxBytes:131072},final:{rows:0,bytes:0,maxRows:1,maxBytes:16384}};
 function clock(){const n=nowNs();if(typeof n!=='bigint'||n<0n)throw Error('CLOCK');return n;}
 try{origin=clock();phaseStart=origin;}catch{reportingFailed=true;}
 function snapshot(kind,next=null){const stamp=clock(),selected=kind==='final'?[...totals]:last&&totals.has(last)?[[last,totals.get(last)]]:[];return {version:1,kind:kind==='final'?'FINAL':kind==='phase'?'PHASE':'SOURCE_IO',calls,truncated,reportingFailed,activePhase:last,nextPhase:next,
  wallElapsedNs:origin===undefined?null:String(stamp-origin),phaseWallElapsedNs:phaseStart===undefined?null:String(stamp-phaseStart),
  phases:selected.map(([name,v])=>({name,...v,sourceIoElapsedNs:String(v.sourceIoElapsedNs)}))};}
 function flush(kind='periodic',next=null){if(closed||emissionFailed)return;const a=allowances[kind];if(!a||a.rows>=a.maxRows){truncated=true;return;}
  try{const text=JSON.stringify(snapshot(kind,next))+'\n',size=Buffer.byteLength(text);if(a.bytes+size>a.maxBytes){truncated=true;return;}a.rows++;a.bytes+=size;rows++;bytes+=size;emit(text);}catch{reportingFailed=true;emissionFailed=true;}
 }
 const io=Object.freeze(Object.fromEntries(names.map(name=>[name,function(...args){
  // Required source operation still runs exactly once even if attribution fails.
  let current='FAILED',start;
  try{current=phase();if(!phases.has(current))throw Error('PHASE');if(current!==last){flush('phase',current);last=current;phaseStart=clock();}start=clock();}catch{reportingFailed=true;}
  let value,threw=true;try{if(Object.getOwnPropertyDescriptor(native,name)?.value!==methods[name])throw Error('P6_JOURNEY_METRICS_NATIVE_DRIFT');value=Reflect.apply(methods[name],native,args);threw=false;return value;}
  finally{try{const end=clock(),row=totals.get(current)??{readFileSync:0,lstatSync:0,realpathSync:0,readBytes:0,errors:0,sourceIoElapsedNs:0n};if(!phases.has(current))current='FAILED';
    row[name]++;row.errors+=Number(threw);if(name==='readFileSync'&&Buffer.isBuffer(value))row.readBytes+=value.length;if(start!==undefined&&end>=start)row.sourceIoElapsedNs+=end-start;
    totals.set(current,row);calls++;if(calls%1000===0)flush();}catch{reportingFailed=true;}}
 }])));
 return Object.freeze({io,flush,close(){if(closed)return;flush('final');closed=true;},diagnostic:()=>Object.freeze({calls,rows,bytes,truncated,reportingFailed,closed})});
}
