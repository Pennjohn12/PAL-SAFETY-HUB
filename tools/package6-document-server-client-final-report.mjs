// Bounded source-only decoder. The supervisor owns the actual stdout pipe,
// native process identity and EOF observation. No stream or process is opened.
import {types} from 'node:util';
const fields=['version','type','nonce','processId','startedAtMs','state','phase','pairedReceipts','driverAttempted','driverMatched',
  'appDisposed','ipcClosed','networkRestored','closureFailures','nativeQualified','executionReady','ownershipCredit','cleanupReady',
  'transportShutdownProven','processShutdownProven'];
const phases=['NETWORK_INSTALL','SOURCE_PREFLIGHT','IPC_INSTALL','WORKER','COMPLETION'];
const failures=['IPC_CLOSE','NETWORK_CLOSE','PROCESS_ASSOCIATION'];
const falseFlags=['nativeQualified','executionReady','ownershipCredit','cleanupReady','transportShutdownProven','processShutdownProven'];
const lengthGetter=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),'byteLength').get;
const utf8=new TextDecoder('utf-8',{fatal:true});
const denied=()=>Error('P6_DOCUMENT_CLIENT_FINAL_REPORT_DENIED');
export function createDocumentServerClientFinalDecoder({nonce,processId,startedAtMs}){
  if(!/^[a-f0-9]{32}$/.test(nonce)||!Number.isSafeInteger(processId)||processId<1||processId>4294967295||
    !Number.isSafeInteger(startedAtMs)||startedAtMs<0||startedAtMs>8640000000000000-600000)throw denied();
  let used=false,unsafe=false,bytes=0,newline=false;const chunks=[];
  function fail(){unsafe=true;throw denied();}
  function push(chunk){
    if(used||unsafe||types.isProxy(chunk)||!Buffer.isBuffer(chunk)||Object.getPrototypeOf(chunk)!==Buffer.prototype)return fail();
    const length=Reflect.apply(lengthGetter,chunk,[]);
    if(length===0)return;
    if(newline||bytes+length>2048)return fail();
    // Buffer's indexed bytes are copied; no input getter, toString or iterator runs.
    const copy=Buffer.alloc(length);
    for(let i=0;i<length;i++){
      const value=Object.getOwnPropertyDescriptor(chunk,String(i));
      if(!value||!Object.hasOwn(value,'value')||!Number.isInteger(value.value)||value.value<0||value.value>255)return fail();
      copy[i]=value.value;
      if(value.value===10){if(i!==length-1)return fail();newline=true;}
    }
    chunks.push(copy);bytes+=length;
  }
  function finish(){
    if(used||unsafe)return fail();used=true;
    if(!newline||bytes===0)return fail();
    let text,row;
    try{text=utf8.decode(Buffer.concat(chunks));row=JSON.parse(text);}catch{return fail();}
    if(!row||typeof row!=='object'||Array.isArray(row)||Object.getPrototypeOf(row)!==Object.prototype||
      Object.keys(row).length!==fields.length||fields.some(name=>!Object.hasOwn(row,name))||JSON.stringify(row)+'\n'!==text)return fail();
    if(row.version!==1||row.type!=='P6_DOCUMENT_CLIENT_FINAL'||row.nonce!==nonce||row.processId!==processId||row.startedAtMs!==startedAtMs||
      falseFlags.some(name=>row[name]!==false)||!['COMPLETED_SOURCE_CONTRACT','FAILED'].includes(row.state)||
      row.phase!==null&&!phases.includes(row.phase)||!Array.isArray(row.closureFailures)||row.closureFailures.length>3||
      new Set(row.closureFailures).size!==row.closureFailures.length||row.closureFailures.some(name=>!failures.includes(name))||
      ['appDisposed','ipcClosed','networkRestored'].some(name=>typeof row[name]!=='boolean'))return fail();
    const full=row.pairedReceipts===8&&row.driverAttempted===8&&row.driverMatched===8&&row.appDisposed===true;
    const empty=row.pairedReceipts===0&&row.driverAttempted===0&&row.driverMatched===0&&row.appDisposed===false;
    if(!full&&!empty)return fail();
    const complete=row.state==='COMPLETED_SOURCE_CONTRACT';
    if(complete&&(!full||row.phase!==null||row.closureFailures.length||!row.ipcClosed||!row.networkRestored))return fail();
    if(!complete&&row.phase===null&&!row.closureFailures.length)return fail();
    if(row.closureFailures.includes('IPC_CLOSE')&&row.ipcClosed||row.closureFailures.includes('NETWORK_CLOSE')&&row.networkRestored)return fail();
    // Deliberately omit raw stdout, nonce, PID and arbitrary diagnostic messages
    // from the public projection. Matching an expected PID is not process proof.
    return Object.freeze({scope:'CLIENT_FINAL_SOURCE_CONTRACT_ONLY',sourceContractComplete:complete,
      matchedCases:row.driverMatched,appDisposed:row.appDisposed,ipcClosed:row.ipcClosed,networkRestored:row.networkRestored,
      failurePhase:complete?null:row.phase,closureFailures:Object.freeze([...row.closureFailures]),
      nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
      transportShutdownProven:false,processShutdownProven:false});
  }
  return Object.freeze({push,finish,diagnostic:()=>Object.freeze({bytes,newline,used,unsafe,
    nativeQualified:false,ownershipCredit:false,processShutdownProven:false})});
}
