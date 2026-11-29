// Bounded SOURCE-ONLY diagnostic records. Pure injected ports; no file/process,
// clock, timer, SDK or lifecycle observer is created by importing this module.
const stages=['START','INPUTS_VERIFIED','BUNDLE_BUILT','INVENTORY_PROGRESS','INVENTORY_COMPLETE',
  'MANIFEST_PERSISTED','SUMMARY_QUEUED','SUMMARY_FLUSHED','BEFORE_EXIT','EXIT','FAILED'];
const fail=()=>{throw Error('P6_SOURCE_TRACE_DENIED');};
const integer=value=>Number.isSafeInteger(value)&&value>=0;
export function createProviderSourceTrace({now,write}={}){
  if(typeof now!=='function'||typeof write!=='function')return fail();
  const start=now();if(!integer(start))return fail();
  let previous=start,count=0,bytes=0,closed=false,lastStage=-1,failed=false;
  return Object.freeze({record(stage,details={}){
    const index=stages.indexOf(stage),stamp=now();
    if(closed||index<0||!integer(stamp)||stamp<previous||!details||Object.getPrototypeOf(details)!==Object.prototype)return fail();
    const fields=stage==='INVENTORY_PROGRESS'||stage==='INVENTORY_COMPLETE'
      ?['entries','directories','files','links','sourceBytes']
      :stage==='SUMMARY_QUEUED'||stage==='SUMMARY_FLUSHED'||stage==='BEFORE_EXIT'?['activeResources']
      :stage==='EXIT'?['code']:[];
    const keys=Reflect.ownKeys(details);
    if(keys.length!==fields.length||keys.some(key=>!fields.includes(key)))return fail();
    const safe={};for(const key of fields){const d=Object.getOwnPropertyDescriptor(details,key);
      if(!d?.enumerable||!Object.hasOwn(d,'value')||!integer(d.value))return fail();safe[key]=d.value;}
    // Progress may repeat, but cannot rewind a completed stage. Failure is
    // terminal except the subsequent normal lifecycle events, if they happen.
    if(stage==='FAILED'){if(failed)return fail();failed=true;}
    else if((failed&&!['BEFORE_EXIT','EXIT'].includes(stage))||index<lastStage)return fail();
    if(count===0&&stage!=='START')return fail();
    const line=JSON.stringify({version:1,sequence:count,stage,elapsedMs:stamp-start,...safe})+'\n';
    const length=Buffer.byteLength(line);
    if(count>=128||length>512||bytes+length>65536)return fail();
    // Advance only after durable sink acceptance; never swallow a lost record.
    write(line);count++;bytes+=length;previous=stamp;
    if(stage!=='FAILED')lastStage=index;
    if(stage==='EXIT')closed=true;
  }});
}
