// Outer qualification pin scan only. No SDK loading or runtime guard replacement.
// Caller supplies captured asynchronous filesystem ports and awaits completion
// before any admitted action. Each pin retains its own complete metadata walk.
import path from 'node:path';
import {createHash} from 'node:crypto';
import {types} from 'node:util';
const denied=()=>Error('P6_INTAKE_ASYNC_SOURCE_DENIED');
function own(value,key){
  if(!value||types.isProxy(value))throw denied();
  const d=Object.getOwnPropertyDescriptor(value,key);
  if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;
}
export async function verifyIntakeSourcePins(pins,io){
  if(!Array.isArray(pins)||types.isProxy(pins)||pins.length<1||pins.length>20000)throw denied();
  const lstat=own(io,'lstat'),readFile=own(io,'readFile');
  if([lstat,readFile].some(fn=>typeof fn!=='function'||types.isProxy(fn)))throw denied();
  // Snapshot scalar input before launching workers, never invoke pin getters.
  const rows=[];
  for(let index=0;index<pins.length;index++){
    const pin=own(pins,String(index)),name=own(pin,'path'),bytes=own(pin,'bytes'),sha256=own(pin,'sha256');
    if(typeof name!=='string'||!path.isAbsolute(name)||!Number.isSafeInteger(bytes)||bytes<0||
      typeof sha256!=='string'||!/^[a-f0-9]{64}$/.test(sha256))throw denied();
    rows.push({name,bytes,sha256});
  }
  let next=0;const failures=new Array(rows.length).fill(false);
  async function verify(row){
    for(let part=path.resolve(row.name);;part=path.dirname(part)){
      const stat=await Reflect.apply(lstat,io,[part]);
      if(stat.isSymbolicLink())throw denied();
      if(path.dirname(part)===part)break;
    }
    // Preserve the separate leaf observation after the ancestor walk.
    const stat=await Reflect.apply(lstat,io,[row.name]);
    if(!stat.isFile()||stat.size!==row.bytes)throw denied();
    const data=await Reflect.apply(readFile,io,[row.name]);
    if(!Buffer.isBuffer(data)||createHash('sha256').update(data).digest('hex')!==row.sha256)throw denied();
  }
  async function worker(){
    while(next<rows.length){
      const index=next++;
      try{await verify(rows[index]);}catch{failures[index]=true;}
    }
  }
  // Workers absorb individual failures and continue the finite scan. Await all
  // workers, not a fail-fast race: no pending reads survive success or rejection.
  await Promise.all(Array.from({length:Math.min(8,rows.length)},()=>worker()));
  if(failures.some(Boolean))throw denied();
  return Object.freeze({verified:rows.length});
}
