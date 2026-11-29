// Descriptor-owned actor journal IO. Import does not touch disk. The owner must
// separately qualify the fresh private root/ACL/native fs module and process.
import {types} from 'node:util';
import {createHash} from 'node:crypto';
export const ACTOR_JOURNAL_FILE='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r01/ACTOR_SETUP.ndjson';
const denied=()=>Error('P6_JOURNEY_ACTOR_IO_DENIED');
function own(v,k){if(!v||types.isProxy(v))throw denied();const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
function method(v,k){for(let p=v,n=0;p&&n++<8;p=Object.getPrototypeOf(p)){if(types.isProxy(p))throw denied();if(Object.hasOwn(p,k)){const fn=own(p,k);if(typeof fn!=='function'||types.isProxy(fn))throw denied();return()=>Reflect.apply(fn,v,[]);}}throw denied();}
export function createDocumentJourneyActorIo(native){
 const names=['openSync','writeSync','fsyncSync','fstatSync','closeSync','lstatSync','readFileSync'];
 const ops=Object.freeze(Object.fromEntries(names.map(k=>{const fn=own(native,k);if(typeof fn!=='function'||types.isProxy(fn))throw denied();return[k,fn];})));
 let fd=null,opened=false,closed=false,unsafe=false,busy=false,verified=false,identity=null,lines=0,total=0,syncs=0;const chunks=[];
 const fail=()=>{unsafe=true;throw denied();};
 function current(){for(const k of names)if(own(native,k)!==ops[k])fail();if(unsafe)throw denied();}
 function stat(v){const data={dev:own(v,'dev'),ino:own(v,'ino'),size:own(v,'size')};if(!Number.isSafeInteger(data.dev)||data.dev<0||!Number.isSafeInteger(data.ino)||data.ino<=0||!Number.isSafeInteger(data.size)||data.size<0||method(v,'isFile')()!==true||method(v,'isSymbolicLink')()!==false)fail();return data;}
 const same=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.size===b.size;
 function write(text,create){
  let owns=false;try{
   if(busy||closed)fail();busy=true;owns=true;current();
   if(typeof text!=='string'||!text.endsWith('\n')||text.split('\n').length!==2||Buffer.byteLength(text)>4096||lines>=3||create!==!opened)fail();
   const copy=Buffer.from(text);if(create){opened=true;const handle=ops.openSync(ACTOR_JOURNAL_FILE,'wx',0o600);if(!Number.isSafeInteger(handle)||handle<0)fail();fd=handle;current();}
   if(fd===null)fail();const target=Buffer.from(copy),count=ops.writeSync(fd,target);current();if(count!==copy.length||!target.equals(copy))fail();
   ops.fsyncSync(fd);current();chunks.push(copy);total+=copy.length;lines++;syncs++;return true;
  }catch{unsafe=true;throw denied();}finally{if(owns)busy=false;}
 }
 function close(){
  if(closed)return;if(busy)fail();closed=true;const owned=fd;fd=null;
  if(owned===null){if(unsafe)throw denied();return;}
  // Always attempt captured descriptor close despite state/port drift. Never
  // invoke replacement methods or close a descriptor obtained by guessing.
  try{current();identity=stat(ops.fstatSync(owned));if(identity.size!==total)fail();}catch{unsafe=true;}
  try{ops.closeSync(owned);}catch{unsafe=true;}
  if(unsafe)throw denied();
 }
 function verifyClosed(){
  let owns=false;try{
   if(busy||verified)fail();busy=true;owns=true;current();if(!opened||!closed||fd!==null||!identity||lines!==3||syncs!==3)fail();verified=true;
   const before=stat(ops.lstatSync(ACTOR_JOURNAL_FILE));current();if(!same(identity,before)||before.size!==total)fail();
   const raw=ops.readFileSync(ACTOR_JOURNAL_FILE);current();if(types.isProxy(raw)||!Buffer.isBuffer(raw))fail();const bytes=Buffer.from(raw);if(!bytes.equals(Buffer.concat(chunks)))fail();
   const after=stat(ops.lstatSync(ACTOR_JOURNAL_FILE));current();if(!same(identity,after))fail();
   return Object.freeze({lines,bytes:total,sha256:createHash('sha256').update(bytes).digest('hex'),closed:true,exactReadback:true,nativeQualified:false,durabilityQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
  }catch{unsafe=true;throw denied();}finally{if(owns)busy=false;}
 }
 return Object.freeze({writer:Object.freeze({create:text=>write(text,true),append:text=>write(text,false),close}),verifyClosed,
  diagnostic:()=>Object.freeze({opened,closed,unsafe,busy,verified,lines,syncs,bytes:total,nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false})});
}
