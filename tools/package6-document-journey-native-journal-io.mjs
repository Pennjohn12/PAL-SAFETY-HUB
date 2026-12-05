// Descriptor-owned filesystem ports for the actual seed/canonical journal code.
// No IO at import/construction. Root/ACL/module provenance and execution authority
// remain duties of the outer native owner, never inferred from these paths.
import {types} from 'node:util';
import {createHash} from 'node:crypto';
const ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r01';
const denied=()=>Error('P6_JOURNEY_NATIVE_JOURNAL_IO_DENIED');
function own(v,k){if(!v||types.isProxy(v))throw denied();const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
function method(v,k){for(let p=v,n=0;p&&n++<8;p=Object.getPrototypeOf(p)){if(types.isProxy(p))throw denied();if(Object.hasOwn(p,k)){const fn=own(p,k);if(typeof fn!=='function'||types.isProxy(fn))throw denied();return()=>Reflect.apply(fn,v,[]);}}throw denied();}
export function createDocumentJourneyJournalIo(native,{kind}){
 if(!['seed','journey'].includes(kind))throw denied();
 const file=ROOT+'/'+(kind==='seed'?'OWNED_PATHS.ndjson':'OWNED_JOURNEY_PATHS.ndjson'),maxBytes=131072,maxLines=kind==='seed'?32:64;
 const names=['openSync','writeSync','fsyncSync','fstatSync','closeSync','lstatSync','readFileSync'];
 const operations=Object.freeze(Object.fromEntries(names.map(k=>{const f=own(native,k);if(typeof f!=='function'||types.isProxy(f))throw denied();return[k,f];})));
 let fd=null,opened=false,closed=false,unsafe=false,busy=false,verified=false,pending=null,total=0,lines=0,syncs=0,identity=null;const chunks=[];
 const fail=()=>{unsafe=true;throw denied();};
 function current(){if(unsafe)throw denied();for(const k of names)if(own(native,k)!==operations[k])fail();}
 function stat(value){const r={dev:own(value,'dev'),ino:own(value,'ino'),size:own(value,'size')};if(!Number.isSafeInteger(r.dev)||r.dev<0||!Number.isSafeInteger(r.ino)||r.ino<=0||!Number.isSafeInteger(r.size)||r.size<0||method(value,'isFile')()!==true||method(value,'isSymbolicLink')()!==false)fail();return r;}
 const sameIdentity=(a,b)=>a.dev===b.dev&&a.ino===b.ino;
 function enter(){if(busy||closed)fail();busy=true;current();}
 function transact(fn){let entered=false;try{if(busy||closed)fail();entered=true;enter();return fn();}catch{unsafe=true;throw denied();}finally{if(entered)busy=false;}}
 const io=Object.freeze({
  openSync(path,flags,mode){return transact(()=>{
   if(opened||path!==file||flags!=='wx'||mode!==0o600)fail();opened=true;
   const value=operations.openSync(file,'wx',0o600);if(!Number.isSafeInteger(value)||value<0)fail();fd=value;
   current();identity=stat(operations.fstatSync(fd));current();if(identity.size!==0)fail();return fd;
  });},
  writeSync(handle,bytes){return transact(()=>{
   if(!opened||fd===null||handle!==fd||pending||types.isProxy(bytes)||!Buffer.isBuffer(bytes)||Object.getPrototypeOf(bytes)!==Buffer.prototype||bytes.length<1||bytes.length>16384||Reflect.ownKeys(bytes).length!==bytes.length)fail();
   const copy=Buffer.from(bytes),text=copy.toString('utf8');
   if(!Buffer.from(text).equals(copy)||!text.endsWith('\n')||text.split('\n').length!==2||total+copy.length>maxBytes||lines>=maxLines)fail();
   const target=Buffer.from(copy),n=operations.writeSync(fd,target);current();if(n!==copy.length||!target.equals(copy))fail();
   pending=copy;return n;
  });},
  fsyncSync(handle){return transact(()=>{
   if(fd===null||handle!==fd||!pending)fail();operations.fsyncSync(fd);current();
   chunks.push(pending);total+=pending.length;pending=null;lines++;syncs++;
  });},
  closeSync(handle){
   if(busy)fail();if(closed||fd===null||handle!==fd)fail();closed=true;const captured=fd;fd=null;
   try{current();if(pending)fail();const observed=stat(operations.fstatSync(captured));current();if(!sameIdentity(identity,observed)||observed.size!==total)fail();}catch{unsafe=true;}
   try{operations.closeSync(captured);}catch{unsafe=true;}
   if(unsafe)throw denied();
  }
 });
 function verifyClosed(){let entered=false;try{
  if(busy||verified)fail();busy=true;entered=true;current();if(!opened||!closed||fd!==null||pending||!identity||lines<1||syncs!==lines)fail();verified=true;
  const before=stat(operations.lstatSync(file));current();if(!sameIdentity(identity,before)||before.size!==total)fail();
  const raw=operations.readFileSync(file);current();if(types.isProxy(raw)||!Buffer.isBuffer(raw))fail();const bytes=Buffer.from(raw);if(!bytes.equals(Buffer.concat(chunks)))fail();
  const after=stat(operations.lstatSync(file));current();if(!sameIdentity(identity,after)||after.size!==total)fail();
  return Object.freeze({kind,lines,bytes:total,sha256:createHash('sha256').update(bytes).digest('hex'),closed:true,exactReadback:true,nativeQualified:false,durabilityQualified:false,executionReady:false,cleanupReady:false});
 }catch{unsafe=true;throw denied();}finally{if(entered)busy=false;}}
 // Failed open/write/fsync leaves only a captured descriptor eligible for this
 // close. Never guess a descriptor or retry a partial write/fsync.
 function close(){
  if(busy)fail();
  if(fd!==null)return io.closeSync(fd);
  // Closing before acquisition is terminal too. Never allow a late open after
  // the outer owner has finished, including an attempted close inside openSync.
  closed=true;if(unsafe)throw denied();
 }
 return Object.freeze({io,close,verifyClosed,diagnostic:()=>Object.freeze({kind,opened,closed,unsafe,busy,verified,pending:!!pending,lines,syncs,bytes:total,nativeQualified:false,executionReady:false,cleanupReady:false})});
}
