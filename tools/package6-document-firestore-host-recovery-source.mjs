// Same-scope recovery of the consumed Firestore r02 qualification. No SDK load,
// process or output-file creation occurs when this source module is imported.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {qualifyDocumentFirestoreHostBindings as qualifyOriginal} from './package6-document-flow-runtime-firestore-qualification-source.mjs';
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_FIRESTORE_RECOVERY_SOURCE_DENIED');};
const read=name=>fs.readFileSync(new URL('./'+name,import.meta.url));
const priorPins=Object.freeze({
  'package6-document-firestore-host-r02-check.mjs':[18119,'1708fa27411cdc8c4f508e6471a13c6fd81230c211314ace1fbf2e3e3e04a0b8'],
  'package6-document-firestore-host-r02-proof.ps1':[7996,'c3833953772cac64c5d7ddb353d1c71a61bd8019b664d735a9dfbd2b8681907f'],
  'package6-document-firestore-host-r02-run.ps1':[22764,'0a145e46d5f89d96136f1b2cab5ae73aa899e2dc28e24bb73a457111f7742dbc']
});
const own=(value,key)=>{if(!value||types.isProxy(value))return deny();const d=Object.getOwnPropertyDescriptor(value,key);if(!d||!Object.hasOwn(d,'value'))return deny();return d.value;};
const once=(text,before,after)=>{if(text.split(before).length!==2)return deny();return text.replace(before,()=>after);};
const stackDescriptor=Object.getOwnPropertyDescriptor(Error(),'stack');
const prepareDescriptor=Object.getOwnPropertyDescriptor(Error,'prepareStackTrace');
const sameDescriptor=(a,b)=>a===b||!!a&&!!b&&['value','get','set','writable','enumerable','configurable'].every(key=>Object.hasOwn(a,key)===Object.hasOwn(b,key)&&a[key]===b[key]);

// Never emit the error stack, message, credential, arbitrary property, or path.
// A fixed source file's bounded line number locates the failed existing guard.
export function hostFailureLine(error){
  if(!error||types.isProxy(error)||Object.getPrototypeOf(error)!==Error.prototype)return 0;
  const descriptor=Object.getOwnPropertyDescriptor(error,'stack');
  if(!descriptor||!sameDescriptor(Object.getOwnPropertyDescriptor(Error,'prepareStackTrace'),prepareDescriptor))return 0;
  // Node22 uses one native getter/setter pair rather than a data property.
  // Never invoke an arbitrary replacement getter or changed stack formatter.
  let stack;
  if(Object.hasOwn(descriptor,'value'))stack=descriptor.value;
  else if(typeof stackDescriptor.get==='function'&&sameDescriptor(descriptor,stackDescriptor))stack=Reflect.apply(stackDescriptor.get,error,[]);
  else return 0;
  if(typeof stack!=='string'||stack.length>16384)return 0;
  const found=stack.match(/at prepareDocumentFlowFirestoreHost \(file:\/\/\/C:\/Users\/JVPAN\/OneDrive\/Documents\/GitHub\/PAL-SAFETY-HUB\/tools\/package6-document-flow-runtime-firestore-host-source\.mjs:([0-9]{1,3}):[0-9]+\)/);
  const line=found?Number(found[1]):0;
  return Number.isInteger(line)&&line>0&&line<=240?line:0;
}

export async function qualifyDocumentFirestoreHostBindings({loader,credential}){
  let hostLine=0;
  const wrapped={};
  for(const key of ['install','collect','assertCurrent','prepareHost','close','diagnostic']){
    const method=own(loader,key);if(typeof method!=='function'||types.isProxy(method))return deny();
    wrapped[key]=(...args)=>{
      try{return Reflect.apply(method,loader,args);}
      catch(error){if(key==='prepareHost')hostLine=hostFailureLine(error);throw error;}
    };
  }
  try{return await qualifyOriginal({loader:Object.freeze(wrapped),credential});}
  catch(error){
    const message=own(error,'message');
    if(!/^P6_FIRESTORE_HOST_PRIMARY_(SCOPE|INSTALL|EXPORTS|CLIENT|HOST|POSTFLIGHT|NONE)\|CLOSURE_(PASS|FAILED)$/.test(message))throw error;
    if(hostLine){
      const safe=Error(message+'|HOST_SOURCE_LINE_'+hostLine);
      const code=Object.getOwnPropertyDescriptor(error,'code');
      if(code&&Object.hasOwn(code,'value')&&['LOAD_ALIAS_DRIFT','LOAD_RESOLUTION','LOAD_UNPINNED_FILE','LOAD_CONTENT_DRIFT','LOAD_GUARD_DENIAL'].includes(code.value))safe.code=code.value;
      throw safe;
    }
    throw error;
  }
}

export function buildDocumentFirestoreRecoverySource(reader=read){
  const inputs={};
  for(const [name,[size,pin]]of Object.entries(priorPins)){
    const bytes=reader(name);if(!Buffer.isBuffer(bytes)||bytes.length!==size||sha(bytes)!==pin)return deny();inputs[name]=bytes.toString('utf8');
  }
  const ownName='package6-document-firestore-host-recovery-source.mjs',ownBytes=reader(ownName);
  if(!Buffer.isBuffer(ownBytes)||ownBytes.length>16384)return deny();
  const hostBytes=reader('package6-document-flow-runtime-firestore-host-source.mjs');
  if(!Buffer.isBuffer(hostBytes)||hostBytes.length!==16208||sha(hostBytes)!=='6fdd621c5a08c4097b65e6aced63b45bea0d73822ce99c3224725da7824fcf3e')return deny();
  let child=inputs['package6-document-firestore-host-r02-check.mjs'].replaceAll('pal-p6-document-firestore-host-r02','pal-p6-document-firestore-host-r04');
  child=once(child,"import {qualifyDocumentFirestoreHostBindings} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-document-flow-runtime-firestore-qualification-source.mjs';",
    "import {qualifyDocumentFirestoreHostBindings} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/"+ownName+"';");
  child=once(child,'\\|CLOSURE_(PASS|FAILED)$/.test(d.value)','\\|CLOSURE_(PASS|FAILED)(\\|HOST_SOURCE_LINE_([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-3][0-9]|240))?$/.test(d.value)');
  const proof=inputs['package6-document-firestore-host-r02-proof.ps1'].replaceAll('pal-p6-document-firestore-host-r02','pal-p6-document-firestore-host-r04');
  let runner=inputs['package6-document-firestore-host-r02-run.ps1'].replaceAll('package6-document-firestore-host-r02','package6-document-firestore-host-r04').replaceAll('pal-p6-document-firestore-host-r02','pal-p6-document-firestore-host-r04');
  runner=once(runner,"16135 '680533508b7d6e8005830c5510e9b240691e88e1aa218fd0060e694f2bfd6331'",hostBytes.length+" '"+sha(hostBytes)+"'");
  runner=once(runner,"18119 '1708fa27411cdc8c4f508e6471a13c6fd81230c211314ace1fbf2e3e3e04a0b8'",Buffer.byteLength(child)+" '"+sha(child)+"'");
  runner=runner.replaceAll("7996 'c3833953772cac64c5d7ddb353d1c71a61bd8019b664d735a9dfbd2b8681907f'",Buffer.byteLength(proof)+" '"+sha(proof)+"'");
  runner=once(runner,'  function Require-ReviewSources {\n','  function Require-ReviewSources {\n'+"    Require-OwnedFile (Join-Path $repo 'tools\\"+ownName+"') "+ownBytes.length+" '"+sha(ownBytes)+"'\n");
  return Object.freeze({child,proof,runner,root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r04',
    manifest:Object.freeze(Object.fromEntries(Object.entries({child,proof,runner}).map(([key,value])=>[key,{bytes:Buffer.byteLength(value),sha256:sha(value)}])))});
}
