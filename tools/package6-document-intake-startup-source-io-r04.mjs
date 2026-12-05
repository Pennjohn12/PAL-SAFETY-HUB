// Read-only source metadata adapter. Keep every existing source/alias validation
// boundary and exact hash; use Node's native canonical-path primitive rather
// than repeatedly traversing the same Windows ancestors in JavaScript.
// No caching, SDK evaluation, writes, process, socket or permission changes.
import fs from 'node:fs';
import {types} from 'node:util';
import {createHash} from 'node:crypto';
import {inspectAliasRows,RETAINED_ALIAS_RECEIPT,RETAINED_ALIAS_SHA256,RETAINED_ALIAS_ROOT} from './package6-document-intake-dependency-aliases.mjs';
const deny=()=>{throw Error('P6_INTAKE_SOURCE_IO_DENIED');};
const data=(v,k)=>{if(!v||types.isProxy(v))deny();const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))deny();return d.value;};
export function createIntakeNativeSourceIo(native){
 const readFileSync=data(native,'readFileSync'),lstatSync=data(native,'lstatSync'),realpathSync=data(data(native,'realpathSync'),'native');
 if([readFileSync,lstatSync,realpathSync].some(f=>typeof f!=='function'||types.isProxy(f)))deny();
 return Object.freeze({readFileSync,lstatSync,realpathSync});
}
export const intakeSourceIo=createIntakeNativeSourceIo(fs);
export function verifyStartupAliases(){
 const b=intakeSourceIo.readFileSync(RETAINED_ALIAS_RECEIPT);
 if(createHash('sha256').update(b).digest('hex')!==RETAINED_ALIAS_SHA256)deny();
 const r=JSON.parse(b);if(r.root!==RETAINED_ALIAS_ROOT||r.links.length!==754)deny();
 const rows=inspectAliasRows(RETAINED_ALIAS_ROOT,r.links,intakeSourceIo);
 if(rows.some(row=>!row.present||!row.valid))deny();
 return Object.freeze({count:rows.length,receiptSha256:RETAINED_ALIAS_SHA256,root:RETAINED_ALIAS_ROOT,verified:true,sdkLoaded:false});
}
