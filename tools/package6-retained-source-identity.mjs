// PROPOSED qualification contract ONLY. No filesystem/SDK operations on import.
// A future explicit approval must accept this exact identity instead of using
// excluded-file cardinality as code identity. Not whole-install/resource proof.
import {createHash} from 'node:crypto';
export const RETAINED_SOURCE_IDENTITY_PIN='e65f1674749998c4ff057745a8003fbda48a4fe03a714a6b830e683182c014f8';
export const RETAINED_EXCLUDED_FILE_MAX=37;
const hash=b=>createHash('sha256').update(b).digest('hex');
const deny=reason=>{throw Object.assign(Error('P6_RETAINED_IDENTITY_DENIED'),{code:'IDENTITY_'+reason});};
function values(object,keys){
  if(!object||![Object.prototype,null].includes(Object.getPrototypeOf(object))||Reflect.ownKeys(object).length!==keys.length)deny('SHAPE');
  return keys.map(k=>{const d=Object.getOwnPropertyDescriptor(object,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))deny('SHAPE');return d.value;});
}
export function verifyRetainedSourceIdentity(document){
  const [format,root,coverage,caps,totals,files,links,manifestSha256]=values(document,['format','root','coverage','caps','totals','files','links','manifestSha256']);
  const [entries,directories,fileCount,linkCount,sourceBytes,skippedFiles,skippedDirectories]=values(totals,['entries','directories','files','links','sourceBytes','skippedFiles','skippedDirectories']);
  for(const n of [entries,directories,fileCount,linkCount,skippedFiles,skippedDirectories])if(!Number.isSafeInteger(n)||n<0||n>100000)deny('SHAPE');
  // Bound the exception to the already-observed r02 maximum, not the general
  // traversal cap. New excluded growth above37 remains a hard stop.
  if(skippedFiles>RETAINED_EXCLUDED_FILE_MAX)deny('EXCLUDED_LIMIT');
  if(!Number.isSafeInteger(sourceBytes)||sourceBytes<0||sourceBytes>134217728||entries<skippedFiles||!Array.isArray(files)||!Array.isArray(links)||files.length>16000||links.length>16000||typeof manifestSha256!=='string'||!/^[a-f0-9]{64}$/.test(manifestSha256))deny('SHAPE');
  // The complete observed inventory, INCLUDING both changing counters, still
  // has to match its recorded full digest. Never fabricate or rewrite totals.
  const body={format,root,coverage,caps,totals,files,links};
  if(hash(JSON.stringify(body))!==manifestSha256)deny('INTEGRITY');
  const projected={format,root,coverage,caps,totals:{nonSkippedEntries:entries-skippedFiles,directories,files:fileCount,links:linkCount,sourceBytes,skippedDirectories},files,links};
  const identitySha256=hash(JSON.stringify(projected));
  if(identitySha256!==RETAINED_SOURCE_IDENTITY_PIN)deny('PIN');
  return Object.freeze({identitySha256,manifestSha256,observedEntries:entries,observedSkippedFiles:skippedFiles,
    excludedFileUpperBound:RETAINED_EXCLUDED_FILE_MAX,fullInstallationQualified:false,deferredResourcesQualified:false});
}
