// Source-only containment, NOT a concurrent hold/delete coordination protocol.
// Never changes or evaluates the configured retention worker.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const PIN='45acfa285a2fe88f20cc77ee53b45670d06abc47d4bbc95fddab8f823e073e91';
const deny=()=>{throw Error('P6_RETENTION_CONTAINMENT_SOURCE_DRIFT');};
export function buildRetentionContainmentCandidate(read=()=>fs.readFileSync(new URL('../functions-public-intake/sensitive-vault-retention.js',import.meta.url))){
  const bytes=read();if(!Buffer.isBuffer(bytes)||createHash('sha256').update(bytes).digest('hex')!==PIN)return deny();
  let source=bytes.toString('utf8').replaceAll('\r\n','\n');
  const begin=source.indexOf("      if (decision.action !== 'delete-object') continue;"),end=source.indexOf('      result.deleted += 1;',begin);
  if(begin<0||end<=begin||source.indexOf('      result.deleted += 1;',end+1)!==-1)return deny();
  // A second read or a Storage generation precondition cannot serialize holds
  // in Firestore with object deletion. Do not claim deletion authority until
  // every trusted hold writer and the deletion worker share a reviewed fence.
  source=source.slice(0,begin)+`      if (decision.action !== 'delete-object') continue;
      result.deferred += 1;
      // No audit claim of an allowed delete, Storage call, or deleted metadata.
      // Notifications and the unchanged policy decision are non-destructive.
      continue;`+source.slice(end+'      result.deleted += 1;'.length);
  source=source.replace('deleted: 0, held: 0, notifications: 0','deleted: 0, held: 0, notifications: 0, deferred: 0');
  if(source.includes('bucket.file(')||source.includes('transaction.update(')||source.includes("decision: 'allowed'"))return deny();
  return Object.freeze({source,baseSha256:PIN,state:'INACTIVE_DELETE_CONTAINMENT_NOT_RETENTION_ENFORCEMENT',
    blocker:'SHARED_TRUSTED_HOLD_AND_DELETE_COORDINATION_NOT_IMPLEMENTED'});
}
