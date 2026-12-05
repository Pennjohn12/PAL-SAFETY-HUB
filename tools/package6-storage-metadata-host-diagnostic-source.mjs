// SOURCE preparation only. A fresh exact approval is required for execution.
// Reuse the actual parent host guards, stopping before root/worker creation.
import {createHash} from 'node:crypto';
import {buildP6StorageMetadataRunSource} from './package6-storage-metadata-run-source.mjs';
import {P6_EXISTING_PRIVATE_NODE as P} from './package6-existing-private-node-check.mjs';
export function buildP6StorageMetadataHostDiagnosticSource(sources){
  const full=buildP6StorageMetadataRunSource(sources).javascript;
  const prefixEnd=full.indexOf('const root='),start=full.indexOf('  if(process.argv.length!==1)stop();'),end=full.indexOf("  phase='ROOT';",start);
  if(prefixEnd<1||start<=prefixEnd||end<=start)throw Error('P6_HOST_DIAGNOSTIC_SOURCE');
  const javascript=full.slice(0,prefixEnd)+"\nlet hostCheck='ENTRY_ARGV',status='DENIED';const stop=()=>{throw 0;};\ntry{\n"+
    full.slice(start,end)+"status='ADMITTED';hostCheck='COMPLETE';\n}catch{}\n"+
    "const report={status,check:hostCheck,workerLaunched:false,sdkExecuted:false,credentialOperations:0,metadataGets:0,remoteFilesCreated:0,runtimeQualified:false,workflowAccepted:false};\n"+
    "console.log('P6_STORAGE_METADATA_HOST_DIAG_R01|'+JSON.stringify(report)+'|DONE');if(status!=='ADMITTED')process.exitCode=1;\n";
  if(/\b(?:spawn|fetch|mkdirSync|openSync|writeSync|writeFileSync|chmodSync|unlinkSync)\s*\(/.test(javascript)||/\bimport\s*\(/g.test(javascript.replace("await import('node:fs')",'FS').replace("await import('node:crypto')",'CRYPTO')))throw Error('P6_HOST_DIAGNOSTIC_SOURCE');
  const command='(if [ -z "${BASH_VERSION-}" ]; then printf "%s\\n" P6_STORAGE_METADATA_HOST_DIAG_R01_STOP_BASH; else exec -c '+P.node+" --input-type=module -e '"+javascript.replaceAll("'","'\\''")+"'; fi)";
  const hash=b=>createHash('sha256').update(b).digest('hex');
  return Object.freeze({javascript,command,commandBytes:Buffer.byteLength(command),commandSha256:hash(command),javascriptBytes:Buffer.byteLength(javascript),javascriptSha256:hash(javascript),executionReady:false,approvalRequired:true});
}
