// Source-only extension of the qualified intake transport guard. The protected
// journey needs native runQuery streams; the intake-only guard rejects them.
// Its retry, stream association, terminal failure and closure rules are retained.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const sha=value=>createHash('sha256').update(value).digest('hex');
const PIN='b70c22840fbc7ca0e63bbcac136a26fdffd1fe9915a7352e40eda093d0a97e9f';
const queryFile='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/reference/query-util.js';
const QUERY='9069ed6501e36e76702dbf23dec065e607f3e2199e74e88576935aaca972b284';
const deny=()=>{throw Error('P6_DOCUMENT_LOCK_TRANSPORT_SOURCE_DENIED');};
function once(source,a,b){if(source.split(a).length!==2)deny();return source.replace(a,()=>b);}
export function buildDocumentLockTransportSource(read=()=>fs.readFileSync(new URL('./package6-document-intake-runtime-transport.mjs',import.meta.url)),readQuery=()=>fs.readFileSync(queryFile)){
  const bytes=read(),query=readQuery();
  if(!Buffer.isBuffer(bytes)||sha(bytes)!==PIN||!Buffer.isBuffer(query)||query.length!==14529||sha(query)!==QUERY)deny();
  let source=bytes.toString('utf8');
  const imported="import {createDocumentServerClientIntakeFixture} from './package6-document-server-client-intake-fixture.mjs';";
  source=once(source,imported,'');
  source=once(source,'createDocumentIntakeTransportGuard','createDocumentLockTransportGuard');
  source=once(source,'const manifest=createDocumentServerClientIntakeFixture({startedAtMs}).manifest;',
    "if(!Number.isSafeInteger(startedAtMs)||startedAtMs<0||startedAtMs>8640000000000000-240000)throw denied();\n  const manifest=Object.freeze({notAfterMs:startedAtMs+240000});");
  source=once(source,"['commit','rollback','batchGetDocuments']","['commit','rollback','batchGetDocuments','runQuery']");
  source=once(source,'optionCalls=0,blockedRetries=0','optionCalls=0,queryCalls=0,blockedRetries=0');
  source=once(source,'if(++optionCalls>22)', 'if(++optionCalls>320)');
  source=once(source,"name!=='batchGetDocuments'||typeof operation", "!['batchGetDocuments','runQuery'].includes(name)||typeof operation");
  source=once(source,'||!read||read.retried)', '||!read||read.name!==name||read.retried)');
  source=once(source,"name!=='batchGetDocuments'||bidirectional!==false", "!['batchGetDocuments','runQuery'].includes(name)||bidirectional!==false");
  source=once(source,"if(++readCalls>18)fail('READ_CAP');tags.add(tag);const read={retried:false,provisional:null};",
    "if(++readCalls>256)fail('READ_CAP');if(name==='runQuery'&&++queryCalls>6)fail('QUERY_CAP');tags.add(tag);const read={name,retried:false,provisional:null};");
  source=once(source,'readCalls,optionCalls,blockedRetries,primary,','readCalls,optionCalls,queryCalls,blockedRetries,primary,');
  return Object.freeze({source,manifest:Object.freeze({bytes:Buffer.byteLength(source),sha256:sha(source),intakeSourceSha256:PIN,
    querySource:Object.freeze({file:queryFile,bytes:14529,sha256:QUERY}),
    canonicalOnly:true,maxReadStreams:256,maxQueryStreams:6,maxCallOptions:320,maxMs:240000,
    capBasis:'Ceilings only, not observed counts. Six canonical queries: two requester approval lookups and two queue refreshes reading two queues each. Read/call ceilings include current actor checks, transaction reads and ledger readback; they do not admit extra paths or writes.',
    restartRule:'Retained QueryUtil reuses the same request tag when restarting with a cursor. The inherited consumed-tag guard rejects it before dispatch; a transient initial error cannot invoke its operation twice.',
    executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
}
