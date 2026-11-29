// Inactive adaptation of the existing operation controller and journal writer.
// No SDK, native ports, file creation, listeners, cleanup or permission on import.
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildUploadFlowJournalSource} from './package6-upload-flow-runtime-journal-source.mjs';
const pins=Object.freeze({
  'tools/package6-document-flow-runtime-operation-binding.mjs':'e8cf1ef08a18f3ba0a224703ce2c981bd9a029eab56e5f21eb412b816ff6fba0',
  'tools/package6-upload-flow-runtime-journal-source.mjs':'041e95a607080b276f1922f276f359675846116509b0fbeb7f0e3260d609552e',
  'tests/security-emulator/package6-payroll-flow.emulator.test.mjs':'9f6c2468c82f1f14c7318decf05425cc86c94ceb1246919ed0892d1fa253792e'
});
const hash=v=>createHash('sha256').update(v).digest('hex');
const fail=()=>{throw Error('P6_INTAKE_BINDING_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)fail();return s.replace(a,()=>b);};
export function buildDocumentIntakeRuntimeBindingSource(read=name=>fs.readFileSync(new URL('../'+name,import.meta.url))){
  const inputs=new Map();for(const [name,pin]of Object.entries(pins)){
    const b=read(name);if(!Buffer.isBuffer(b)||b.length>1048576||hash(b)!==pin)fail();inputs.set(name,b);
  }
  let bindingSource=inputs.get('tools/package6-document-flow-runtime-operation-binding.mjs').toString('utf8').replaceAll('\r\n','\n');
  bindingSource=once(bindingSource,'createDocumentFlowOperationBinding','createDocumentIntakeOperationBinding');
  bindingSource=once(bindingSource,'function ledgerHealthy(){','function ledgerHealthy(seeded=true){');
  bindingSource=once(bindingSource,"field(state,'seeded')!==true","field(state,'seeded')!==seeded");
  bindingSource=once(bindingSource,'      ledgerHealthy();\n',"      ledgerHealthy(field(input,'kind')!=='INTAKE_SEED');\n");
  bindingSource=once(bindingSource,"!['JOURNEY','EMPTY_COMMIT'].includes(kind)","!['INTAKE_SEED','JOURNEY'].includes(kind)");
  bindingSource=once(bindingSource,"binding.begin({kind:'JOURNEY',writes:rows})","binding.begin({kind:kind==='INTAKE_SEED'?'INTAKE_SEED':'JOURNEY',writes:rows})");
  const base=buildUploadFlowJournalSource(()=>inputs.get('tests/security-emulator/package6-payroll-flow.emulator.test.mjs'));
  const file='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-intake-runtime-r01/OWNED_PATHS.ndjson';
  let writerSource=once(base.source,base.manifest.file,file);
  writerSource=once(writerSource,'createUploadFlowJournalWriter','createDocumentIntakeJournalWriter');
  writerSource=once(writerSource,"row.scope!=='P6_UPLOAD_FLOW_PLANNED_ONLY'","row.scope!=='P6_DOCUMENT_INTAKE_PLANNED_ONLY'");
  writerSource=once(writerSource,"['PLANNED_AUDIT_WRITE','PLANNED_REWRITE','OBSERVED_REWRITE_RESPONSE',\n      'PLANNED_SOURCE_CREATE','OBSERVED_SOURCE_CREATE','PLANNED_SOURCE_METADATA','OBSERVED_SOURCE_METADATA']",
    "['PLANNED_INTAKE_COMMIT','OBSERVED_INTAKE_COMMIT']");
  for(const source of [bindingSource,writerSource])new vm.Script(source.replace(/^import .*;\n/gm,'').replace(/^export /gm,''));
  return Object.freeze({bindingSource,writerSource,manifest:Object.freeze({inputs:pins,file,bindingSha256:hash(bindingSource),writerSha256:hash(writerSource),
    maxCommits:2,maxWrites:4,maxCommitWrites:3,maxJournalLines:8,maxJournalBytes:131072,
    executionReady:false,nativeQualified:false,durabilityQualified:false,ownershipCredit:false,cleanupReady:false})});
}
