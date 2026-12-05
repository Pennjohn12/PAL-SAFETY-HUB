// Derives ONLY inactive observer source from the exact qualified payroll seam.
// No SDK import, installation on a real client, RPC, runtime host or artifact IO.
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
const PIN='2036feafb57ebf4e43a5390f1702b07c7f516c7d093416a5f5ba51659ed7e2ba';
const fail=()=>{throw Error('P6_UPLOAD_WITNESS_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)return fail();return s.replace(a,()=>b);};
export function buildUploadFlowWitnessSource(read=()=>fs.readFileSync(new URL('../tests/security-emulator/package6-payroll-commit-witness.mjs',import.meta.url))){
  const bytes=read();if(!Buffer.isBuffer(bytes)||bytes.length!==9500||createHash('sha256').update(bytes).digest('hex')!==PIN)return fail();
  let source=bytes.toString('utf8');
  source=once(source,"const DATABASE='projects/demo-pal-package6-payroll-flow/databases/(default)';",
    "const DATABASE='projects/pal-safety-hub-staging/databases/(default)';");
  source=once(source,'request.writes.length<=8','request.writes.length<=3');
  source=once(source,'export function installPayrollCommitWitness(db,{allowed,fromProto}){',
    'function installUnderlyingUploadCommitWitness(db,{allowed,fromProto}){');
  source+=`
// Inactive upload-specific guard. An env declaration is NOT actual transport,
// identity, source ownership, process supervision or execution authorization.
export function installUploadFlowCommitWitness(db,{env,allowed,fromProto}){
  const deny=()=>{throw Error('P6_UPLOAD_WITNESS_SCOPE_DENIED');};
  const own=(value,key)=>{const d=Object.getOwnPropertyDescriptor(value??{},key);if(!d||!Object.hasOwn(d,'value'))return undefined;return d.value;};
  for(const [key,value]of Object.entries({GCLOUD_PROJECT:'pal-safety-hub-staging',GOOGLE_CLOUD_PROJECT:'pal-safety-hub-staging',
    FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',PAL_APPROVED_P6_UPLOAD_FLOW:'CONTROL_ROOM_ONE_RUN'})){
    if(own(env,key)!==value)return deny();
  }
  for(const key of ['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN',
    'FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST','NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS',
    'NODE_TLS_REJECT_UNAUTHORIZED','NODE_USE_ENV_PROXY','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy']){
    const d=Object.getOwnPropertyDescriptor(env??{},key);if(d&&(!Object.hasOwn(d,'value')||d.value))return deny();
  }
  if(db?.projectId!=='pal-safety-hub-staging'||typeof allowed!=='function'||typeof fromProto!=='function')return deny();
  return installUnderlyingUploadCommitWitness(db,{allowed,fromProto});
}
`;
  // Parse only. Evaluation in tests uses injected in-memory request/codec ports,
  // never a real SDK, transport or observer installation.
  new vm.Script(source.replace("import assert from 'node:assert/strict';",'').replace(/^export /gm,''));
  return Object.freeze({source,manifest:Object.freeze({baseSha256:PIN,sha256:createHash('sha256').update(source).digest('hex'),
    database:'projects/pal-safety-hub-staging/databases/(default)',maxRequestWrites:3,
    executionReady:false,nativeQualified:false,transportVerified:false,cleanupReady:false})});
}
