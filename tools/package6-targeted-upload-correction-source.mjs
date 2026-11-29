// Source-only Staging upload correction. Never writes a deploy directory or
// evaluates the configured entry/SDK. All other current routes remain intact.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {buildUploadInitiationSource} from './package6-upload-initiation-source.mjs';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';

const root=fileURLToPath(new URL('../',import.meta.url));
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_TARGETED_UPLOAD_SOURCE_DENIED');};
const PREFIX='functions-public-intake/';
export const TARGETED_UPLOAD_BINDING=Object.freeze({
  project:'pal-safety-hub-staging',
  serviceAccount:'pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com',
  bucket:'pal-safety-hub-staging.firebasestorage.app',
  activationVariable:'PAL_P6_UPLOAD_ACTIVATION_MODE',
  target:'createPublicIntakeUploadV2'
});
export const TARGETED_UPLOAD_INPUT_PINS=Object.freeze({
  'functions-public-intake/index.js':'21609f2fae290203538d3bb5d54a7b3020f2129463d6236a2327f463d3016536',
  'functions-public-intake/package.json':'606b9f6b051f100866444cf44d90e67cd363c32dea007a9ae266f22c30f67cc0',
  'functions-public-intake/pnpm-lock.yaml':'67231f82534ea78d8f6e3d55dfb7ccf29b145f523b354d771b11499a6bfc3f81',
  'functions-public-intake/pnpm-workspace.yaml':'5c2190e5681f6c0da708d77cf24e785296e78872554cbdec2986e42b06df18d6',
  'functions-public-intake/upload-cleanup.js':'0e6488b0106d568d871507be9f1791d16411327410ecc9d0577c4a03a0083861',
  'functions-public-intake/sensitive-vault-policy.js':'1bbef2cc6f2b4664182a46bd5521f9d61a695f87bab36f3dd82d8120562d95d6',
  'functions-public-intake/sensitive-vault-retention.js':'45acfa285a2fe88f20cc77ee53b45670d06abc47d4bbc95fddab8f823e073e91',
  'functions-public-intake/initial-scan-policy.js':'ac62e947b07cc79468a5465f94e2ac1a1000ad51ee170fcd9fa1caf6d5fd7acb',
  'functions-public-intake/initial-scan-retry.js':'e4b8c261554b65d86cf3594eab0b9de449c8b638092de7879216af94bd1c2e2b',
  'functions-public-intake/office-actor-policy.js':'f078a6b0ba95341e7cfac347b8a275c53248eb200ccee0002b7adcc879869ac0',
  'firebase.public-intake.staging.json':'ae1854c44c5bd887f53117f2cf5d6f8c29e7fa4f43acd1ba98f7658d5240f5b7',
  'tools/package6-upload-initiation-source.mjs':'506b9574721ccee3e8936dea98fe63fd986f78ddf6aaed407cfa8782bf4af916',
  'tools/package6-vault-auth-candidate.mjs':'cf71cc316f42b8c7a0f1b2cfbacad8483de9c36977444935f7af7c20486c9fcc',
  'tools/package8-legacy-backend-source.mjs':'71e2ecdde109eb77357433e572f14869fc216abae91dad8e1cd52ab2256066d7',
  'tools/package8-legacy-incident-candidate.mjs':'dfa92a372633b0defda842cb58e4a32ac1881fd2bb3f2763735f16c9dcc9ee4a'
});
function diskRead(name){
  if(!Object.hasOwn(TARGETED_UPLOAD_INPUT_PINS,name))return deny();
  const file=path.join(root,name),stat=fs.lstatSync(file),relative=path.relative(fs.realpathSync(root),fs.realpathSync(file));
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>262144||!relative||relative.startsWith('..')||path.isAbsolute(relative))return deny();
  return fs.readFileSync(file);
}
export function buildTargetedUploadCorrectionSource(read=diskRead){
  const inputs={};
  for(const [name,pin] of Object.entries(TARGETED_UPLOAD_INPUT_PINS)){
    const bytes=read(name);if(!Buffer.isBuffer(bytes)||bytes.length>262144||sha(bytes)!==pin)return deny();inputs[name]=bytes;
  }
  const config=JSON.parse(inputs['firebase.public-intake.staging.json']);
  if(config.functions?.length!==1||config.functions[0].source!=='functions-public-intake'||config.functions[0].codebase!=='public-intake-v2')return deny();
  const original=inputs[PREFIX+'index.js'].toString('utf8');
  const start='exports.createPublicIntakeUploadV2 =',end='exports.finalizePublicIntakeUploadV2 =';
  const at=original.indexOf(start),until=original.indexOf(end,at);
  if(at<0||until<=at||original.indexOf(start,at+start.length)!==-1)return deny();
  // Reuse the actual reviewed grant/quota/revocation/signing implementation.
  // No old source archive, alternate authorizer or duplicated issuer algorithm.
  const initiation=buildUploadInitiationSource();
  if(initiation.manifest.baseSha256!==TARGETED_UPLOAD_INPUT_PINS[PREFIX+'index.js'])return deny();
  const binding=TARGETED_UPLOAD_BINDING;
  const replacement=`exports.createPublicIntakeUploadV2 = onCall({ region: REGION, cors: true, timeoutSeconds: 60, memory: '256MiB', maxInstances: 20,
  serviceAccount: '${binding.serviceAccount}' }, async request => {
  try {
    const readActivationMode = () => process.env.${binding.activationVariable} || 'disabled';
    if (process.env.GCLOUD_PROJECT !== '${binding.project}' || readActivationMode() !== 'enabled')
      throw new HttpsError('failed-precondition', 'Secure upload is unavailable.');
    const app = admin.app();
    const readProjectId = () => process.env.GCLOUD_PROJECT === app.options?.projectId ? process.env.GCLOUD_PROJECT : '';
    if (readProjectId() !== '${binding.project}') throw new HttpsError('failed-precondition', 'Secure upload is unavailable.');
    const expectedBucket = '${binding.bucket}';
    const bucket = admin.storage().bucket(expectedBucket);
    const { createUploadInitiationCandidate } = require('./public-upload-initiation-candidate');
    const issuer = createUploadInitiationCandidate({ db, bucket, FieldValue, Timestamp, HttpsError,
      readProjectId, readActivationMode, now: () => Date.now(), expectedBucket });
    return await issuer.createPublicIntakeUploadV2(request);
  } catch (error) {
    if (error instanceof HttpsError) throw error;
    throw new HttpsError('unavailable', 'The secure upload start remains unconfirmed. Check packet status before trying again.');
  }
});

`;
  const files={};
  for(const [name,bytes] of Object.entries(inputs))if(name.startsWith(PREFIX))files[name.slice(PREFIX.length)]=bytes.toString('utf8');
  // Use PAL's already-recorded manager version, without adopting another
  // package's execution credit. Preserve this codebase's lock and workspace
  // overrides/script policy; omitting the workspace changes install semantics.
  const packageSource=files['package.json'],nodePin='"node": "22"',mainPin='"main": "index.js",';
  if(packageSource.split(nodePin).length!==2||packageSource.split(mainPin).length!==2||
    Object.hasOwn(JSON.parse(packageSource),'scripts'))return deny();
  const newline=packageSource.includes('\r\n')?'\r\n':'\n';
  // Generic Google pnpm images launch `pnpm run start`. Pin the existing
  // Functions Framework target/source/signature instead of relying on an
  // unreviewed deploy-time rewrite or another FUNCTION_TARGET environment value.
  const launchCommand=`functions-framework --source=. --target=${binding.target} --signature-type=http`;
  files['package.json']=packageSource.replace(nodePin,nodePin+','+newline+'    "pnpm": "11.19.0"')
    .replace(mainPin,mainPin+newline+'  "scripts": {'+newline+'    "start": '+JSON.stringify(launchCommand)+newline+'  },');
  files['index.js']=original.slice(0,at)+replacement+original.slice(until);
  files['public-upload-initiation-candidate.js']=initiation.source;
  const external=new Set(),visited=new Set();
  const allowed=new Set(['crypto','node:crypto','firebase-admin','firebase-admin/firestore','firebase-functions/v2/https','firebase-functions/v2/scheduler','firebase-functions/params']);
  function visit(name){
    if(visited.has(name))return;if(!Object.hasOwn(files,name))return deny();visited.add(name);new vm.Script(files[name]);
    for(const spec of inspectLegacyRequires(files[name])){
      if(spec.startsWith('.')){if(!/^\.\/[A-Za-z0-9_-]+(?:\.js)?$/.test(spec))return deny();visit(spec.slice(2)+(spec.endsWith('.js')?'':'.js'));}
      else {if(!allowed.has(spec))return deny();external.add(spec);}
    }
  }
  visit('index.js');
  if(visited.size!==8||Object.keys(files).length!==11)return deny();
  const routes=source=>[...source.matchAll(/^exports\.([A-Za-z0-9_]+)\s*=/gm)].map(match=>match[1]);
  if(JSON.stringify(routes(original))!==JSON.stringify(routes(files['index.js'])))return deny();
  const manifest=Object.freeze({state:'SOURCE_ONLY_TARGETED_UPLOAD_CORRECTION_DISABLED_NOT_DEPLOYMENT_QUALIFIED',
    executionReady:false,deploymentReady:false,main:'index.js',binding,
    routes:Object.freeze(routes(original)),changedExistingFiles:Object.freeze(['index.js','package.json']),
    buildPolicy:Object.freeze({node:'22',pnpm:'11.19.0',workspace:'pnpm-workspace.yaml',
      launch:Object.freeze({script:'start',command:launchCommand,source:'.',target:binding.target,signature:'http',runtimeQualified:false}),
      frozenInstallQualified:false,lifecycleQualified:false,
      note:'Existing workspace allows @firebase/util and protobufjs builds; no scripts or install have run. No Package8 validation credit inherited.'}),
    generatedFiles:Object.freeze(['public-upload-initiation-candidate.js']),
    replacement:Object.freeze({start:at,end:until,originalSha256:sha(original.slice(at,until)),replacementSha256:sha(replacement)}),
    archiveComparisonSha256:'bef48fecdb76622ff20c0bb84c27a6ec88f78d1ccdd582edad1f9c9c5a3fbade',
    inputs:Object.freeze(Object.entries(inputs).map(([name,bytes])=>Object.freeze({path:name,bytes:bytes.length,sha256:sha(bytes)}))),
    files:Object.freeze(Object.keys(files).sort().map(name=>Object.freeze({path:name,bytes:Buffer.byteLength(files[name]),sha256:sha(files[name])}))),
    externalRequires:Object.freeze([...external].sort()),
    retainedSafeguards:Object.freeze(['all17 current exports and every non-issuer byte','default-disabled retention/retry','current scanner/review/office policy modules','reviewed create-only grant and object generation','private quota and fresh pre/post-await grant checks']),
    limitations:Object.freeze(['full entry still initializes/registers services: do not import it with SDKs','explicit registration is not actual runtime identity proof','object ACL/default ACL/PAP/ordinary-file compatibility remains JR lane and unqualified','same source and selected versions are not dependency closure/build/image equivalence','new target registration/SDK/HTTP/Storage/Auth acceptance and scoped build/deploy/activation/rollback remain unrun'])});
  return Object.freeze({files:Object.freeze(files),manifest});
}
