// In-memory candidate only. Frozen public-intake entry remains byte-identical.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const PIN='21609f2fae290203538d3bb5d54a7b3020f2129463d6236a2327f463d3016536';
const deny=()=>{throw Error('P6_VAULT_AUTH_SOURCE_DRIFT');};
function once(source,before,after){if(source.split(before).length!==2)return deny();return source.replace(before,()=>after);}
export function buildVaultAuthCandidate(reader=()=>fs.readFileSync(new URL('../functions-public-intake/index.js',import.meta.url))){
  const bytes=reader();if(!Buffer.isBuffer(bytes)||createHash('sha256').update(bytes).digest('hex')!==PIN)return deny();
  let source=bytes.toString('utf8').replaceAll('\r\n','\n');
  source=once(source,"const { authorizeOfficeActor } = require('./office-actor-policy');",
    "const { authorizeOfficeActor } = require('./office-actor-policy');\nconst {createSensitiveVaultActorCandidate}=require('./sensitive-vault-actor-candidate');");
  const helper=`async function requireFreshSensitiveVaultActor(auth) {
  if (process.env.GCLOUD_PROJECT !== 'pal-safety-hub-staging' || process.env.PAL_P6_VAULT_ACTIVATION_MODE !== 'enabled') throw new HttpsError('failed-precondition', 'Protected vault access is unavailable.');
  const policy=createSensitiveVaultActorCandidate({authApi:admin.auth(),now:()=>Math.floor(Date.now()/1000),
    readActivationMode:()=>process.env.GCLOUD_PROJECT === 'pal-safety-hub-staging' ? process.env.PAL_P6_VAULT_ACTIVATION_MODE : 'disabled',
    readProfile:async uid=>{const snap=await db.collection('users').doc(uid).get();return snap.exists?snap.data():null;}});
  return policy.requireActor(auth);
}

`;
  source=once(source,'function requireVaultActor(actor) {',helper+'function requireVaultActor(actor) {');
  const old='const actor = requireVaultActor(await officeActor(request.auth));';
  if(source.split(old).length!==7)return deny();source=source.replaceAll(old,'const actor = await requireFreshSensitiveVaultActor(request.auth);');
  source=once(source,"exports.approveSensitiveIntakeDownloadV1 = onCall(VAULT_RUNTIME, async request => {\n  const actor = await requireFreshSensitiveVaultActor(request.auth);",
    "exports.approveSensitiveIntakeDownloadV1 = onCall(VAULT_RUNTIME, async request => {\n  const actor = await requireFreshSensitiveVaultActor(request.auth);\n  if (actor.role !== 'admin') throw new HttpsError('permission-denied', 'An independent Admin must approve a sensitive download.');");
  // A metadata/signing await is not authorization. Recheck before signing and
  // before returning private status/audit-bearing replies after asynchronous work.
  const start=source.indexOf('exports.requestSensitiveIntakeDownloadV1 ='),end=source.indexOf('exports.approveSensitiveIntakeDownloadV1 =',start);
  if(start<0||end<=start)return deny();let download=source.slice(start,end);
  download=once(download,'  let url;\n  try {', '  await requireFreshSensitiveVaultActor(request.auth);\n  let url;\n  try {');
  download=once(download,"  return { status: 'authorized', url, expiresAt:","  await requireFreshSensitiveVaultActor(request.auth);\n  return { status: 'authorized', url, expiresAt:");
  source=source.slice(0,start)+download+source.slice(end);
  source=once(source,'  return { vault: snap.data() };','  await requireFreshSensitiveVaultActor(request.auth);\n  return { vault: snap.data() };');
  return Object.freeze({source,state:'INACTIVE_SOURCE_ONLY_NOT_RUNTIME_OR_DEPLOYMENT_QUALIFIED',baseSha256:PIN,
    routes:Object.freeze(['getSensitiveIntakeVaultV1','requestSensitiveIntakeDownloadV1','approveSensitiveIntakeDownloadV1','listSensitiveVaultApprovalsV1','requestSensitiveFalsePositiveReviewV1','approveSensitiveFalsePositiveReviewV1'])});
}
