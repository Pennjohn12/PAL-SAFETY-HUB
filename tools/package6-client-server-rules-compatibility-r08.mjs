// Local SOURCE compatibility only. No SDK, rules engine, browser, deployment,
// network, credentials, data writes or adoption of the generated rules.
// Keep historical candidate builders and their evidence unchanged.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {buildSensitiveSeparationCandidate} from './package6-sensitive-separation-candidate.mjs';
import {buildDocumentInitiationSource} from './package6-document-initiation-source.mjs';
const sha = value => createHash('sha256').update(value).digest('hex');
const deny = () => {throw Error('P6_CLIENT_SERVER_RULES_SOURCE_DRIFT');};
const root = fileURLToPath(new URL('../', import.meta.url));
export const COMPATIBILITY_INPUT_PINS = Object.freeze({
  'projects.html': [1008671,'d9e655421dc1abd78ebd7ec8c64f339c37ceb7c568a91d0cf098bbb18e7c426e'],
  'assets/js/security/sensitive-document-journey.js': [10775,'be51813f84180e40b0cf37e21e89a9da280891f07d2ac845ec709806e9fd22a4'],
  'assets/js/security/sensitive-upload-batch-recovery.js': [4523,'46f6e206591f0d3da1f7b5b0d5f58f4d745ad2cc334c8c92a5abcd0581231d3c'],
  'assets/js/security/sensitive-document-mfa-challenge.js': [7064,'adb261cf28f5f5418aedefdc5c40c70005f7d329cc6e790aa09300fde7e2b183'],
  'assets/js/security/sensitive-ordinary-boundary.js': [2469,'27f736bb6cd93ce3dbf632058b5d8bea1f14b600dbab0b5719a2b3f1f0d3fba3'],
  'assets/js/security/sensitive-payroll-review-panel.js': [3856,'8e5c6c41b9514df34d273c41f8c60489f1b12fc76c5bd80765b9d0c0f1c8f26b'],
  'assets/js/config/pal-firebase.js': [4745,'84d0e45772fc6ab0369d701ab07471816adc83922cfefcead04f9247343eaf21'],
  'assets/js/config/pal-environment.js': [2236,'f89cd64d80928a58613f0953f586b7fa069dd9ede7e8960bd1f0b7856c0bcdb9'],
  'firestore.rules': [15773,'1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7'],
  'storage.rules': [5217,'997709e33407aeda39e58bfc2a2c9850d79442d05533a2e0a62910a5d69d5730'],
  'firestore.staging.rules': [2914,'6c3e61d5f93dabafc469bde319906be4ef3c75b415671d755f5d11261e6f225e'],
  'storage.staging.rules': [457,'f0f5c0a597d1903b0e68ba7233f5d81cf135672f9e489346514f37fc3e6679c4'],
  'firestore.employee-link.staging.rules': [14470,'5e5b73552c414da54f6ebd0531f486f9b161fc9102633b95e48cd7e4780bce2e'],
  'storage.employee-link.staging.rules': [4907,'6324df00526734b17a912e05bc7f2c06addb63f5d5fe0a393583efb3db23075a'],
  'firebase.json': [3150,'371eedd1990b1aa727569a61a159a122f4b0a0d728d815f34ac4f33e6a511cb7'],
  'firebase.staging.backend.json': [358,'74dd57a59fc77ca3fa56f7a60716c4d6a7bb222f819674e3389671b53ef07131'],
  'firebase.employee-link.rules.staging.json': [137,'b6ab1a1318d0a8690e6f7863f641ba4741af4ba19d033f9b3ef4218fe1c91217'],
  'firebase.public-intake.staging.json': [189,'ae1854c44c5bd887f53117f2cf5d6f8c29e7fa4f43acd1ba98f7658d5240f5b7']
});
for (const row of Object.values(COMPATIBILITY_INPUT_PINS)) Object.freeze(row);
const DOCUMENT_BUNDLE = '0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7';
function readDisk(name) {
  if (!Object.hasOwn(COMPATIBILITY_INPUT_PINS,name)) return deny();
  const file = path.join(root,name), stat = fs.lstatSync(file), relative = path.relative(fs.realpathSync(root),fs.realpathSync(file));
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 2097152 || relative.startsWith('..') || path.isAbsolute(relative)) return deny();
  return fs.readFileSync(file);
}
function section(source,start,end) {
  const at = source.indexOf(start), until = source.indexOf(end,at+start.length);
  if (at < 0 || until <= at || source.indexOf(start,at+start.length) !== -1) return deny();
  return source.slice(at,until);
}
function once(source,before,after) {
  if (source.split(before).length !== 2) return deny();
  return source.replace(before,()=>after);
}
// Intentionally NOT a rules evaluator. Only checks this exact namespace clause.
export function ordinaryIntakeStorageFolders(storage) {
  const branch = section(storage,'    match /newHireIntakes/','    match /quarantine/');
  const read = /allow read: if folder in \[([^\]]+)\] && isOffice\(\);/.exec(branch);
  const write = /allow write: if folder in \[([^\]]+)\] && isOffice\(\) && isSafeUpload\(25 \* 1024 \* 1024\);/.exec(branch);
  if (!read || !write || read[1] !== write[1] || !branch.includes('allow delete: if false;')) return deny();
  const names = [...read[1].matchAll(/'([A-Za-z]+)'/g)].map(match=>match[1]);
  if (read[1] !== names.map(name=>"'"+name+"'").join(', ') || new Set(names).size !== names.length) return deny();
  return Object.freeze(names);
}
export function buildClientServerRulesCompatibility(read=readDisk) {
  const input = {};
  const check = name => {
    const bytes = read(name), [length,pin] = COMPATIBILITY_INPUT_PINS[name];
    if (!Buffer.isBuffer(bytes) || bytes.length !== length || sha(bytes) !== pin) return deny();
    return bytes;
  };
  for (const name of Object.keys(COMPATIBILITY_INPUT_PINS)) input[name] = check(name);
  const page = input['projects.html'].toString('utf8'), bindings = input['assets/js/config/pal-firebase.js'].toString('utf8');
  const prior = buildSensitiveSeparationCandidate(), document = buildDocumentInitiationSource();
  if (sha(JSON.stringify(document)) !== DOCUMENT_BUNDLE || sha(prior.storage) !== '4d5a883c03179c8292609cf8b7e3649c1b48392a1cbe36d807b86a5825fb1ec8') return deny();
  const officeUpload = section(page,'  async function uploadNewHireCertFiles() {','  function ');
  if (!officeUpload.includes('`newHireIntakes/${currentNewHireReviewId}/certs/${safeName}`')
    || !page.includes("uploadNewHireFormFile(inputId, label, 'certUploads', expirationDate, notes,")) return deny();
  const before = section(prior.storage,'    match /newHireIntakes/','    match /quarantine/');
  let after = once(before,"allow read: if folder == 'certUploads' && isOffice();","allow read: if folder in ['certUploads', 'certs'] && isOffice();");
  after = once(after,"allow write: if folder == 'certUploads' && isOffice() && isSafeUpload(25 * 1024 * 1024);",
    "allow write: if folder in ['certUploads', 'certs'] && isOffice() && isSafeUpload(25 * 1024 * 1024);");
  const storage = once(prior.storage,before,after), folders = ordinaryIntakeStorageFolders(storage);
  const callers = ['createPublicIntakeUploadV2','finalizePublicIntakeUploadV2','getSensitiveIntakeVaultV1','requestSensitiveIntakeDownloadV1',
    'approveSensitiveIntakeDownloadV1','listSensitiveVaultApprovalsV1','requestSensitiveFalsePositiveReviewV1','approveSensitiveFalsePositiveReviewV1'];
  for (const route of callers) if (!document.manifest.routes.includes(route)
    || !bindings.includes(`export const ${route}Callable = httpsCallable(functions, "${route}");`)
    || !page.includes(route+'Callable')) return deny();
  const files = {...document.files, 'candidate/firestore.p6.rules':prior.rules,'candidate/storage.p6.rules':storage,
    'candidate/ordinary-backend.js':prior.backend,'candidate/ordinary-field-history.js':prior.ordinaryHistory,
    'candidate/sensitive-ordinary-projection.js':prior.projection};
  for (const [name,bytes] of Object.entries(input)) if (name==='projects.html'||name.startsWith('assets/')) files[name]=bytes.toString('utf8');
  // A second read refuses concurrent source drift instead of stamping mixed input.
  for (const name of Object.keys(input)) if (!check(name).equals(input[name])) return deny();
  const inputs = Object.entries(input).map(([name,bytes])=>Object.freeze({path:name,bytes:bytes.length,sha256:sha(bytes)}));
  const outputs = Object.keys(files).sort().map(name=>Object.freeze({path:name,bytes:Buffer.byteLength(files[name]),sha256:sha(files[name])}));
  const configuredRules = ['firebase.json','firebase.staging.backend.json','firebase.employee-link.rules.staging.json'].map(name=>{
    const config = JSON.parse(input[name]);
    return Object.freeze({config:name,firestore:config.firestore.rules,storage:config.storage.rules,
      firestoreMatchesCandidate:sha(input[config.firestore.rules])===sha(prior.rules),storageMatchesCandidate:sha(input[config.storage.rules])===sha(storage)});
  });
  return Object.freeze({files:Object.freeze(files),storage,rules:prior.rules,manifest:Object.freeze({
    state:'LOCAL_SOURCE_COMPATIBILITY_ONLY_NOT_RULES_OR_RUNTIME_ACCEPTANCE',
    scope:'Document journey callers, private separation and ordinary certification namespace compatibility; not every app workflow.',
    clientScope:'Exact saved page and seven relevant security/environment modules. External Firebase modules and other page dependencies are not executed or qualified.',
    versionSha256:sha(JSON.stringify({inputs,outputs})),inputs:Object.freeze(inputs),outputs:Object.freeze(outputs),
    documentBundleSha256:DOCUMENT_BUNDLE,documentEntry:document.manifest.entry,documentFileCount:document.manifest.files.length,
    callableBindings:Object.freeze(callers),ordinaryCertificationFolders:folders,
    repairedMismatch:'OFFICE_CERTS_PATH_MISSING_FROM_PREPARED_PRIVATE_STORAGE_RULES',
    change:'Only two namespace predicates gain the existing certs folder. Office, upload type/size, deletion and every other rule remain unchanged.',
    configuredRules:Object.freeze(configuredRules),configuredDocumentHost:false,
    sdkExecuted:false,rulesCompiled:false,rulesEnforced:false,browserExecuted:false,cloudObserved:false,
    deployed:false,executionReady:false,checklistComplete:false,fullClientDependencyClosureQualified:false,
    remaining:Object.freeze(['SELECT_AND_ADOPT_ONE_VERSION_ONLY_AFTER_EXACT_APPROVAL',
      'REAL_RULES_PRIVATE_DENIAL_AND_ORDINARY_POSITIVE_CONTROLS',
      'ACTUAL_AUTH_BROWSER_SERVER_STORAGE_COMPATIBILITY',
      'DUKE_UPLOAD_IDENTITY_AND_RELEASE_BOUNDARY'])
  })});
}
