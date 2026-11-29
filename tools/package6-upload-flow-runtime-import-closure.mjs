// Source inventory only: trusted, reviewed builders are invoked in memory.
// Discovered module bodies are PARSED, never linked, imported or evaluated.
// This does not close dynamic filesystem reads, SDK dependencies or native IO.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {buildUploadFlowRuntimeAssemblySource} from './package6-upload-flow-runtime-assembly-source.mjs';
import {buildUploadScanQueueSource} from './package6-upload-scan-queue-source.mjs';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const deny=()=>{throw Error('P6_UPLOAD_IMPORT_CLOSURE_DENIED');};
// Reviewed static source corpus at 2f12f0b760cc399d8adcc03457c98400d427f18a.
// A changed corpus needs review, not a caller-supplied replacement pin map.
export const UPLOAD_FLOW_IMPORT_SOURCE_PINS=Object.freeze({
  "functions-public-intake/index.js": "21609f2fae290203538d3bb5d54a7b3020f2129463d6236a2327f463d3016536",
  "functions-public-intake/initial-scan-policy.js": "ac62e947b07cc79468a5465f94e2ac1a1000ad51ee170fcd9fa1caf6d5fd7acb",
  "functions-public-intake/public-upload-finalizer-runtime-candidate.js": "d99a78fed8b2ab55c219dd80f4f8163d1a0c8f264ccfa45a1aabbed5c6d4c3e4",
  "functions-public-intake/public-upload-receipt-candidate.js": "43cdde1dea79eb085be37795d63b83bc4cc18f894629e73b30fe254a6af04f80",
  "functions-public-intake/sensitive-vault-policy.js": "1bbef2cc6f2b4664182a46bd5521f9d61a695f87bab36f3dd82d8120562d95d6",
  "tests/helpers/package6-upload-flow-fixture.mjs": "e71b8b38e884654e3fdb171d26058b20b7a05b37c8c5e0576b4f4469981c169c",
  "tests/rules-affected-keys-fixture-ownership.mjs": "44e2435df69db5abb405718da605f39bc62050f256ba968fd288ca49fe328b1e",
  "tests/security-emulator/package6-payroll-commit-witness.mjs": "2036feafb57ebf4e43a5390f1702b07c7f516c7d093416a5f5ba51659ed7e2ba",
  "tests/security-emulator/package6-payroll-flow.emulator.test.mjs": "9f6c2468c82f1f14c7318decf05425cc86c94ceb1246919ed0892d1fa253792e",
  "tests/security-emulator/package6-payroll-runtime-fixture.mjs": "e43a1ca4c3c6bf3b76c032daf7d0c759f588d0e01c5ef5e56b734cdecf1a8525",
  "tools/package6-retention-containment-candidate.mjs": "c50b46c7bde6a90106c18ff3e9726a814af2af56ea94781d7899658d4df22302",
  "tools/package6-upload-finalizer-runtime-source.mjs": "53172d92f5bce3abf93d0b7d206f63cde1d0374aad7257a892fa5133376910e6",
  "tools/package6-upload-finalizer-source.mjs": "2592661b2f3bee53f2bb81c7b9b81009a14b563e684049d0a30d3ca5329bbe21",
  "tools/package6-upload-flow-runtime-assembly-source.mjs": "423473b2e1f0b2bd7683547ab1c949ad885d25c2576da16cf943d81182f8b714",
  "tools/package6-upload-flow-runtime-copy-contract.mjs": "3a1b85189304d0e7afa774e3cd61205236d712f6434231bd0edb74b47ffb0a54",
  "tools/package6-upload-flow-runtime-creation-envelope.mjs": "edd02523b8daeb7be4b92bf82c7f6ea6597ec04c27ef275cfff03317d9f0c309",
  "tools/package6-upload-flow-runtime-delete-contract.mjs": "f5152da4d2522f4f01b9c73d3c964653d1bedbc8b9a0f0cf8e7836f801eadb39",
  "tools/package6-upload-flow-runtime-driver.mjs": "8cec8037fe9b3c4df2f97e905281011d28286403b8c1bb4d84c351d0dd6ad487",
  "tools/package6-upload-flow-runtime-entry.mjs": "54bf30f83951ae899cbab4f0f292103e7d1a473188c22fe3937abfd7a69e2379",
  "tools/package6-upload-flow-runtime-firestore-route.mjs": "8a715de4394b9e8cc337e23cdcc672e60d8983c238fb10058376d3c69df8570c",
  "tools/package6-upload-flow-runtime-host-scope.mjs": "21e5d308a909d437d94e37efc2089be6a4f6b2791edd7cb6a4ace74e0299c24b",
  "tools/package6-upload-flow-runtime-host.mjs": "6afecc856d2114b346e615dc0d6d269060fc58dfa53a7fadce255d24084e9263",
  "tools/package6-upload-flow-runtime-journal-source.mjs": "041e95a607080b276f1922f276f359675846116509b0fbeb7f0e3260d609552e",
  "tools/package6-upload-flow-runtime-ledger-source.mjs": "fd22f584d236a86de8e6d55842c5527badee8515ab4a95d893eeb7b2fe9dac3c",
  "tools/package6-upload-flow-runtime-mutation-contract.mjs": "ae859a0a821492c7c20365c60d8caa0a17c64b0fb49cfffed77a8ac530532de9",
  "tools/package6-upload-flow-runtime-mutation-witness.mjs": "e7a5ccac743415e420393d55e38476cae24856b603a4520449b5f6a4d928283c",
  "tools/package6-upload-flow-runtime-object-lifecycle.mjs": "dc6e9f342d579fbab7d36d6868b5d45e2dc9795e6b221bf6d105c628b1b11fca",
  "tools/package6-upload-flow-runtime-object-readback.mjs": "b70dd2671ba3dc24c06c3306f71e0da98d499c90ad494926bd2bd25fad3220e0",
  "tools/package6-upload-flow-runtime-owned-create-scope.mjs": "29aa0f6089fe2eeb25c507fd65cdcb6e7219c1acfb301a7f1afa3f8dded9bccf",
  "tools/package6-upload-flow-runtime-owned-delete.mjs": "842bed9f847030aba5c2b9044a4c73952f366ddf56818fd8ab6b8f57615ce18a",
  "tools/package6-upload-flow-runtime-owned-file-binding.mjs": "1a4c1832cb178b0d835a574e9c91e47658617e7dd8b775530f1d5cc7818a1ccc",
  "tools/package6-upload-flow-runtime-owned-readback.mjs": "ac42e150292fe84e7e6b1e382ce2ee1f03075564cbd3a4238661cddf1e6215fb",
  "tools/package6-upload-flow-runtime-plan.mjs": "b48254c894219a85b6b7d85fc5682240412eae796472319d0ff916bf6a48980e",
  "tools/package6-upload-flow-runtime-provider-binding.mjs": "e138c1aaab7baf02cac39bb41620a5bddc58e63df3943136ce4fddc37527f091",
  "tools/package6-upload-flow-runtime-rewrite-closure-model.mjs": "b3d2635c259ec627f2650d3834aac423343498b4a20ff7aeec4bd7c6f37a94e9",
  "tools/package6-upload-flow-runtime-witness-source.mjs": "38cccd6b725818b1f7e6081e1669275dc1094d057261afe6393247067af2e362",
  "tools/package6-upload-receipt-candidate.mjs": "aec3e98bd09966367123c26ad16e2dbfef3aaebe36b5ee50c530335512e7e2e8",
  "tools/package6-upload-recovery-closure.mjs": "e8012cb53005810491fb58b4092ded485be2b795fc081ac2e794f1500d36cb04",
  "tools/package6-upload-scan-queue-source.mjs": "61fde333a4098b03a4e7f4bdde010afc4765ba694276d12242635c5ec97a99e9",
  "tools/package6-vault-auth-candidate.mjs": "cf71cc316f42b8c7a0f1b2cfbacad8483de9c36977444935f7af7c20486c9fcc",
  "tools/package8-legacy-backend-source.mjs": "71e2ecdde109eb77357433e572f14869fc216abae91dad8e1cd52ab2256066d7",
  "tools/package8-legacy-incident-candidate.mjs": "dfa92a372633b0defda842cb58e4a32ac1881fd2bb3f2763735f16c9dcc9ee4a",
});
const ASSEMBLY='tools/package6-upload-flow-runtime-assembly.generated.mjs';
const HOST_ROOTS=Object.freeze(['tools/package6-upload-flow-runtime-entry.mjs','tools/package6-upload-flow-runtime-driver.mjs',
  'tools/package6-upload-flow-runtime-firestore-route.mjs','tools/package6-upload-flow-runtime-provider-binding.mjs',
  'tools/package6-upload-flow-runtime-host.mjs','tools/package6-upload-flow-runtime-host-scope.mjs']);
const BUILTINS=new Set(['node:assert/strict','node:crypto','crypto','node:fs','node:path','node:url','node:util','node:vm','node:module','node:events']);
// These are the only actual createRequire call sites in this pinned ESM
// corpus. Other require text in source builders belongs to emitted strings.
const ESM_REQUIRE=new Set(['tools/package6-upload-flow-runtime-plan.mjs',
  'tools/package6-upload-flow-runtime-object-readback.mjs','tools/package6-upload-flow-runtime-copy-contract.mjs']);
const BUILD_INPUTS=Object.freeze([
  'functions-public-intake/index.js','functions-public-intake/public-upload-finalizer-runtime-candidate.js',
  'functions-public-intake/sensitive-vault-policy.js','functions-public-intake/public-upload-receipt-candidate.js',
  'functions-public-intake/initial-scan-policy.js','tests/security-emulator/package6-payroll-commit-witness.mjs',
  'tests/security-emulator/package6-payroll-runtime-fixture.mjs','tests/security-emulator/package6-payroll-flow.emulator.test.mjs']);
const OPEN_READS=Object.freeze([
  Object.freeze({source:'tools/package6-upload-flow-runtime-owned-create-scope.mjs',method:'inspectUploadOwnedStreamSource',kind:'EXTERNAL_DUPLEXIFY_SOURCE',closed:false}),
  Object.freeze({source:'tools/package6-upload-flow-runtime-mutation-contract.mjs',method:'inspectUploadMutationSeams',kind:'EXTERNAL_STORAGE_SDK_SOURCE',closed:false}),
  Object.freeze({source:'tools/package6-upload-flow-runtime-delete-contract.mjs',method:'inspectUploadOwnedDeleteSource',kind:'EXTERNAL_STORAGE_SDK_SOURCE',closed:false}),
  Object.freeze({source:'tools/package6-upload-flow-runtime-firestore-route.mjs',method:'inspectUploadFlowFirestoreRouteSource',kind:'EXTERNAL_FIRESTORE_SDK_SOURCE',closed:false}),
  Object.freeze({source:'tools/package6-upload-flow-runtime-host-scope.mjs',method:'inspectUploadFlowHostSettingsSource',kind:'EXTERNAL_HOST_SETTINGS_SDK_SOURCES',closed:false,
    // Declarations copied from this HASH-PINNED module, not inspected inputs.
    // No one of these SDK files is read by this inventory.
    declaredSources:Object.freeze([
      Object.freeze({module:'firebase-admin@14.5.0',file:'lib/storage/storage.js',bytes:5141,sha256:'c19df615b10afffa9244fd83e91dda5c7ea32b86e3943563efc91a326330b35c',inspected:false}),
      Object.freeze({module:'@google-cloud/storage@8.4.0',file:'build/cjs/src/storage.js',bytes:47308,sha256:'d6f84f6f3ee2fd451faa07f4df297c54e1603c89c85440aac240b870de726e45',inspected:false}),
      Object.freeze({module:'@google-cloud/firestore@9.3.1',file:'build/src/index.js',bytes:70308,sha256:'eb766fec2be344206944fc5dd5014cceb358dd8d70b395f3fc7ce8c38c2e9096',inspected:false})])}),
  // These alternative exports become import-reachable through the actual
  // factory loader. None is called by this inventory or the fixed driver.
  // Pinning the module does not close its uninvoked filesystem branches.
  Object.freeze({source:'tools/package6-upload-recovery-closure.mjs',method:'buildUploadRecoveryClosure',kind:'LEGACY_SOURCE_TREE_AND_PACKAGE_LOCK_READS',closed:false}),
  Object.freeze({source:'tools/package6-retention-containment-candidate.mjs',method:'buildRetentionContainmentCandidate',kind:'LEGACY_RETENTION_SOURCE_READ',closed:false}),
  Object.freeze({source:'tools/package8-legacy-backend-source.mjs',method:'buildLegacyBackendSource',kind:'LEGACY_BACKEND_SOURCE_AND_PACKAGE_LOCK_READS',closed:false}),
  Object.freeze({source:'tools/package8-legacy-incident-candidate.mjs',method:'buildLegacyIncidentCandidates',kind:'LEGACY_BACKEND_RULES_AND_BROWSER_SOURCE_READS',closed:false})]);
function validName(name){return typeof name==='string'&&/^(?:tools|tests|functions-public-intake)\/[A-Za-z0-9_./-]+\.(?:mjs|js)$/.test(name)
  &&path.posix.normalize(name)===name&&!name.split('/').some(part=>part==='.'||part==='..'||part==='');}
function diskRead(name){
  if(!validName(name)||!Object.hasOwn(UPLOAD_FLOW_IMPORT_SOURCE_PINS,name))return deny();
  const file=path.join(root,name),stat=fs.lstatSync(file),relative=path.relative(fs.realpathSync(root),fs.realpathSync(file));
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>131072||!relative||relative.startsWith('..')||path.isAbsolute(relative))return deny();
  return fs.readFileSync(file);
}
function targetOf(from,spec,format,files){
  if(BUILTINS.has(spec))return {target:spec,builtin:true};
  if(typeof spec!=='string'||!/^\.{1,2}\/[A-Za-z0-9_./-]+$/.test(spec)||spec.includes('//'))return deny();
  let target=path.posix.normalize(path.posix.join(path.posix.dirname(from),spec));
  if(format==='require'&&!path.posix.extname(target))target+='.js';
  // No package/index fallback, URLs, bare dependencies, query, fragment or
  // platform-dependent backslash/drive resolution. Parent edges stay in root.
  if(!validName(target)||!files.has(target))return deny();
  return {target,builtin:false};
}
function moduleImports(source,name){
  if(typeof vm.SourceTextModule!=='function'||/\bimport\s*\(/.test(source))return deny();
  // Construction only. Never use link/evaluate or a dynamic import callback.
  const parsed=new vm.SourceTextModule(source,{identifier:name});
  if(parsed.status!=='unlinked')return deny();
  return [...parsed.dependencySpecifiers];
}
function inventory(files,roots){
  const seen=new Set(),nodes=[],edges=[],builtins=new Set();
  function visit(name){
    if(seen.has(name))return;seen.add(name);
    const source=files.get(name);if(typeof source!=='string'||!validName(name))return deny();
    const esm=name.endsWith('.mjs');
    const imports=esm?moduleImports(source,name):[];
    // The existing scanner is conservative for this exact pinned corpus,
    // not a claim to parse arbitrary JavaScript or indirect module loaders.
    const requires=!esm||ESM_REQUIRE.has(name)?inspectLegacyRequires(source):[];
    if(!esm)new vm.Script(source,{filename:name});
    nodes.push({path:name,format:esm?'esm':'cjs',bytes:Buffer.byteLength(source),sha256:sha(source)});
    for(const [format,specifiers] of [['import',imports],['require',requires]])for(const specifier of specifiers){
      const resolved=targetOf(name,specifier,format,files);
      edges.push({from:name,kind:format,specifier,to:resolved.target,builtin:resolved.builtin});
      if(resolved.builtin)builtins.add(resolved.target);else visit(resolved.target);
    }
  }
  for(const name of roots)visit(name);
  return {roots:[...roots],nodes:nodes.sort((a,b)=>a.path.localeCompare(b.path)),
    edges:edges.sort((a,b)=>(a.from+'\0'+a.kind+'\0'+a.specifier).localeCompare(b.from+'\0'+b.kind+'\0'+b.specifier)),
    builtins:[...builtins].sort(),staticImportsClosed:true,literalRequiresClosed:true};
}
function freeze(value){if(value&&typeof value==='object'){for(const item of Object.values(value))freeze(item);Object.freeze(value);}return value;}
export function buildUploadFlowRuntimeImportClosure(read=diskRead){
  try{
    if(typeof read!=='function'||typeof vm.SourceTextModule!=='function')return deny();
    const snapshots=new Map();
    for(const [name,pin] of Object.entries(UPLOAD_FLOW_IMPORT_SOURCE_PINS)){
      const bytes=read(name);
      if(!Buffer.isBuffer(bytes)||bytes.length>131072||sha(bytes)!==pin)return deny();
      snapshots.set(name,Buffer.from(bytes));
    }
    // Only these reviewed source builders execute. No discovered module is
    // imported, no entry/SDK is evaluated and no runtime port is supplied.
    const assembly=buildUploadFlowRuntimeAssemblySource(),factory=buildUploadScanQueueSource();
    if(assembly.manifest.executionReady!==false||sha(assembly.source)!==assembly.manifest.sha256
      ||factory.manifest.executionReady!==false||Object.keys(factory.files).length!==6)return deny();
    const sourceFiles=new Map([...snapshots].map(([name,bytes])=>[name,bytes.toString('utf8')]));
    sourceFiles.set(ASSEMBLY,assembly.source);
    const runtime=inventory(sourceFiles,[ASSEMBLY]);
    // The real entry/driver/helper modules are text inputs only. In particular,
    // do NOT call their new Function compilers, route observer, provider
    // constructor or exported fixture methods while inventorying these roots.
    const host=inventory(sourceFiles,HOST_ROOTS);
    const builders=inventory(sourceFiles,['tools/package6-upload-flow-runtime-assembly-source.mjs',
      'tools/package6-upload-scan-queue-source.mjs','tools/package8-legacy-backend-source.mjs']);
    // A separate namespace matters: generated factory files replace source
    // candidates at some paths. Never silently use an on-disk fallback there.
    const factoryFiles=new Map(Object.entries(factory.files));
    for(const [name,source] of factoryFiles){
      const record=factory.manifest.files.find(row=>row.path===name);
      if(!record||record.sha256!==sha(source)||record.bytes!==Buffer.byteLength(source))return deny();
      if(snapshots.has(name)&&!snapshots.get(name).equals(Buffer.from(source)))return deny();
    }
    const factoryGraph=inventory(factoryFiles,[factory.manifest.entry]);
    if(factoryGraph.nodes.length!==6)return deny();
    // Detect changes observed across generation. This is not an OS lock or a
    // proof binding a later native process to these bytes.
    for(const [name,bytes] of snapshots){const after=read(name);if(!Buffer.isBuffer(after)||!after.equals(bytes))return deny();}
    return freeze({state:'INACTIVE_EXACT_STATIC_IMPORT_INVENTORY_NOT_RUNTIME_QUALIFICATION',
      baseline:'2f12f0b760cc399d8adcc03457c98400d427f18a',reviewedDelta:'ACTUAL_HOST_AND_SCOPE_STATIC_ROOTS',executionReady:false,nativeQualified:false,
      transportVerified:false,cleanupReady:false,sourceToRuntimeBindingQualified:false,
      runtime,host,builders,factory:factoryGraph,
      sourcePins:[...snapshots].map(([name,bytes])=>({path:name,bytes:bytes.length,sha256:sha(bytes)})),
      buildTimeInputs:BUILD_INPUTS.map(name=>({path:name,bytes:snapshots.get(name).length,sha256:sha(snapshots.get(name)),
        disposition:'HASHED_SOURCE_ONLY_NOT_IMPORTED_OR_EXECUTED'})),
      dynamicFilesystemReads:{closed:false,uninvoked:OPEN_READS},
      dynamicCompilation:{executed:false,genericLoaderVerified:false,sites:[
        {source:HOST_ROOTS[0],method:'createUploadFlowFixtureAssembly',material:'GENERATED_ASSEMBLY',
          generatedSha256:assembly.manifest.sha256,inventoryRoot:ASSEMBLY},
        {source:'tests/helpers/package6-upload-flow-fixture.mjs',method:'loadUploadFlowFixtureSource',
          material:'GENERATED_SIX_FILE_FACTORY',inventoryRoot:factory.manifest.entry}]},
      missing:['PREIMPORT_HOST_PIN_ENFORCEMENT','DYNAMIC_FILESYSTEM_AND_SDK_DEPENDENCY_CLOSURE','NATIVE_HOST_ROUTING_AND_PROCESS_CLOSURE',
        'NATIVE_OBJECT_AND_DOCUMENT_DURABILITY','CONDITIONAL_DELETE_NATIVE_SEAM_QUALIFICATION','EXACT_EXECUTION_APPROVAL']});
  }catch{return deny();}
}
