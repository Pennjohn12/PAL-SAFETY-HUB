// SOURCE-ONLY preparation. Importing this module does not load Firebase, install,
// write artifacts, start processes, change rules, acquire credentials or contact a service.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {buildClientServerRulesCompatibility} from './package6-client-server-rules-compatibility.mjs';
import {createSensitiveSeparationRulesFixture} from '../tests/security-emulator/package6-sensitive-separation-rules-matrix.mjs';
const sha = value => createHash('sha256').update(value).digest('hex');
const fail = () => {throw Error('P6_SAME_VERSION_PROPOSAL_SOURCE_DRIFT');};
const freeze = value => {if(value && typeof value==='object'){for(const item of Object.values(value))freeze(item);Object.freeze(value);}return value;};
const root = fileURLToPath(new URL('../',import.meta.url));
export const PROPOSAL_PINS=freeze({
  'tools/package6-client-server-rules-compatibility.mjs':[9734,'c59405664d2be521853346baf3401ac255e2f79d8373e67d5c96fef2798cf121'],
  'tests/security-emulator/package6-sensitive-separation-rules-matrix.mjs':[7665,'70297b72da3c27b8d3b3f21368c37a6d6d7349cade75c4f38e719061380b73f1'],
  'tests/rules-affected-keys-fixture-ownership.mjs':[1063,'44e2435df69db5abb405718da605f39bc62050f256ba968fd288ca49fe328b1e'],
  'tests/security-emulator/pnpm-lock.yaml':[31326,'5466946ebd60ee8966ae6b4c02ef6f053decd53a630eacba8454ed1283f1f8b0'],
  'functions-employee-link/pnpm-lock.yaml':[76308,'cbf1501b370898767dc0e7178d7f46f5ecb62a4be96d1dcd3679c1460ec0d7ef']
});
export const SAME_VERSION='e96b265e1c1398b75c33ae71bcf6099910d03cf6ed48f57aeb3b9b953b0e4903';
export const REPAIRED_LOCK='eb607cc791c4e14b4d3897116ac7264c949d874669a8ab4f04ddc5c7da0b3df7';
export const SYNTHETIC_PROJECT='demo-pal-p6-same-version-r01';
export const FIXTURE_OWNER='p6-same-version-r01';
const temp='C:/Users/JVPAN/AppData/Local/Temp/';
const sdkRoot=temp+'pal-p6-same-version-sdk-r01', runRoot=temp+'pal-p6-same-version-rules-r01';
function readDisk(name){
  if(!Object.hasOwn(PROPOSAL_PINS,name))return fail();
  const file=path.join(root,name),stat=fs.lstatSync(file),relative=path.relative(fs.realpathSync(root),fs.realpathSync(file));
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>100000||relative.startsWith('..')||path.isAbsolute(relative))return fail();
  return fs.readFileSync(file);
}
function blocks(text,section){
  const marker='\n'+section+':\n';
  if(text.split(marker).length!==2)return fail();
  const start=text.indexOf(marker)+marker.length,end=section==='packages'?text.indexOf('\nsnapshots:\n'):text.length;
  if(end<=start)return fail();
  const part=text.slice(start,end),rows=[...part.matchAll(/^  (?:'([^']+)'|([^'\s][^'\n:]*)):(?: \{\})?$/gm)];
  if(!rows.length||part.slice(0,rows[0].index).trim())return fail();
  const result={};for(const [i,row] of rows.entries()){
    const name=row[1]||row[2];if(Object.hasOwn(result,name))return fail();
    result[name]=part.slice(row.index,rows[i+1]?.index??part.length).trimEnd()+'\n';
  }return result;
}
// Reconstruct precisely the historically repaired graph. Never resolve latest,
// reuse the stale backend pin, or replace the old retained candidate/receipt.
function repairedDependencyInputs(browser,backend){
  let lock=browser.split('\npackages:\n')[0]
    .replace('\nimporters:\n',"\noverrides:\n  '@grpc/grpc-js': 1.14.5\n\nimporters:\n")
    .replace('specifier: ^4.0.1','specifier: 4.0.1').replace('specifier: ^11.10.0','specifier: 11.10.0');
  for(const section of ['packages','snapshots']){
    const old=blocks(browser,section),trusted=blocks(backend,section);
    if(!Object.hasOwn(old,'@grpc/grpc-js@1.9.16'))return fail();
    delete old['@grpc/grpc-js@1.9.16'];
    for(const name of ['@grpc/grpc-js@1.14.5','@grpc/proto-loader@0.8.1','@js-sdsl/ordered-map@4.4.2']){
      let value=trusted[name];if(!value)return fail();
      if(section==='snapshots'){
        if(value.split('    optional: true\n').length!==2)return fail();
        value=value.replace('    optional: true\n','');
        if(value.trim().split('\n').length===1)value=value.trimEnd()+' {}\n';
      }old[name]=value;
    }
    if(section==='snapshots'){
      const name='@firebase/firestore@4.8.0(@firebase/app@0.13.2)',before="'@grpc/grpc-js': 1.9.16";
      if(old[name]?.split(before).length!==2)return fail();
      old[name]=old[name].replace(before,"'@grpc/grpc-js': 1.14.5");
    }
    lock+='\n'+section+':\n\n'+Object.keys(old).sort().map(name=>old[name]).join('\n');
  }
  if(Buffer.byteLength(lock)!==31895||sha(lock)!==REPAIRED_LOCK||Object.keys(blocks(lock,'packages')).length!==88
    ||(lock.match(/resolution: \{integrity: sha512-[A-Za-z0-9+/]+={0,2}\}/g)||[]).length!==88)return fail();
  return {
    'package.json':JSON.stringify({name:'pal-browser-grpc-isolated-probe',private:true,type:'module',dependencies:{'@firebase/rules-unit-testing':'4.0.1',firebase:'11.10.0'}},null,2)+'\n',
    'pnpm-workspace.yaml':"packages:\n  - .\noverrides:\n  '@grpc/grpc-js': 1.14.5\nstrictDepBuilds: true\nallowBuilds:\n  '@firebase/util@1.12.1': false\n  'protobufjs@7.6.6': false\n",
    'pnpm-lock.yaml':lock
  };
}
export function createSameVersionRulesFixture(){
  const base=createSensitiveSeparationRulesFixture(FIXTURE_OWNER),owner=base.owner;
  const extra=['outsider','disabled','unverified','missing-profile'].map(role=>({role,uid:'p6-'+role+'-'+owner,
    claims:{email:role+'@example.invalid',email_verified:role!=='unverified'}}));
  for(const actor of extra.filter(a=>a.role!=='missing-profile'))base.seeded.push(['users/'+actor.uid,{
    uid:actor.uid,email:actor.claims.email,name:'Synthetic',role:actor.role==='outsider'?'employee':'office',
    accessLevel:actor.role==='outsider'?'employee':'office',admin:false,isAdmin:false,disabled:actor.role==='disabled',
    accountState:'active',fixtureOwner:owner
  }]);
  const missingProfile='users/'+extra.find(a=>a.role==='missing-profile').uid;
  const firestorePaths=[...base.seeded.map(([p])=>p),...base.attempts.map(([p])=>p),missingProfile];
  const project=base.names.project.split('/')[1],intake=base.names.intake.split('/')[1],oldIntake=base.names.oldIntake.split('/')[1];
  const storagePaths=[...['docs','photos','dailyReports','jhaUploads'].map(folder=>`projects/${project}/${folder}/synthetic.txt`),
    `projects/${project}/dailyReports/report-${owner}/synthetic.txt`,
    `${base.names.employee}/certifications/synthetic.txt`,
    ...['certs','certUploads'].map(folder=>`newHireIntakes/${intake}/${folder}/synthetic.txt`),
    `newHireIntakes/${oldIntake}/payrollIdUploads/synthetic.txt`,
    `quarantine/newHireIntakes/${oldIntake}/payrollIdUploads/synthetic.txt`,
    `sensitivePayrollForms/${owner}/synthetic.txt`,
    `newHireIntakes/${intake}/certsExtra/synthetic.txt`];
  const actors=[{role:'anonymous',uid:null,claims:null},...base.actors,...extra];
  const storageCases=[];
  for(const actor of actors)for(const [index,p] of storagePaths.entries())for(const operation of ['read','write','delete']){
    const office=['office','reviewer','admin'].includes(actor.role);
    const member=office||['employee','foreman'].includes(actor.role);
    storageCases.push({actor:actor.role,path:p,operation,expected:operation!=='delete'&&index<8&&(office||(index<5&&member))?'ALLOW':'DENY'});
  }
  for(const p of storagePaths.slice(0,8))storageCases.push({actor:'office',path:p,operation:'write',contentType:'application/javascript',expected:'DENY'});
  if(firestorePaths.length!==28||new Set(firestorePaths).size!==28||storagePaths.length!==12||new Set(storagePaths).size!==12||storageCases.length!==368)return fail();
  return freeze({owner,actors,firestore:{seeded:base.seeded,attempts:base.attempts,paths:firestorePaths,missingProfile,
    names:base.names,existingMatrixActors:['anonymous',...base.actors.map(a=>a.role)],existingMatrixExpectedChecks:138,
    matrixSource:'tests/security-emulator/package6-sensitive-separation-rules-matrix.mjs',
    adaptation:'Use this snapshot rules and this new demo project, paired with Storage; do not invoke the historical runner.'},
    storage:{paths:storagePaths,seeded:storagePaths.map(p=>({path:p,body:'SYNTHETIC',contentType:'text/plain',customMetadata:{fixtureOwner:owner}})),cases:storageCases},
    exclusions:['Actual Auth/MFA or sign-in','Malware scanning (unsupported MIME denial is not a malware scan)',
      'Generation precondition or race/crash/restart acceptance','Full browser dependency graph','Deployed service identity, routes or traffic','All app workflows']});
}
export function buildSameVersionRunProposal(read=readDisk){
  const input={};const check=name=>{const bytes=read(name),[length,pin]=PROPOSAL_PINS[name];if(!Buffer.isBuffer(bytes)||bytes.length!==length||sha(bytes)!==pin)return fail();return bytes;};
  for(const name of Object.keys(PROPOSAL_PINS))input[name]=check(name);
  const snapshot=buildClientServerRulesCompatibility();if(snapshot.manifest.versionSha256!==SAME_VERSION)return fail();
  const dependencyFiles=repairedDependencyInputs(input['tests/security-emulator/pnpm-lock.yaml'].toString(),input['functions-employee-link/pnpm-lock.yaml'].toString());
  const fixture=createSameVersionRulesFixture();
  for(const name of Object.keys(input))if(!check(name).equals(input[name]))return fail();
  const dependencyPins=Object.entries(dependencyFiles).map(([name,value])=>({path:name,bytes:Buffer.byteLength(value),sha256:sha(value)}));
  const manifest={schemaVersion:1,state:'PREPARED_SOURCE_INPUTS_NOT_AN_EXECUTION_APPROVAL',approvalReady:false,executed:false,
    sourceVersion:SAME_VERSION,sourcePins:Object.entries(input).map(([name,value])=>({path:name,bytes:value.length,sha256:sha(value)})),
    snapshot:snapshot.manifest,dependencyPins,fixtureSha256:sha(JSON.stringify(fixture)),
    runtimeOwnership:'JR owns this new-prefix acquisition/supervisor/loader/matrix preparation and execution request; Duke retains the existing native host and release lane.',
    actionA:{name:'REACQUIRE_EXACT_SYNTHETIC_TEST_DEPENDENCIES_ONCE',state:'PREREQUISITE_NOT_AUTHORIZED_OR_RUN',root:sdkRoot,
      supervisor:'tools/package6-client-server-rules-dependencies-run.ps1',supervisorRoot:temp+'pal-p6-same-version-sdk-supervisor-r01',
      invocation:'Pinned PowerShell -NoProfile -File <supervisor> -ApprovedSameVersionDependencies -Executor CONTROL_ROOM -ExpectedSourceHash <approved supervisor SHA256>',
      reason:'Prior retained root is incomplete: missing installed package entrypoints, lockfiles, receipt and audit. Do not repair or overwrite it.',
      graph:{packageVersions:88,lockSha256:REPAIRED_LOCK,firebase:'11.10.0',rulesUnitTesting:'4.0.1',grpc:'1.14.5'},
      packageManager:{version:'11.19.0',archive:'output/package8-private-toolchain-8f275be/pnpm-11.19.0.tgz',bytes:8776044,
        sha256:'b9e49603540d04107b98e93917a30e6114970d403c23e40309a44ea9c2bca7fd',
        members:'output/package8-private-toolchain-8f275be/pnpm-files.json',membersSha256:'2fc10013c08b69ab483a1863a35c2c35cb3507846ad46d9f96fe6eefa5b8e66c'},
      nativeArgv:['<pinned-pnpm.mjs>','install','--frozen-lockfile','--ignore-scripts','--ignore-pnpmfile','--strict-peer-dependencies',
        '--verify-store-integrity','--fetch-retries=0','--pm-on-fail=error','--store-dir',sdkRoot+'/store','--cache-dir',sdkRoot+'/cache',
        '--registry','https://registry.npmjs.org/','--dir',sdkRoot+'/candidate'],
      network:'Only official npm registry package retrieval and one current advisory query; no credentials, app data or cloud project.',
      advisory:{method:'POST',url:'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk',packageNames:87,packageVersions:88,
        requestCapBytes:65536,responseCapBytes:2097152,timeoutMs:30000,retries:0,redirects:0},
      bounds:{wholeSupervisorMs:480000,installMs:180000,stdoutBytes:2097152,stderrBytes:2097152,automaticRetries:0},
      required:['Fresh absent owned root and supervisor root; no junction/reparse redirection. New folders allow only owner, SYSTEM and Administrators; existing permissions unchanged.',
        'Verify every cached package-manager member before execution',
        'Write exact dependency inputs exclusively, isolated home/store/cache and empty npmrc; no inherited credentials/proxy/options',
        'Current bounded advisory result for exact graph; historical no-advisories result is not current',
        'Verify frozen lock, installed package identity and entrypoint bytes; inventory retained files and generate new receipt without importing SDK. This is not SDK-source qualification.'],
      excluded:['SDK imports','Emulators','Browser','Auth/sign-in','Cloud APIs','Lifecycle scripts','Resolve/update graph','Modify existing installs','Cleanup/deletion']},
    actionB:{name:'ONE_COUPLED_FIRESTORE_STORAGE_SYNTHETIC_RULES_RUN',state:'NOT_RUNNABLE_UNTIL_NATIVE_PREPARATION_AND_ACTION_A',root:runRoot,
      projectId:SYNTHETIC_PROJECT,bucket:SYNTHETIC_PROJECT+'.appspot.com',host:'127.0.0.1',
      proposedPorts:{firestore:8097,firestoreWebsocket:9151,storage:9201,hub:4417},
      exactFixture:{firestoreSeeded:22,firestoreAttemptOnly:5,firestoreRequiredAbsent:1,firestoreSlots:28,storageObjects:12,
        storageBytesPerObject:9,storageSeedBytes:108,firestoreExpectedChecks:138,storageExpectedChecks:368},
      rules:{firestore:'candidate/firestore.p6.rules',storage:'candidate/storage.p6.rules'},
      modes:{rules:'Real SDK against paired local rules engines, only after new exact approval.',
        client:'Exact saved helper source with injected synthetic ports, not an actual signed-in browser.',
        server:'44-file host source and eight callable bindings pinned to same snapshot; NOT server SDK or HTTP execution.'},
      bounds:{supervisorMs:240000,matrixMs:120000,stdoutBytes:2097152,stderrBytes:2097152,automaticRetries:0},
      processContract:['New exact hashed supervisor, SDK loader and executable matrix are required; this proposal is not that supervisor.',
        'Reject occupied roots/listeners and any changed input before launch; no process adoption or broad process kill.',
        'Exact child executable/hash/arguments/start-time and descendant ownership with bounded output and shutdown.',
        'Pair Storage rules with this Firestore instance and its synthetic users/projects. No fallback to live Firestore.',
        'No emulator/JDK download; cached artifacts only after current source qualification. Fixed demo project; no inherited cloud credentials.',
        'No unrelated listener. Any necessary auxiliary listener must be enumerated and approved before launch.',
        'Fresh approval is consumed on invocation, including failure; no retry.'],
      cleanup:{requiresExplicitApproval:true,firestorePaths:fixture.firestore.paths,storagePaths:fixture.storage.paths,
        protocol:['Prove every exact fixture slot absent before seeding, journal only this attempt.',
          'Before deleting, read all slots through owned administrative ports and verify exact seeded/attempt values or expected object bytes, size and owner metadata.',
          'Delete only matching present manifest entries, then verify every slot absent. Never clear collections, buckets, roots or retained evidence.',
          'If identity/content/ownership is uncertain, preserve it and report cleanup incomplete. Stop only owned processes and preserve evidence.']},
      excluded:['Cloud/deploy/permission changes','Real data','Native browser','Actual sign-ins/MFA','Full document journey acceptance',
        'Generation/race/recovery proof','Configured rules adoption','Enabling routes or retention']},
    remaining:['JR must finish the new bounded native supervisor/SDK-loader/executable matrix; old runners stay untouched.',
      'Reacquisition and current dependency qualification need separately approved exact command and current advisory bounds.',
      'Recheck source/runtime pins, root absence and port availability immediately before any approved execution.',
      'Separately approve the one-run paired rules execution and its exact synthetic cleanup.',
      'Actual client/server/sign-in acceptance and rules adoption still remain after a successful synthetic rules run.'],
    permissions:{newAuthority:false,network:false,install:false,sdk:false,emulators:false,browser:false,cloud:false,cleanup:false,
      deployed:false,checklistComplete:false},
    runtimePins:{node:{bytes:86997320,sha256:'0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4'},
      powershell:{bytes:301360,sha256:'2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'},
      java:{bytes:50016,sha256:'1f41cc782de7ddd8824376568f9011413d710cf225047906106d2a01a0e3f7a9'},
      firestoreJar:{bytes:63634791,sha256:'9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d'},
      storageRulesJar:{bytes:52892936,sha256:'0cd52db6f6271d62078f805220706377c849220b73bd68aa27078d977df9c900'},
      firebaseCli:{bytes:229046258,sha256:'c426454c5f3681bb9b4c133799c15f180f5c4053507842e85ef52f890342c2d8'}}
  };
  return freeze({dependencyFiles,fixture,manifest,proposalSha256:sha(JSON.stringify(manifest))});
}
