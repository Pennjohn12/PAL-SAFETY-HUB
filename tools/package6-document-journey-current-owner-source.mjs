// Source-only current-host composition. No SDK, materialization or execution.
import {createHash} from 'node:crypto';
import fs from 'node:fs';
import {buildDocumentCertificationSource} from './package6-document-certification-source.mjs';
import {buildDocumentJourneyNativeHostFactoriesSource} from './package6-document-journey-native-host-factories-source.mjs';
import {buildDocumentJourneyR02ControllerSource} from './package6-document-journey-r02-controller-source.mjs';
import {buildDocumentJourneyAdjacentOwnedSource} from './package6-document-journey-adjacent-owned-source.mjs';
import {buildDocumentJourneyR02SupportSource} from './package6-document-journey-r02-support-source.mjs';
import {buildDocumentJourneyBigIntIoSource} from './package6-document-journey-bigint-io-source.mjs';
const old='f345046c620d2ccf1cfd090fde1d5edf4a2279ad4f34098ba267af0a970bc446';
export const CURRENT_JOURNEY_BUNDLE='4488b3135a1206e7b109ba281b3910568138ba630719f91f5bb5c9cba6c215b1';
const hash=s=>createHash('sha256').update(s).digest('hex');
const once=(s,a,b)=>{if(s.split(a).length!==2)throw Error('P6_CURRENT_OWNER_SOURCE_SHAPE');return s.replace(a,()=>b);};
export function buildDocumentJourneyCurrentOwnerSource(){
 const prior=buildDocumentJourneyNativeHostFactoriesSource(),bundle=buildDocumentCertificationSource();
 if(hash(JSON.stringify(prior.bundle))!==old||hash(JSON.stringify(bundle))!==CURRENT_JOURNEY_BUNDLE)throw Error('P6_CURRENT_OWNER_BUNDLE');
 const files={...prior.files};
 // Plan identity must change in its one shared module, preserving its WeakSet.
 const plan='package6-document-flow-runtime-plan.mjs';
 files[plan]=once(files[plan],old,CURRENT_JOURNEY_BUNDLE);
 files[plan]=once(files[plan],'pal-p6-document-journey-runtime-r01','pal-p6-document-journey-current-source-only');
 let controller=buildDocumentJourneyR02ControllerSource().source;
 controller=once(controller,"import {LOCK_RUNTIME_BUNDLE} from './package6-document-lock-runtime-source.mjs';",`const LOCK_RUNTIME_BUNDLE='${CURRENT_JOURNEY_BUNDLE}';`);
 files['package6-document-journey-native-controller.mjs']=controller;
 let owner=buildDocumentJourneyAdjacentOwnedSource().source;
 owner=once(owner,'employeeUid,actorIo}=input;','employeeUid,actorIo,report=()=>{}}=input;');
 owner=once(owner," const proto=Object.getPrototypeOf(db)"," if(typeof report!=='function'||types.isProxy(report))throw deny();\n const proto=Object.getPrototypeOf(db)");
 owner=once(owner,' function reference(path){',' function reportPhase(value){scope();report(value);scope();}\n function reference(path){');
 for(const phase of ['ACTOR_PREPARE','ACTOR_SEED','CANONICAL_PREPARE','READY'])owner=once(owner,`phase='${phase}';`,`phase='${phase}';reportPhase(phase);`);
 files['package6-document-journey-native-owned.mjs']=owner;
 const actor=fs.readFileSync(new URL('./package6-document-journey-actor-ledger.mjs',import.meta.url));
 if(hash(actor)!=='6abfa97d78b6f486ed964b9aae4d071fda3a780a08cf97fe315f30e9320d7811')throw Error('P6_CURRENT_ACTOR_PIN');
 files['package6-document-journey-actor-ledger.mjs']=once(actor.toString('utf8'),"import {LOCK_RUNTIME_BUNDLE} from './package6-document-lock-runtime-source.mjs';",`const LOCK_RUNTIME_BUNDLE='${CURRENT_JOURNEY_BUNDLE}';`);
 let runner=buildDocumentJourneyR02SupportSource().files['package6-document-journey-native-direct-runner.mjs'];
 runner=once(runner,"import {buildDocumentDownloadLockSource} from './package6-document-download-lock-source.mjs';","import {buildDocumentCertificationSource as buildDocumentDownloadLockSource} from './package6-document-certification-source.mjs';");
 files['package6-document-journey-native-direct-runner.mjs']=runner;
 for(const [name,source]of Object.entries(buildDocumentJourneyBigIntIoSource().files))files[name]=once(source,'pal-p6-document-journey-runtime-r03','pal-p6-document-journey-current-source-only');
 return Object.freeze({files:Object.freeze(files),bundle,manifest:Object.freeze({factoryEntry:prior.manifest.factoryEntry,
  bundleSha256:CURRENT_JOURNEY_BUNDLE,hostEntry:bundle.manifest.entry,hostFiles:47,hostRoutes:14,
  canonicalApplicationWrites:31,canonicalPaths:13,auditPaths:8,actorCreates:3,intakeSeedWrites:1,
  certificationRouteExercised:false,nativeSourceIoIntegrated:false,
  files:Object.freeze(Object.entries(files).map(([name,s])=>Object.freeze({name,bytes:Buffer.byteLength(s),sha256:hash(s)}))),
  executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,processShutdownProven:false})});
}
