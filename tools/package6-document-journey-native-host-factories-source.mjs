// Same-version generated factory extension, not a loader or runnable native host.
import {buildDocumentLockRuntimeSource} from './package6-document-lock-runtime-source.mjs';
import {buildDocumentJourneyTransportSource} from './package6-document-journey-transport-source.mjs';
import {createHash} from 'node:crypto';
export function buildDocumentJourneyNativeHostFactoriesSource(){
 const prior=buildDocumentLockRuntimeSource(),transport=buildDocumentJourneyTransportSource();
 const entry='package6-document-journey-native-factories.generated.mjs';
 const source=`import {createDocumentLockFactories} from './${prior.manifest.factoryEntry}';
import {prepareDocumentFlowRuntimePlan} from './package6-document-flow-runtime-plan.mjs';
import {createDocumentFlowJournal} from './package6-document-flow-runtime-journal.mjs';
import {createDocumentJourneyTransportGuard} from './package6-document-journey-transport.generated.mjs';
export function createDocumentJourneyNativeFactories(){return Object.freeze({...createDocumentLockFactories(),
  prepareSeedPlan:prepareDocumentFlowRuntimePlan,createSeedJournal:createDocumentFlowJournal,
  createTransport:createDocumentJourneyTransportGuard});}
`;
 const planName='package6-document-flow-runtime-plan.mjs';
 const oldRoot="'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-lock-flow-' + owner + '/OWNED_PATHS.ndjson'";
 if(prior.files[planName].split(oldRoot).length!==2)throw Error('P6_JOURNEY_FACTORY_ROOT_DENIED');
 // Same generated module preserves private WeakSet admission for both journals.
 const planSource=prior.files[planName].replace(oldRoot,"'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r01/OWNED_PATHS.ndjson'");
 const files=Object.freeze({...prior.files,[planName]:planSource,'package6-document-journey-transport.generated.mjs':transport.source,[entry]:source});
 return Object.freeze({files,bundle:prior.bundle,manifest:Object.freeze({...prior.manifest,factoryEntry:entry,transport:transport.manifest,
  files:Object.freeze(Object.entries(files).map(([name,value])=>Object.freeze({name,bytes:Buffer.byteLength(value),sha256:createHash('sha256').update(value).digest('hex')}))),
  scope:'CANONICAL_NATIVE_CONTROLLER_FACTORIES_SEPARATE_FOUNDATION_SEED_JOURNAL',
  journalRoot:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r01',
  nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false})});
}
