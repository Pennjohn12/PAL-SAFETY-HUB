// Inactive fixture entry. No SDK import, app/client initialization or runtime
// port invocation on import. Construction is ONLY for a separately approved
// host with pinned imports and owned ports; tests use memory ports exclusively.
import assert from 'node:assert/strict';
import {isDeepStrictEqual} from 'node:util';
import {buildUploadFlowRuntimeAssemblySource} from './package6-upload-flow-runtime-assembly-source.mjs';
import {cleanupOwnedManifest} from '../tests/rules-affected-keys-fixture-ownership.mjs';
import * as policy from './package6-upload-flow-runtime-plan.mjs';
import {bindUploadFlowOwnedReadback} from './package6-upload-flow-runtime-owned-readback.mjs';
import {checkUploadFlowCopyReadback} from './package6-upload-flow-runtime-object-readback.mjs';
import {prepareUploadOwnedDeleteRequests} from './package6-upload-flow-runtime-delete-contract.mjs';
import {createUploadFlowObjectLifecycle} from './package6-upload-flow-runtime-object-lifecycle.mjs';
import {bindUploadFlowOwnedDelete} from './package6-upload-flow-runtime-owned-delete.mjs';
import {observeUploadFlowFirestoreRoute} from './package6-upload-flow-runtime-firestore-route.mjs';
const contexts=new WeakMap();
export function createUploadFlowFixtureAssembly(ports){
  // No caller source, module resolver or import replacements are accepted.
  // The three derivation builders enforce their exact exemplar pins. A future
  // executable host must ALSO pin this entry and its full imported corpus
  // before import; generation is not a substitute for that host boundary.
  const selected={};
  try{
    if(!ports||![Object.prototype,null].includes(Object.getPrototypeOf(ports)))throw Error();
    for(const key of ['owner','nowMillis','Timestamp','db','env','fromProto','io','isServerTimestamp','isIncrement','isDelete']){
      const descriptor=Object.getOwnPropertyDescriptor(ports,key);if(!descriptor?.enumerable||!Object.hasOwn(descriptor,'value'))throw Error();selected[key]=descriptor.value;
    }
  }catch{throw Error('P6_UPLOAD_ENTRY_PORTS_DENIED');}
  const built=buildUploadFlowRuntimeAssemblySource();
  const bindings={assert,isDeepStrictEqual,cleanupOwnedManifest,...policy,bindUploadFlowOwnedReadback,
    checkUploadFlowCopyReadback,prepareUploadOwnedDeleteRequests,createUploadFlowObjectLifecycle,bindUploadFlowOwnedDelete};
  const body=built.source.replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,'');
  const create=new Function(...Object.keys(bindings),body+'\nreturn createUploadFlowRuntimeAssembly;')(...Object.values(bindings));
  const assembly=create(selected);contexts.set(assembly,Object.freeze({db:selected.db,env:selected.env}));return assembly;
}
export function observeUploadFlowFixtureHostRoute(assembly,FirestoreType){
  const context=contexts.get(assembly);if(!context)throw Error('P6_UPLOAD_ENTRY_CONTEXT_DENIED');
  // This observes the SAME client supplied at construction, never a separate
  // caller-chosen decoy. It still does not attest real sockets or environment.
  return observeUploadFlowFirestoreRoute({...context,FirestoreType});
}
