import test from 'node:test';
import assert from 'node:assert/strict';
import {buildDocumentInitiationSource} from '../tools/package6-document-initiation-source.mjs';
import {qualifyDocumentInitiationNativeProviders,loadDocumentInitiationProviderSource} from '../tools/package6-document-initiation-provider-qualifier.mjs';
import {documentNativeFixture} from './helpers/package6-document-native-fixture.mjs';
const bundle=buildDocumentInitiationSource();
test('eleven-route qualifier model binds the upload method without invoking it and checks every disabled handler',async()=>{
  const f=documentNativeFixture(bundle);
  assert.deepEqual(await qualifyDocumentInitiationNativeProviders(f.options),{nativeProviderBindings:3,routes:11,disabledCallableDenials:10,disabledScannerDenials:1,backendTouches:0,appsRemaining:0});
  assert.deepEqual(f.counts(),{terminated:1,deleted:1,registrations:11,apps:0});
});
test('new initiation route metadata and complete current source are mandatory; failures still close',async()=>{
  const changed=structuredClone(bundle);changed.files[changed.manifest.entry]+='\n// drift';assert.throws(()=>loadDocumentInitiationProviderSource(changed));
  const f=documentNativeFixture(bundle),onCall=f.options.https.onCall;
  f.options.https.onCall=(settings,handler)=>onCall(settings.timeoutSeconds===60?{...settings,timeoutSeconds:30}:settings,handler);
  await assert.rejects(qualifyDocumentInitiationNativeProviders(f.options),/^Error: P6_DOCUMENT_PROVIDER_PRIMARY_REGISTRATION\|CLOSURE_PASS$/);
  assert.equal(f.counts().apps,0);
  const g=documentNativeFixture(bundle);g.failTerminate();await assert.rejects(qualifyDocumentInitiationNativeProviders(g.options),/^Error: P6_DOCUMENT_PROVIDER_PRIMARY_NONE\|CLOSURE_FAILED$/);
});
