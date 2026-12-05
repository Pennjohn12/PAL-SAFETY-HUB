import test from 'node:test';
import assert from 'node:assert/strict';
import {buildDocumentServerSource} from '../tools/package6-document-server-source.mjs';
import {documentNativeFixture} from './helpers/package6-document-native-fixture.mjs';
import {loadDocumentProviderSource,qualifyDocumentNativeProviders} from '../tools/package6-document-provider-qualifier.mjs';
const bundle=buildDocumentServerSource();
const fixture=()=>documentNativeFixture(bundle);
test('current complete source model qualifies three provider bindings/ten registrations/ten disabled denials and closes',async()=>{
  const f=fixture();assert.deepEqual(await qualifyDocumentNativeProviders(f.options),{nativeProviderBindings:3,routes:10,disabledCallableDenials:9,disabledScannerDenials:1,backendTouches:0,appsRemaining:0});
  assert.deepEqual(f.counts(),{terminated:1,deleted:1,registrations:10,apps:0});
});
test('self-consistent edited bundle cannot replace current pinned host closure',()=>{
  const changed=structuredClone(bundle);changed.files[changed.manifest.entry]+='\n// drift';
  assert.throws(()=>loadDocumentProviderSource(changed),/P6_DOCUMENT_PROVIDER_DENIED/);
});
test('private endpoint metadata drift is a registration failure, with closure separately preserved',async()=>{
  const f=fixture();f.tamper();await assert.rejects(qualifyDocumentNativeProviders(f.options),/^Error: P6_DOCUMENT_PROVIDER_PRIMARY_REGISTRATION\|CLOSURE_PASS$/);
  assert.deepEqual(f.counts(),{terminated:1,deleted:1,registrations:10,apps:0});
});
test('provider mismatch refuses registration and failure to close never masks the primary failure',async()=>{
  const f=fixture();f.mismatch();f.failTerminate();await assert.rejects(qualifyDocumentNativeProviders(f.options),/^Error: P6_DOCUMENT_PROVIDER_PRIMARY_PROVIDERS\|CLOSURE_FAILED$/);
  assert.deepEqual(f.counts(),{terminated:1,deleted:1,registrations:0,apps:0});
  const g=fixture();g.failTerminate();await assert.rejects(qualifyDocumentNativeProviders(g.options),/^Error: P6_DOCUMENT_PROVIDER_PRIMARY_NONE\|CLOSURE_FAILED$/);
});
