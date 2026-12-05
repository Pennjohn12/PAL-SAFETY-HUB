// Source identity and fixture admission only. The unchanged six-case driver is
// not rerun here; no SDK, browser, process, network or database is constructed.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {loadConnectedAuthoringSource,CONNECTED_AUTHORING_SOURCE_VERSION} from './security-emulator/connected-authoring-r03-source-loader.mjs';
import {connectedAuthoringFixture,CONNECTED_AUTHORING_CASES} from './security-emulator/connected-authoring-r03-matrix.mjs';
const bytes=fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_R06.json',import.meta.url));

test('R03 accepts the exact combined delivery and keeps the bounded authoring fixture',()=>{
  const source=loadConnectedAuthoringSource(bytes),fixture=connectedAuthoringFixture('revision-6a1438c90b2d48c5a21f7dc49386e0b1',source);
  assert.equal(source.sourceVersion,CONNECTED_AUTHORING_SOURCE_VERSION);
  assert.equal(fixture.manifest.length,14);assert.equal(new Set(fixture.manifest).size,14);
  assert.equal(CONNECTED_AUTHORING_CASES.length,6);assert.equal(typeof source.factory,'function');
});

test('R03 rejects withdrawn R05 bytes and changed R06 browser evidence before handler construction',()=>{
  const old=fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_R05.json',import.meta.url));
  assert.throws(()=>loadConnectedAuthoringSource(old),/SOURCE_DENIED/);
  const changed=JSON.parse(bytes);changed.browserFiles['assets/js/daily-safety-signoff-page.js']+='\n';
  assert.throws(()=>loadConnectedAuthoringSource(Buffer.from(JSON.stringify(changed,null,2)+'\n')),/SOURCE_DENIED/);
});
