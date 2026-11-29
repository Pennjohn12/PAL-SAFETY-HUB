import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import {
  CHUNK_CHARACTERS,
  SOURCE_BYTES,
  SOURCE_SHA256,
  buildCloudShellTransfer,
} from '../tools/package8-build-cloudshell-transfer.mjs';

test('builds a deterministic verified small-chunk Cloud Shell transfer', async () => {
  const source = await readFile(new URL('../tools/package8-staging-readonly-inventory.sh', import.meta.url));
  const manifest = buildCloudShellTransfer(source);

  assert.equal(manifest.sourceBytes, SOURCE_BYTES);
  assert.equal(manifest.sourceSha256, SOURCE_SHA256);
  assert.equal(manifest.chunkCharacters, CHUNK_CHARACTERS);
  assert.equal(manifest.chunkCount, 100);
  assert.equal(manifest.encodedCharacters, 51_032);
  assert.equal(manifest.encodedSha256, '6b778fc1be325d1dbe1c7da6760216972b946e97871c7e2705301c5b2a05f79d');
  assert.ok(manifest.chunks.slice(0, -1).every(({ characters }) => characters === CHUNK_CHARACTERS));
  assert.ok(manifest.chunks.at(-1).characters > 0);
  assert.ok(manifest.chunks.at(-1).characters <= CHUNK_CHARACTERS);
  assert.deepEqual(manifest.chunks.map(({ number }) => number), Array.from({ length: manifest.chunkCount }, (_, index) => index + 1));
  assert.ok(manifest.chunks.every(({ sha256 }) => /^[0-9a-f]{64}$/.test(sha256)));
  assert.equal(Buffer.from(manifest.chunks.map(({ data }) => data).join(''), 'base64').compare(source), 0);
  assert.equal(
    createHash('sha256').update(`${JSON.stringify(manifest)}\n`).digest('hex'),
    '07f086d180a6a2bf0b4853101c0bdd710da720d0a40c1e203e4990015a12e4c0',
  );
});

test('rejects changed, truncated, and CR-containing source before chunking', async () => {
  const source = await readFile(new URL('../tools/package8-staging-readonly-inventory.sh', import.meta.url));
  const changed = Buffer.from(source);
  changed[0] ^= 1;
  const withCr = Buffer.from(source);
  withCr[0] = 13;

  assert.throws(() => buildCloudShellTransfer(changed), /SHA-256 mismatch/);
  assert.throws(() => buildCloudShellTransfer(source.subarray(0, -1)), /byte count mismatch/);
  assert.throws(() => buildCloudShellTransfer(withCr), /SHA-256 mismatch/);
  assert.throws(() => buildCloudShellTransfer('not bytes'), /must be a Buffer/);
});
