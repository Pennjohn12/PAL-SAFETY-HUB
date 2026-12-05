import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import {
  ARCHIVE_BYTES,
  ARCHIVE_SHA256,
  CHUNK_CHARACTERS,
  buildChunkManifest,
} from '../tools/package7-build-chunk-manifest.mjs';

test('builds a deterministic exact archive chunk manifest', async () => {
  const archive = await readFile(new URL('../.codex-package7-substage-runner-candidate.tgz', import.meta.url));
  const manifest = buildChunkManifest(archive);

  assert.equal(manifest.archiveBytes, ARCHIVE_BYTES);
  assert.equal(manifest.archiveSha256, ARCHIVE_SHA256);
  assert.equal(manifest.chunkCharacters, CHUNK_CHARACTERS);
  assert.equal(manifest.chunkCount, 33);
  assert.equal(manifest.encodedCharacters, 24_876);
  assert.equal(manifest.encodedSha256, '40d4692f366625021cb66511e72d0fb8d5e36ab91aeaa4520e647783fda1fb2a');
  assert.ok(manifest.chunks.slice(0, 32).every(({ characters }) => characters === 768));
  assert.equal(manifest.chunks.at(-1).characters, 300);
  assert.equal(manifest.chunks.map(({ data }) => data).join(''), archive.toString('base64'));
  assert.deepEqual(manifest.chunks.map(({ number }) => number), Array.from({ length: 33 }, (_, index) => index + 1));
  assert.deepEqual(
    manifest.chunks.map(({ fileName }) => fileName),
    Array.from({ length: 33 }, (_, index) => `chunk-${String(index + 1).padStart(3, '0')}.b64`),
  );
  assert.equal(
    createHash('sha256').update(`${JSON.stringify(manifest)}\n`).digest('hex'),
    '240809a5eff3a228a8ab00115f8e45d818a1b4d0ea51355a1fa5f987005b74ff',
  );
});

test('rejects an archive with the wrong bytes before producing chunks', async () => {
  const archive = await readFile(new URL('../.codex-package7-substage-runner-candidate.tgz', import.meta.url));
  const changed = Buffer.from(archive);
  changed[0] ^= 1;
  assert.throws(() => buildChunkManifest(changed), /SHA-256 mismatch/);
  assert.throws(() => buildChunkManifest(archive.subarray(0, -1)), /byte count mismatch/);
});
