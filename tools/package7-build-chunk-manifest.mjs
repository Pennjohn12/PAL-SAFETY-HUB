import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

export const ARCHIVE_NAME = '.codex-package7-substage-runner-candidate.tgz';
export const ARCHIVE_BYTES = 18_655;
export const ARCHIVE_SHA256 = 'ad00d0aed03b114240825f09cfb51e9ba7ff87c3b4470fc178b8874e2efc8805';
export const CHUNK_CHARACTERS = 768;

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

export function buildChunkManifest(archive) {
  if (!Buffer.isBuffer(archive)) throw new TypeError('archive must be a Buffer');
  if (archive.length !== ARCHIVE_BYTES) throw new Error('archive byte count mismatch');
  if (sha256(archive) !== ARCHIVE_SHA256) throw new Error('archive SHA-256 mismatch');

  const encoded = archive.toString('base64');
  const chunks = [];
  for (let offset = 0; offset < encoded.length; offset += CHUNK_CHARACTERS) {
    const data = encoded.slice(offset, offset + CHUNK_CHARACTERS);
    const number = chunks.length + 1;
    chunks.push({
      number,
      fileName: `chunk-${String(number).padStart(3, '0')}.b64`,
      characters: data.length,
      sha256: sha256(Buffer.from(data, 'ascii')),
      data,
    });
  }

  return {
    schema: 'pal-package7-base64-transfer-v1',
    source: ARCHIVE_NAME,
    archiveBytes: archive.length,
    archiveSha256: ARCHIVE_SHA256,
    encoding: 'base64',
    encodedCharacters: encoded.length,
    encodedSha256: sha256(Buffer.from(encoded, 'ascii')),
    chunkCharacters: CHUNK_CHARACTERS,
    chunkCount: chunks.length,
    chunks,
  };
}

async function main() {
  const scriptDirectory = path.dirname(fileURLToPath(import.meta.url));
  const archivePath = path.resolve(scriptDirectory, '..', ARCHIVE_NAME);
  const manifest = buildChunkManifest(await readFile(archivePath));
  process.stdout.write(`${JSON.stringify(manifest)}\n`);
}

if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) {
  await main();
}
