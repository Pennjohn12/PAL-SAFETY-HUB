import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

export const SOURCE_NAME = 'tools/package8-staging-readonly-inventory.sh';
export const SOURCE_BYTES = 38_272;
export const SOURCE_SHA256 = '9cc5aeb9042166284f722032339d46014e66c9047ae618a680607f8e6ffe43e9';
export const CHUNK_CHARACTERS = 512;

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

export function buildCloudShellTransfer(source) {
  if (!Buffer.isBuffer(source)) throw new TypeError('source must be a Buffer');
  if (source.length !== SOURCE_BYTES) throw new Error('source byte count mismatch');
  if (sha256(source) !== SOURCE_SHA256) throw new Error('source SHA-256 mismatch');
  if (source.includes(13)) throw new Error('source must be LF-only');

  const encoded = source.toString('base64');
  const chunks = [];
  for (let offset = 0; offset < encoded.length; offset += CHUNK_CHARACTERS) {
    const data = encoded.slice(offset, offset + CHUNK_CHARACTERS);
    chunks.push({
      number: chunks.length + 1,
      characters: data.length,
      sha256: sha256(Buffer.from(data, 'ascii')),
      data,
    });
  }

  return {
    schema: 'pal-package8-cloudshell-base64-transfer-v1',
    source: SOURCE_NAME,
    sourceBytes: SOURCE_BYTES,
    sourceSha256: SOURCE_SHA256,
    encoding: 'base64',
    encodedCharacters: encoded.length,
    encodedSha256: sha256(Buffer.from(encoded, 'ascii')),
    chunkCharacters: CHUNK_CHARACTERS,
    chunkCount: chunks.length,
    chunks,
  };
}

export function buildChunkIndex(manifest) {
  if (manifest?.schema !== 'pal-package8-cloudshell-base64-transfer-v1') throw new Error('manifest schema mismatch');
  if (!Array.isArray(manifest.chunks) || manifest.chunks.length !== manifest.chunkCount) throw new Error('manifest chunks mismatch');
  return `${manifest.chunks.map(({ number, characters, sha256 }) =>
    `${String(number).padStart(3, '0')} ${characters} ${sha256}`).join('\n')}\n`;
}

async function main() {
  const toolDirectory = path.dirname(fileURLToPath(import.meta.url));
  const sourcePath = path.resolve(toolDirectory, '..', SOURCE_NAME);
  const manifest = buildCloudShellTransfer(await readFile(sourcePath));
  if (process.argv[2] === '--index') process.stdout.write(buildChunkIndex(manifest));
  else process.stdout.write(`${JSON.stringify(manifest)}\n`);
}

if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) {
  await main();
}
