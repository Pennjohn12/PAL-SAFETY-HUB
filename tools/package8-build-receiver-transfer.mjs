import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

export const RECEIVER_NAME = 'tools/package8-cloudshell-receive.sh';
export const RECEIVER_BYTES = 4_047;
export const RECEIVER_SHA256 = 'ac1c7f9d96eae8e0711945d432d84e0a12c5b915bfd1a8ee069e84a747b8cc11';
export const RECEIVER_CHUNK_CHARACTERS = 256;

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

export function buildReceiverTransfer(receiver) {
  if (!Buffer.isBuffer(receiver)) throw new TypeError('receiver must be a Buffer');
  if (receiver.length !== RECEIVER_BYTES) throw new Error('receiver byte count mismatch');
  if (sha256(receiver) !== RECEIVER_SHA256) throw new Error('receiver SHA-256 mismatch');
  if (receiver.includes(13)) throw new Error('receiver must be LF-only');
  const encoded = receiver.toString('base64');
  const chunks = [];
  for (let offset = 0; offset < encoded.length; offset += RECEIVER_CHUNK_CHARACTERS) {
    const data = encoded.slice(offset, offset + RECEIVER_CHUNK_CHARACTERS);
    chunks.push({
      number: chunks.length + 1,
      characters: data.length,
      sha256: sha256(Buffer.from(data, 'ascii')),
      data,
    });
  }
  return {
    schema: 'pal-package8-receiver-base64-transfer-v1',
    receiverBytes: RECEIVER_BYTES,
    receiverSha256: RECEIVER_SHA256,
    encodedCharacters: encoded.length,
    encodedSha256: sha256(Buffer.from(encoded, 'ascii')),
    chunkCharacters: RECEIVER_CHUNK_CHARACTERS,
    chunkCount: chunks.length,
    chunks,
  };
}

export function buildBootstrapCommands(manifest, options = {}) {
  if (manifest?.schema !== 'pal-package8-receiver-base64-transfer-v1') throw new Error('manifest schema mismatch');
  if (!Array.isArray(manifest.chunks) || manifest.chunks.length !== 22) throw new Error('manifest chunks mismatch');
  const root = options.root ?? '/tmp/pal-p8-receiver-bootstrap-cb80eaa';
  const target = options.target ?? '/tmp/pal-p8-cloudshell-receive-cb80eaa-complete.sh';
  if (!root.startsWith('/') || !target.startsWith('/') || root.includes("'") || target.includes("'")) throw new Error('unsafe bootstrap path');
  const fail = 'echo P8_BOOTSTRAP_FAIL; false';
  const commands = [
    `r='${root}'; t='${target}'; test ! -e "$r" && test ! -L "$r" && test ! -e "$t" && test ! -L "$t" && umask 077 && mkdir -m 700 -- "$r" && test "$(realpath -e -- "$r")" = "$r" && test -d "$r" && test ! -L "$r" && test "$(stat -c %u -- "$r")" = "$(id -u)" && test "$(stat -c %a -- "$r")" = 700 && echo P8_BOOTSTRAP_ROOT_PASS || { ${fail}; }`,
  ];
  for (const chunk of manifest.chunks) {
    const ordinal = String(chunk.number).padStart(3, '0');
    const file = `${root}/receiver-${ordinal}.b64`;
    commands.push(`f='${file}'; test ! -e "$f" && test ! -L "$f" && ( set -C; printf '%s' '${chunk.data}' > "$f" ) && chmod 600 -- "$f" && test "$(realpath -e -- "$f")" = "$f" && test -f "$f" && test ! -L "$f" && test "$(stat -c %u -- "$f")" = "$(id -u)" && test "$(stat -c %a -- "$f")" = 600 && test "$(wc -c < "$f" | tr -d ' ')" = ${chunk.characters} && test "$(sha256sum -- "$f" | cut -d' ' -f1)" = ${chunk.sha256} && test -z "$(LC_ALL=C tr -d 'A-Za-z0-9+/=' < "$f")" && echo P8_BOOTSTRAP_CHUNK_${ordinal}_PASS || { ${fail}; }`);
  }
  commands.push(`r='${root}'; expected=$(printf 'receiver-%03d.b64\\n' $(seq 1 22)); actual=$(find "$r" -mindepth 1 -maxdepth 1 -printf '%f\\n' | sort); test "$actual" = "$expected" && echo P8_BOOTSTRAP_INVENTORY_PASS || { ${fail}; }`);
  commands.push(`r='${root}'; j="$r/receiver.joined"; test ! -e "$j" && test ! -L "$j" && ( set -C; : > "$j" ) && chmod 600 -- "$j" && test "$(realpath -e -- "$j")" = "$j" && test -f "$j" && test ! -L "$j" && test "$(stat -c %u -- "$j")" = "$(id -u)" && test "$(stat -c %a -- "$j")" = 600 && cat "$r"/receiver-{001..022}.b64 >> "$j" && test "$(realpath -e -- "$j")" = "$j" && test -f "$j" && test ! -L "$j" && test "$(stat -c %u -- "$j")" = "$(id -u)" && test "$(stat -c %a -- "$j")" = 600 && test "$(wc -c < "$j" | tr -d ' ')" = 5396 && test "$(sha256sum -- "$j" | cut -d' ' -f1)" = 1cae67a34349f2fdedaf141b4eaeffcb7398a98704a49cdfb87599fe14533920 && echo P8_BOOTSTRAP_JOIN_PASS || { ${fail}; }`);
  commands.push(`r='${root}'; j="$r/receiver.joined"; d="$r/receiver.decoded"; t='${target}'; test ! -e "$d" && test ! -L "$d" && ( set -C; : > "$d" ) && chmod 600 -- "$d" && test "$(realpath -e -- "$d")" = "$d" && test -f "$d" && test ! -L "$d" && test "$(stat -c %u -- "$d")" = "$(id -u)" && test "$(stat -c %a -- "$d")" = 600 && base64 --decode -- "$j" | dd of="$d" conv=notrunc status=none && test "$(realpath -e -- "$d")" = "$d" && test -f "$d" && test ! -L "$d" && test "$(stat -c %u -- "$d")" = "$(id -u)" && test "$(stat -c %a -- "$d")" = 600 && test "$(wc -c < "$d" | tr -d ' ')" = 4047 && test "$(sha256sum -- "$d" | cut -d' ' -f1)" = ac1c7f9d96eae8e0711945d432d84e0a12c5b915bfd1a8ee069e84a747b8cc11 && test "$(LC_ALL=C tr -cd '\\r' < "$d" | wc -c | tr -d ' ')" = 0 && bash -n "$d" && mv -n -- "$d" "$t" && test ! -e "$d" && test ! -L "$d" && chmod 600 -- "$t" && test "$(realpath -e -- "$t")" = "$t" && test -f "$t" && test ! -L "$t" && test "$(stat -c %u -- "$t")" = "$(id -u)" && test "$(stat -c %a -- "$t")" = 600 && test "$(sha256sum -- "$t" | cut -d' ' -f1)" = ac1c7f9d96eae8e0711945d432d84e0a12c5b915bfd1a8ee069e84a747b8cc11 && echo P8_BOOTSTRAP_VERIFY_PASS || { ${fail}; }`);
  return `${commands.join('\n')}\n`;
}

async function main() {
  const toolDirectory = path.dirname(fileURLToPath(import.meta.url));
  const receiverPath = path.resolve(toolDirectory, '..', RECEIVER_NAME);
  const manifest = buildReceiverTransfer(await readFile(receiverPath));
  if (process.argv[2] === '--commands') process.stdout.write(buildBootstrapCommands(manifest));
  else process.stdout.write(`${JSON.stringify(manifest)}\n`);
}

if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) await main();
