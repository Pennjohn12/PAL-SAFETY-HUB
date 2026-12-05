import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmod, mkdtemp, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { buildChunkIndex, buildCloudShellTransfer } from '../tools/package8-build-cloudshell-transfer.mjs';

const receiver = await readFile(new URL('../tools/package8-cloudshell-receive.sh', import.meta.url), 'utf8');

test('receiver pins exact private paths and complete transfer evidence', () => {
  assert.match(receiver, /ROOT=\/tmp\/pal-p8-transfer-2e71a26/);
  assert.match(receiver, /TARGET=\/tmp\/pal-p8-processor-selftest-2e71a26-complete\.sh/);
  assert.match(receiver, /EXPECTED_INDEX_SHA=[0-9a-f]{64}/);
  assert.match(receiver, /EXPECTED_ENCODED_SHA=6b778fc1be325d1dbe1c7da6760216972b946e97871c7e2705301c5b2a05f79d/);
  assert.match(receiver, /EXPECTED_SOURCE_SHA=9cc5aeb9042166284f722032339d46014e66c9047ae618a680607f8e6ffe43e9/);
  assert.match(receiver, /\[\[ \$\{#index_lines\[@\]\} -eq 100 \]\]/);
  assert.match(receiver, /chunk-\{001\.\.100\}\.b64/);
  assert.match(receiver, /find "\$ROOT" -mindepth 1 -maxdepth 1 -printf/);
  assert.doesNotMatch(receiver, /find "\$ROOT"[^\n]+-type f/);
  assert.match(receiver, /! -e "\$SCRATCH" && ! -L "\$SCRATCH"/);
  assert.match(receiver, /set -C; : > "\$JOINED"/);
  assert.match(receiver, /set -C; : > "\$DECODED"/);
  assert.match(receiver, /scratch_names.*source\.b64 source\.decoded/s);
});

test('receiver verifies each chunk and only promotes after complete strict validation', () => {
  assert.match(receiver, /BASH_REMATCH\[1\].*ordinal/);
  assert.match(receiver, /wc -c < "\$file"/);
  assert.match(receiver, /sha256sum -- "\$file"/);
  assert.match(receiver, /tr -d 'A-Za-z0-9\+\/=\'/);
  assert.match(receiver, /wc -c < "\$JOINED".*51032/s);
  assert.match(receiver, /base64 --decode/);
  assert.match(receiver, /wc -c < "\$DECODED".*38272/s);
  assert.match(receiver, /tr -cd '\\r'/);
  assert.match(receiver, /bash -n "\$DECODED"/);
  assert.ok(receiver.indexOf('mv -n -- "$DECODED" "$TARGET"') > receiver.indexOf('bash -n "$DECODED"'));
  assert.match(receiver, /mv -n -- "\$DECODED" "\$TARGET"[\s\S]+! -e "\$DECODED" && ! -L "\$DECODED"/);
  assert.doesNotMatch(receiver, /eval|source\s|curl|wget|gcloud|firebase|rm\s+-rf/);
});

test('receiver reconstructs exact chunks and rejects a changed chunk before promotion', async () => {
  const gitBash = 'C:\\Program Files\\Git\\bin\\bash.exe';
  const source = await readFile(new URL('../tools/package8-staging-readonly-inventory.sh', import.meta.url));
  const manifest = buildCloudShellTransfer(source);
  const root = await mkdtemp(path.join(tmpdir(), 'pal-p8-receive-'));
  const transfer = path.join(root, 'transfer').replaceAll('\\', '/');
  const target = path.join(root, 'complete.sh').replaceAll('\\', '/');
  const adapted = receiver
    .replace('ROOT=/tmp/pal-p8-transfer-2e71a26', `ROOT='${transfer}'`)
    .replace('TARGET=/tmp/pal-p8-processor-selftest-2e71a26-complete.sh', `TARGET='${target}'`)
    // Git Bash on Windows does not expose Linux ownership/mode semantics; those
    // exact production gates are statically pinned above and run in Cloud Shell.
    .split('\n').filter((line) => !line.includes('stat -c')).join('\n');
  const receiverPath = path.join(root, 'receive.sh');

  try {
    await mkdir(path.join(root, 'transfer'), { mode: 0o700 });
    await writeFile(path.join(root, 'transfer', 'chunk-index.txt'), buildChunkIndex(manifest), { mode: 0o600 });
    for (const chunk of manifest.chunks) {
      await writeFile(path.join(root, 'transfer', `chunk-${String(chunk.number).padStart(3, '0')}.b64`), chunk.data, { mode: 0o600 });
    }
    await writeFile(receiverPath, adapted, { mode: 0o700 });
    await chmod(receiverPath, 0o700);
    const output = execFileSync(gitBash, [receiverPath], { encoding: 'utf8', windowsHide: true });
    assert.equal(output, 'P8_TRANSFER_VERIFY_PASS\n');
    assert.equal(createHash('sha256').update(await readFile(path.join(root, 'complete.sh'))).digest('hex'), manifest.sourceSha256);

    await rm(path.join(root, 'complete.sh'));
    const changedPath = path.join(root, 'transfer', 'chunk-050.b64');
    const changed = await readFile(changedPath, 'utf8');
    await writeFile(changedPath, `${changed.slice(0, -1)}${changed.endsWith('A') ? 'B' : 'A'}`, { mode: 0o600 });
    assert.throws(() => execFileSync(gitBash, [receiverPath], { encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }));
    await assert.rejects(readFile(path.join(root, 'complete.sh')));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('receiver rejects extra directories and links before scratch creation or promotion', async () => {
  const gitBash = 'C:\\Program Files\\Git\\bin\\bash.exe';
  const source = await readFile(new URL('../tools/package8-staging-readonly-inventory.sh', import.meta.url));
  const manifest = buildCloudShellTransfer(source);
  const root = await mkdtemp(path.join(tmpdir(), 'pal-p8-receive-extra-'));
  const transferNative = path.join(root, 'transfer');
  const transfer = transferNative.replaceAll('\\', '/');
  const targetNative = path.join(root, 'complete.sh');
  const target = targetNative.replaceAll('\\', '/');
  const adapted = receiver
    .replace('ROOT=/tmp/pal-p8-transfer-2e71a26', `ROOT='${transfer}'`)
    .replace('TARGET=/tmp/pal-p8-processor-selftest-2e71a26-complete.sh', `TARGET='${target}'`)
    .split('\n').filter((line) => !line.includes('stat -c')).join('\n');
  const receiverPath = path.join(root, 'receive.sh');

  try {
    await mkdir(transferNative, { mode: 0o700 });
    await writeFile(path.join(transferNative, 'chunk-index.txt'), buildChunkIndex(manifest), { mode: 0o600 });
    for (const chunk of manifest.chunks) {
      await writeFile(path.join(transferNative, `chunk-${String(chunk.number).padStart(3, '0')}.b64`), chunk.data, { mode: 0o600 });
    }
    await writeFile(receiverPath, adapted, { mode: 0o700 });
    await mkdir(path.join(transferNative, 'unexpected'));
    assert.throws(() => execFileSync(gitBash, [receiverPath], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true }));
    await assert.rejects(readFile(targetNative));
    await rm(path.join(transferNative, 'unexpected'), { recursive: true });

    try {
      await symlink(path.join(transferNative, 'chunk-001.b64'), path.join(transferNative, 'unexpected-link'));
      assert.throws(() => execFileSync(gitBash, [receiverPath], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true }));
      await assert.rejects(readFile(targetNative));
      await rm(path.join(transferNative, 'unexpected-link'));
    } catch (error) {
      if (error?.code !== 'EPERM') throw error;
    }

    await mkdir(path.join(transferNative, 'work'));
    await writeFile(path.join(transferNative, 'work', 'source.b64'), 'collision');
    assert.throws(() => execFileSync(gitBash, [receiverPath], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true }));
    await assert.rejects(readFile(targetNative));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
