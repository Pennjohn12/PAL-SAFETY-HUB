import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  RECEIVER_BYTES,
  RECEIVER_CHUNK_CHARACTERS,
  RECEIVER_SHA256,
  buildBootstrapCommands,
  buildReceiverTransfer,
} from '../tools/package8-build-receiver-transfer.mjs';

test('builds exact small chunks for the reviewed Cloud Shell receiver', async () => {
  const receiver = await readFile(new URL('../tools/package8-cloudshell-receive.sh', import.meta.url));
  const manifest = buildReceiverTransfer(receiver);
  assert.equal(manifest.receiverBytes, RECEIVER_BYTES);
  assert.equal(manifest.receiverSha256, RECEIVER_SHA256);
  assert.equal(manifest.chunkCharacters, RECEIVER_CHUNK_CHARACTERS);
  assert.equal(manifest.chunkCount, 22);
  assert.equal(manifest.encodedCharacters, 5_396);
  assert.equal(manifest.encodedSha256, '1cae67a34349f2fdedaf141b4eaeffcb7398a98704a49cdfb87599fe14533920');
  assert.ok(manifest.chunks.slice(0, -1).every(({ characters }) => characters === 256));
  assert.equal(manifest.chunks.at(-1).characters, 20);
  assert.deepEqual(manifest.chunks.map(({ number }) => number), Array.from({ length: 22 }, (_, index) => index + 1));
  assert.ok(manifest.chunks.every(({ sha256 }) => /^[0-9a-f]{64}$/.test(sha256)));
  assert.equal(Buffer.from(manifest.chunks.map(({ data }) => data).join(''), 'base64').compare(receiver), 0);
  assert.equal(createHash('sha256').update(`${JSON.stringify(manifest)}\n`).digest('hex'), 'f229c06d666ca97dba6af864e85a4de42852b859fd3c9c35a4f46ae4dfb03fa2');
});

test('rejects changed or incomplete receiver bytes before chunking', async () => {
  const receiver = await readFile(new URL('../tools/package8-cloudshell-receive.sh', import.meta.url));
  const changed = Buffer.from(receiver);
  changed[0] ^= 1;
  assert.throws(() => buildReceiverTransfer(changed), /SHA-256 mismatch/);
  assert.throws(() => buildReceiverTransfer(receiver.subarray(0, -1)), /byte count mismatch/);
});

test('generated short command sequence reconstructs without operator translation', async () => {
  const gitBash = 'C:\\Program Files\\Git\\bin\\bash.exe';
  const receiver = await readFile(new URL('../tools/package8-cloudshell-receive.sh', import.meta.url));
  const manifest = buildReceiverTransfer(receiver);
  const temp = await mkdtemp(path.join(tmpdir(), 'pal-p8-bootstrap-'));
  const bashPath = (value) => `/${value[0].toLowerCase()}${value.slice(2).replaceAll('\\', '/')}`;
  const root = bashPath(path.join(temp, 'root'));
  const target = bashPath(path.join(temp, 'receiver.sh'));
  const commands = buildBootstrapCommands(manifest, { root, target });
  const portableCommands = commands.replaceAll(
    / && test "\$\(stat -c %u -- "\$([rftjd])"\)" = "\$\(id -u\)" && test "\$\(stat -c %a -- "\$\1"\)" = (?:600|700)/g,
    '',
  );
  try {
    assert.equal(commands.trimEnd().split('\n').length, 26);
    assert.ok(commands.trimEnd().split('\n').every((line) => line.length < 1_900));
    const output = portableCommands.trimEnd().split('\n').map((command) =>
      execFileSync(gitBash, ['-c', command], { encoding: 'utf8', windowsHide: true })).join('');
    assert.match(output, /P8_BOOTSTRAP_ROOT_PASS/);
    assert.match(output, /P8_BOOTSTRAP_CHUNK_022_PASS/);
    assert.match(output, /P8_BOOTSTRAP_INVENTORY_PASS/);
    assert.match(output, /P8_BOOTSTRAP_JOIN_PASS/);
    assert.match(output, /P8_BOOTSTRAP_VERIFY_PASS/);
    assert.equal(createHash('sha256').update(await readFile(path.join(temp, 'receiver.sh'))).digest('hex'), RECEIVER_SHA256);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});

test('generated sequence stops on changed missing extra and scratch or target collisions', async () => {
  const gitBash = 'C:\\Program Files\\Git\\bin\\bash.exe';
  const receiver = await readFile(new URL('../tools/package8-cloudshell-receive.sh', import.meta.url));
  const manifest = buildReceiverTransfer(receiver);
  const bashPath = (value) => `/${value[0].toLowerCase()}${value.slice(2).replaceAll('\\', '/')}`;
  const runScenario = async (kind) => {
    const temp = await mkdtemp(path.join(tmpdir(), `pal-p8-bootstrap-${kind}-`));
    const rootNative = path.join(temp, 'root');
    const targetNative = path.join(temp, 'receiver.sh');
    const root = bashPath(rootNative);
    const target = bashPath(targetNative);
    let lines = buildBootstrapCommands(manifest, { root, target }).trimEnd().split('\n').map((command) => command.replaceAll(
      / && test "\$\(stat -c %u -- "\$([rftjd])"\)" = "\$\(id -u\)" && test "\$\(stat -c %a -- "\$\1"\)" = (?:600|700)/g, '',
    ));
    try {
      if (kind === 'target') await writeFile(targetNative, 'preserve');
      if (kind === 'changed') lines[1] = lines[1].replace("printf '%s' '", "printf '%s' 'A");
      if (kind === 'missing') lines.splice(5, 1);
      let failed = false;
      for (let index = 0; index < lines.length; index += 1) {
        if (kind === 'extra' && index === 23) await mkdir(path.join(rootNative, 'unexpected'));
        if (kind === 'joined' && index === 24) await writeFile(path.join(rootNative, 'receiver.joined'), 'collision');
        if (kind === 'decoded' && index === 25) await writeFile(path.join(rootNative, 'receiver.decoded'), 'collision');
        try { execFileSync(gitBash, ['-c', lines[index]], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true }); }
        catch { failed = true; break; }
      }
      assert.equal(failed, true, kind);
      if (kind === 'target') assert.equal(await readFile(targetNative, 'utf8'), 'preserve');
      else await assert.rejects(readFile(targetNative));
    } finally { await rm(temp, { recursive: true, force: true }); }
  };
  for (const kind of ['target', 'changed', 'missing', 'extra', 'joined', 'decoded']) await runScenario(kind);
});
