// Local packaging only: reads committed Git objects and the explicitly supplied
// orientation media. Never imports app/SDK code or invokes Firebase/deployment.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, writeFileSync} from 'node:fs';
import {dirname, isAbsolute, join, relative, resolve, sep} from 'node:path';
import {fileURLToPath} from 'node:url';

const [inventoryFile, outputDirectory, mediaFile] = process.argv.slice(2);
assert.equal(process.argv.length, 5, 'Supply inventory JSON, fresh output directory and orientation video');
const repo = fileURLToPath(new URL('../', import.meta.url));
const git = (...args) => execFileSync('git', args, {cwd: repo, maxBuffer: 160 * 1024 * 1024});
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const sourceCommit = git('rev-parse', 'HEAD').toString().trim();
assert.match(sourceCommit, /^[a-f0-9]{40}$/);
const inventoryBytes = readFileSync(inventoryFile);
const inventory = JSON.parse(inventoryBytes);
assert.equal(inventory.executionReady, false);
assert.equal(inventory.entryCount, 116);
assert.equal(inventory.entries.length, 116);
const rootFiles = new Set(['index.html','projects.html','privacy.html','terms.html','manifest.json','sw.js',
  'icon-192.png','icon-512.png','pal-carousel-1.jpg','pal-carousel-2.jpg','pal-carousel-3.jpg','pal-carousel-4.jpg','pal-fireproofing-worker.png',
  'PAL_Orientation_Canva_Narration.txt']);
// Preserve these already-published static URLs. Their presence does not enable
// maintenance mode or change the separate Jobsite Resources deployment target.
const preservedPages = new Set(['maintenance/index.html','jobsiteresources-site/index.html',
  'jobsiteresources-site/privacy.html','jobsiteresources-site/sms-opt-in.html','jobsiteresources-site/terms.html']);
const videoPath = 'media/pal-orientation-en-2026-08-17.mp4';
const seen = new Set();
const prepared = [];
for (const entry of inventory.entries) {
  const path = entry.path;
  assert.equal(typeof path, 'string');
  assert.ok(!path.includes('\\') && !isAbsolute(path) && !path.split('/').some(p => !p || p.startsWith('.')));
  assert.ok(!seen.has(path.toLowerCase()), 'Duplicate or case-colliding path');
  seen.add(path.toLowerCase());
  assert.ok(rootFiles.has(path) || preservedPages.has(path) || /^assets\/(?:css|js|orientation-scenes)\/[A-Za-z0-9_./-]+\.(?:css|js|mjs|png)$/.test(path) || path === videoPath,
    'Non-app file in Hosting inventory');
  let bytes;
  let gitBlob = null;
  if (path === videoPath) {
    assert.equal(entry.source, 'preserved-original-local-media-not-GitHub');
    assert.ok(lstatSync(mediaFile).isFile() && !lstatSync(mediaFile).isSymbolicLink());
    bytes = readFileSync(mediaFile);
    assert.equal(bytes.length, entry.bytes);
    assert.equal(sha(bytes), entry.sha256, 'Preserved orientation media changed');
  } else {
    assert.equal(entry.source, 'review-commit');
    const treeLine = git('ls-tree', sourceCommit, '--', path).toString().trim();
    const match = /^(100644|100755) blob ([a-f0-9]{40})\t(.+)$/.exec(treeLine);
    assert.ok(match && match[3] === path, 'Expected a tracked ordinary file');
    gitBlob = match[2];
    assert.equal(gitBlob, entry.gitBlob, 'Candidate source changed since inventory');
    bytes = git('cat-file', 'blob', gitBlob);
    if (sha(bytes) !== entry.sha256) {
      const workingCopy = readFileSync(join(repo, path));
      assert.equal(sha(workingCopy), entry.sha256, 'Prior working-copy inventory no longer matches');
      assert.deepEqual(Buffer.from(workingCopy.toString('utf8').replace(/\r\n/g, '\n')), bytes,
        'Only verified CRLF differences can explain a changed packaging hash');
    }
  }
  prepared.push({path, gitBlob, bytes, priorWorkingCopyBytes: entry.bytes,
    priorWorkingCopySha256: entry.sha256, sha256: sha(bytes)});
}
assert.equal(prepared.filter(e => e.gitBlob).length, 115);
for (const path of [...preservedPages, 'PAL_Orientation_Canva_Narration.txt']) assert.ok(seen.has(path.toLowerCase()), 'Missing preserved static URL');
assert.ok(prepared.some(e => e.path === videoPath));
const stagingSource = git('show', `${sourceCommit}:firebase.staging.json`);
const productionSource = git('show', `${sourceCommit}:firebase.json`);
const staging = {hosting: {...JSON.parse(stagingSource).hosting, site: 'pal-safety-hub-staging', public: 'public', ignore: []}};
const production = {hosting: {...JSON.parse(productionSource).hosting, site: 'pal-safety-hub', public: 'public', ignore: []}};
// Explicit site and config prevent a default project or broad backend deployment.
assert.equal(staging.hosting.site, 'pal-safety-hub-staging');
assert.equal(production.hosting.site, 'pal-safety-hub');
assert.equal(staging.hosting.public, production.hosting.public);
const out = resolve(outputDirectory);
assert.ok(!existsSync(out), 'Never overwrite a prepared release or prior evidence');
const parent = realpathSync(dirname(out));
assert.equal(resolve(parent, relative(dirname(out), out)), out, 'Output parent must be canonical');
mkdirSync(out);
const publicRoot = join(out, 'public');
mkdirSync(publicRoot);
for (const entry of prepared) {
  const target = resolve(publicRoot, entry.path);
  assert.ok(target.startsWith(publicRoot + sep));
  mkdirSync(dirname(target), {recursive: true});
  writeFileSync(target, entry.bytes, {flag: 'wx'});
  assert.equal(sha(readFileSync(target)), entry.sha256, 'Written file differs from committed bytes');
}
const walk = directory => readdirSync(directory, {withFileTypes: true}).flatMap(e => {
  assert.ok(!e.isSymbolicLink());
  return e.isDirectory() ? walk(join(directory, e.name)) : [relative(publicRoot, join(directory, e.name)).split(sep).join('/')];
});
assert.deepEqual(walk(publicRoot).sort(), prepared.map(e => e.path).sort());
const entries = prepared.map(({bytes, ...entry}) => ({...entry, bytes: bytes.length})).sort((a,b) => a.path.localeCompare(b.path, 'en'));
const aggregateSha256 = sha(Buffer.from(entries.map(e => `${e.path}\t${e.bytes}\t${e.sha256}\n`).join('')));
const configs = {};
for (const [name, config] of [['firebase.staging.pending.json', staging], ['firebase.production.pending.json', production]]) {
  const bytes = Buffer.from(JSON.stringify(config, null, 2) + '\n');
  writeFileSync(join(out, name), bytes, {flag: 'wx'});
  configs[name] = {bytes: bytes.length, sha256: sha(bytes)};
}
const result = {schema: 1, sourceCommit, inventorySha256: sha(inventoryBytes),
  preparation: 'Exact committed Hosting files plus the preserved local orientation video; local only',
  executionReady: false, deployApproved: false, liveEqualityVerified: false,
  entryCount: entries.length, totalBytes: entries.reduce((n,e) => n + e.bytes, 0), aggregateSha256,
  lineEndingDifferencesFromPriorWorkingCopy: entries.filter(e => e.sha256 !== e.priorWorkingCopySha256).map(e => e.path),
  configSourcePins: {'firebase.staging.json': sha(stagingSource), 'firebase.json': sha(productionSource)},
  configs, entries,
  exclusions: ['Backend source','Rules source','Tools/tests/private evidence','Incomplete feature activation'],
  remaining: ['Backend/scanner/rules compatibility','Connected Staging acceptance','Live asset preservation comparison',
    'Exact deployment and rollback approval','Production promotion only after accepted Staging release'],
  executed: ['Read Git objects','Read one existing local media file','Write fresh local package','Verify every written byte and complete file set'],
  notExecuted: ['SDK or app evaluation','Network','Emulator','Build','Deployment','Data access','Permission changes','Cleanup']};
writeFileSync(join(out, 'manifest.json'), JSON.stringify(result, null, 2) + '\n', {flag: 'wx'});
console.log(JSON.stringify({sourceCommit, outputDirectory: out, entryCount: result.entryCount,
  totalBytes: result.totalBytes, aggregateSha256, correctedWorkingCopyByteDifferences: result.lineEndingDifferencesFromPriorWorkingCopy.length,
  executionReady: false, allWrittenFilesVerified: true}, null, 2));
