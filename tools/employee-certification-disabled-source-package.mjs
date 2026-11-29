// Build a disabled, SDK-free source package of the exact reviewed module
// closure. Never reads environment credentials, registers routes, contacts
// Firebase, touches live configuration, or deletes any output.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = realpathSync(fileURLToPath(new URL('../', import.meta.url)));
const seeds = [
  ['functions/employee-certification-staging-http.js','createEmployeeCertificationStagingHttp'],
  ['functions/employee-certification-full-staging-draft.js','createEmployeeCertificationFullStagingDraft'],
  ['functions/employee-certification-staging-read-draft.js','createEmployeeCertificationStagingReadCandidate'],
  ['functions/employee-certification-host-candidate.js','createEmployeeCertificationHost'],
  ['functions/linked-field-session-service.js','bindLinkedFieldSessionAuth'],
  ['functions-public-intake/sensitive-vault-actor-candidate.js','createSensitiveVaultActorCandidate'],
  ['functions-public-intake/scanner-oidc-request-verifier-candidate.js','createScannerOidcRequestVerifier']
];
const directories = new Set(['functions','functions-public-intake','functions-employee-link']);
const required = new Set(['functions-employee-link/privileged-auth-policy.js',
  'functions/employee-certification-owner.js','functions/employee-certification-projection.js',
  'functions-public-intake/sensitive-vault-policy.js']);
const builtins = new Set(['crypto','node:crypto']);
const seen = new Map();
const pending = seeds.map(([file])=>file);
function source(file) {
  assert.match(file,/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+\.(?:js|json)$/);
  assert.ok(directories.has(file.split('/')[0]) && !file.split('/').includes('..'));
  const path = join(repo,file);
  const actual = relative(repo, realpathSync(path)).split(sep).join('/');
  assert.equal(actual,file,'source path may not leave repo or traverse a link');
  return readFileSync(path);
}
function hash(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
while (pending.length) {
  const file = pending.shift();
  if (seen.has(file)) continue;
  const bytes = source(file);
  seen.set(file,bytes);
  if (file.endsWith('.json')) { JSON.parse(bytes); continue; }
  const text = bytes.toString('utf8');
  // Current reviewed closure uses static literal CJS imports only. Fail closed
  // on other import styles rather than copying a tree or guessing dependencies.
  assert.doesNotMatch(text,/\bimport\s*\(|\bimport\s+[\w*{]|\bmodule\s*\.\s*require\s*\(/);
  const imports=[...text.matchAll(/\brequire\s*\(\s*(['"])([^'"]+)\1\s*\)/g)];
  assert.equal([...text.matchAll(/\brequire\s*\(/g)].length,imports.length,file);
  for (const [, , spec] of imports) {
    if (!spec.startsWith('.')) { assert.ok(builtins.has(spec),'Unexpected import in '+file); continue; }
    const target = relative(repo,resolve(repo,dirname(file),spec)).split(sep).join('/');
    pending.push(/\.(js|json)$/.test(target)?target:target+'.js');
  }
}
for (const need of required) assert.ok(seen.has(need),need);
const entry = "'use strict';\n" + seeds.map(([file,key]) =>
  "if (typeof require('./"+file+"')."+key+" !== 'function') throw Error('Package closure absent');").join('\n')
  + "\nmodule.exports=Object.freeze({enabled:false});\n";
const meta=JSON.stringify({name:'pal-disabled-employee-cert-source',private:true,main:'disabled-entry.js',
  engines:{node:'22'}},null,2)+'\n';
seen.set('disabled-entry.js',Buffer.from(entry));
seen.set('package.json',Buffer.from(meta));
const files = [...seen].sort(([a],[b])=>a<b?-1:a>b?1:0);
const manifest=JSON.stringify({schema:1,enabled:false,files:files.map(([file,bytes])=>
  ({file,size:bytes.length,sha256:hash(bytes)}))},null,2)+'\n';
const artifact=mkdtempSync(join(tmpdir(),'pal-disabled-employee-cert-source-'));
for (const [file,bytes] of files) {
  const dest=join(artifact,file);
  mkdirSync(dirname(dest),{recursive:true});
  writeFileSync(dest,bytes,{flag:'wx'});
  assert.equal(hash(readFileSync(dest)),hash(bytes));
}
writeFileSync(join(artifact,'source-manifest.json'),manifest,{flag:'wx'});
// Probe only the isolated copies. Ignore external NODE_PATH/NODE_OPTIONS and
// use no app entry, credentials, provider ports, dependency install or SDK.
const env={...process.env};
for (const name of Object.keys(env)) if (/^NODE_(PATH|OPTIONS)$/i.test(name)) delete env[name];
execFileSync(process.execPath,['-e',
  "if (require('./disabled-entry.js').enabled !== false) process.exit(1)"],{cwd:artifact,env,timeout:10000});
console.log(JSON.stringify({artifact,files:files.length,repoModules:files.length-2,
  manifestSha256:hash(Buffer.from(manifest)),disabledLoadVerified:true}));
