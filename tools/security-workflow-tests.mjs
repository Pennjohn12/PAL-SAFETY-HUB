import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';

// Explicit local suites: no emulator startup, provider calls or deployment.
const groups = {
  runtime: ['package9-firebase-admin-compat', 'package8-dedicated-codebase'],
  authority: [
    'package9-privileged-auth-policy', 'package9-privileged-role-lifecycle-policy',
    'package9-two-person-approval-policy', 'employee-link-endpoint-handlers',
    'package9-privileged-factor-recovery-policy',
    'package9-privileged-factor-recovery-transaction-adapter',
  ],
  identity: [
    'account-access-policy', 'employee-link-policy',
    'employee-link-transaction-adapter', 'employee-link-service',
    'linked-project-policy',
  ],
  sms: [
    'package9-sms-request-retry', 'package9-sms-browser-coordination',
    'package9-sms-preparation-coordinator', 'package9-sms-preparation-browser-composition',
    'package9-sms-preparation-facade', 'package9-sms-trusted-preparation-adapter',
    'package9-sms-prepared-reservation', 'package9-sms-delivery-callback-policy',
    'package9-sms-send-outcome-policy', 'package9-sms-send-callback-reconciliation',
    'package9-sms-send-callback-composition', 'package9-sms-current-log-privacy',
  ],
};
const args = process.argv.slice(2);
const preview = args.includes('--list');
const requireNode22 = args.includes('--require-node22');
const selections = args.filter(arg => !['--list', '--require-node22'].includes(arg));
if (!selections.length || selections.some(name => !Object.hasOwn(groups, name))) {
  console.error('Usage: node tools/security-workflow-tests.mjs runtime|identity|authority|sms [more groups] [--list] [--require-node22]');
  process.exit(2);
}
if (requireNode22 && Number(process.versions.node.split('.')[0]) !== 22) {
  console.error('Release-runtime checks require Node 22; no tests started.');
  process.exit(2);
}
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const files = [...new Set(selections.flatMap(name => groups[name]))]
  .map(name => `tests/${name}.test.mjs`);
if (files.some(file => !existsSync(resolve(root, file)))) {
  console.error('Selected suite is incomplete; refusing a partial test run.');
  process.exit(2);
}
console.log(`Local workflow selection: ${[...new Set(selections)].join(', ')}; ${files.length} files; ${process.version}`);
if (preview) {
  console.log(files.join('\n'));
} else {
  const result = spawnSync(process.execPath,
    ['--test', '--test-reporter=spec', '--test-concurrency=1', ...files],
    { cwd: root, stdio: 'inherit', timeout: 180_000 });
  if (result.error || result.signal || !Number.isInteger(result.status)) {
    console.error('Local workflow tests did not complete successfully.');
    process.exit(1);
  }
  process.exit(result.status);
}
