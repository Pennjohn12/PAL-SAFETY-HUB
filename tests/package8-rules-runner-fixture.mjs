import fs from 'node:fs';
import path from 'node:path';

const expected = process.argv[2];
if (!expected || process.cwd() !== expected) process.exit(41);
if (process.argv[3] === 'timeout') {
  process.stdout.write('TIMEOUT_STDOUT\n');
  process.stderr.write('TIMEOUT_STDERR\n');
  setInterval(() => {}, 1000);
} else {
  fs.writeFileSync(path.join(process.cwd(), 'firebase-debug.log'), 'fixture-only\n', { flag: 'wx' });
  process.stdout.write('RULES_RUNNER_WORKDIR_PASS\n');
}
