'use strict';

const fs = require('node:fs');
const {spawn} = require('node:child_process');

const [mode, pidFile] = process.argv.slice(2);
if (mode === 'grandchild') {
  setInterval(() => {}, 1000);
} else if (mode === 'timeout' || mode === 'output' || mode === 'orphan') {
  const child = spawn(process.execPath, [__filename, 'grandchild', pidFile], {
    stdio: 'ignore', windowsHide: true, detached: mode === 'orphan',
  });
  if (mode === 'orphan') child.unref();
  fs.writeFileSync(pidFile, `${process.pid}\n${child.pid}\n`, {flag: 'wx'});
  if (mode === 'output') process.stdout.write('X'.repeat(65536));
  else {
    process.stdout.write('fixture-out\n');
    process.stderr.write('fixture-err\n');
  }
  if (mode === 'orphan') setTimeout(() => process.exit(0), 2000);
  else setInterval(() => {}, 1000);
} else {
  process.exitCode = 2;
}
