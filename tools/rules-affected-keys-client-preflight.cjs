'use strict';

const fs = require('node:fs');
const path = require('node:path');

function contained(file, root) {
  const real = fs.realpathSync(file);
  const relative = path.relative(root, real);
  if (relative === '' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) process.exit(67);
  return real;
}

try {
  const root = process.env.PAL_PACKAGE9_FACTOR_DEPS_ROOT;
  if (typeof root !== 'string' || !path.isAbsolute(root)) process.exit(64);
  const realRoot = fs.realpathSync(root);
  const rulesPackage = contained(path.join(realRoot, 'node_modules', '@firebase', 'rules-unit-testing', 'package.json'), realRoot);
  const firebasePackage = contained(path.join(realRoot, 'node_modules', 'firebase', 'package.json'), realRoot);
  if (JSON.parse(fs.readFileSync(rulesPackage, 'utf8')).version !== '4.0.1') process.exit(68);
  if (JSON.parse(fs.readFileSync(firebasePackage, 'utf8')).version !== '11.10.0') process.exit(69);
  contained(require.resolve('@firebase/rules-unit-testing', { paths: [realRoot] }), realRoot);
  contained(require.resolve('firebase/firestore', { paths: [realRoot] }), realRoot);
  process.stdout.write('RULES_AFFECTED_KEYS_CLIENT_DEPENDENCY_PASS');
} catch { process.exit(66); }
