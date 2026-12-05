'use strict';

const path = require('node:path');
const fs = require('node:fs');

function requireContained(resolved, root) {
  const real = fs.realpathSync(resolved);
  const relative = path.relative(root, real);
  if (relative === '' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) process.exit(67);
  return real;
}

async function main() {
  const root = process.env.PAL_PACKAGE9_FACTOR_DEPS_ROOT;
  if (typeof root !== 'string' || !path.isAbsolute(root)) process.exit(64);
  const workspace = fs.realpathSync(path.dirname(root));
  const adminPackage = requireContained(path.join(root, 'node_modules', 'firebase-admin', 'package.json'), workspace);
  const firestorePackage = requireContained(path.join(root, 'node_modules', '@google-cloud', 'firestore', 'package.json'), workspace);
  if (JSON.parse(fs.readFileSync(adminPackage, 'utf8')).version !== '12.7.0' ||
      JSON.parse(fs.readFileSync(firestorePackage, 'utf8')).version !== '7.7.0') process.exit(68);
  const adminEntry = requireContained(require.resolve(path.join(root, 'node_modules', 'firebase-admin')), workspace);
  const firestoreEntry = requireContained(require.resolve('@google-cloud/firestore', { paths: [path.dirname(adminEntry)] }), workspace);
  if (!firestoreEntry) process.exit(69);
  const admin = require(adminEntry);
  const app = admin.initializeApp({ projectId: 'demo-pal-package9-factor-transactions' },
    'pal-package9-factor-dependency-preflight');
  try {
    const db = admin.firestore(app);
    if (!db || typeof db.collection !== 'function' || typeof db.runTransaction !== 'function') process.exit(65);
    process.stdout.write('PACKAGE9_FACTOR_FIRESTORE_DEPENDENCY_PASS');
  } finally {
    await app.delete();
  }
}

main().catch(() => process.exit(66));
