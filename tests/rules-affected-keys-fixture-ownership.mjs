export async function cleanupOwnedManifest({ manifest, owner, read, remove }) {
  if (!Array.isArray(manifest) || manifest.length === 0 || new Set(manifest).size !== manifest.length) {
    throw new Error('FIXTURE_MANIFEST_INVALID');
  }
  if (typeof owner !== 'string' || owner.length === 0 || typeof read !== 'function' || typeof remove !== 'function') {
    throw new Error('FIXTURE_POLICY_INVALID');
  }
  const observed = [];
  for (const documentPath of manifest) observed.push([documentPath, await read(documentPath)]);
  if (observed.some(([, data]) => data !== null && (typeof data !== 'object' || data.fixtureOwner !== owner))) {
    throw new Error('FIXTURE_OWNER_MISMATCH');
  }
  const removals = await Promise.allSettled(observed.filter(([, data]) => data !== null)
    .map(([documentPath]) => remove(documentPath)));
  if (removals.some(result => result.status === 'rejected')) throw new Error('FIXTURE_DELETE_FAILED');
  for (const documentPath of manifest) if (await read(documentPath) !== null) throw new Error('FIXTURE_CLEANUP_INCOMPLETE');
}
