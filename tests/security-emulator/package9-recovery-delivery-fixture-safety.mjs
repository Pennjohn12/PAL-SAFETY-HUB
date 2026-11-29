import assert from 'node:assert/strict';
import { isDeepStrictEqual } from 'node:util';

// Test-fixture safety only. No production schema, persistence, or authority logic.
export function createTransactionBoundary(db, committed) {
  const fault = { retryCallbackOnce: false, loseResponseOnce: false, callbackRuns: 0 };
  const instrument = (tx, writes) => {
    const seen = new Map();
    return {
      get: async ref => {
        const snapshot = await tx.get(ref);
        seen.set(ref.path, snapshot.exists ? structuredClone(snapshot.data()) : null);
        return snapshot;
      },
      create: (ref, value) => {
        writes.set(ref.path, structuredClone(value));
        return tx.create(ref, value);
      },
      update: (ref, patch) => {
        const previous = writes.has(ref.path) ? writes.get(ref.path) : seen.get(ref.path);
        if (!previous) throw new Error('Q update without transaction-fresh read.');
        writes.set(ref.path, { ...structuredClone(previous), ...structuredClone(patch) });
        return tx.update(ref, patch);
      }
    };
  };
  const wrapped = {
    collection: name => db.collection(name),
    runTransaction: async callback => {
      const run = async tx => {
        const writes = new Map();
        fault.callbackRuns++;
        const result = await callback(instrument(tx, writes));
        return { result, writes };
      };
      if (fault.retryCallbackOnce) {
        fault.retryCallbackOnce = false;
        await assert.rejects(db.runTransaction(async tx => {
          await run(tx); // Intentionally discarded: this real transaction aborts.
          throw new Error('Q_SYNTHETIC_RETRY_ABORT');
        }), /Q_SYNTHETIC_RETRY_ABORT/);
      }
      // Only the callback result returned by a resolved real transaction owns rows.
      const { result, writes } = await db.runTransaction(run);
      for (const [path, value] of writes) committed.set(path, structuredClone(value));
      if (fault.loseResponseOnce) {
        fault.loseResponseOnce = false;
        throw new Error('Q_SYNTHETIC_POST_COMMIT_RESPONSE_LOSS');
      }
      return result;
    }
  };
  return { wrapped, fault };
}

export function createFixtureSafety(db, entries, committed) {
  const byPath = new Map(entries.map(entry => [entry.doc.path, entry]));
  if (byPath.size !== entries.length) throw new Error('Q duplicate fixture reference.');
  let preflighted = false;
  let seedCommitted = false;
  let unsafe = false;
  function known(doc) {
    if (!byPath.has(doc.path)) throw new Error('Q unlisted fixture reference.');
  }
  function ready(doc) {
    known(doc);
    if (!preflighted || !seedCommitted || unsafe) throw new Error('Q fixture mutation refused.');
  }
  async function exactMutation(doc, expected, action) {
    ready(doc);
    if (!committed.has(doc.path) || !isDeepStrictEqual(committed.get(doc.path), expected)) {
      throw new Error('Q replacement lacks exact committed ownership.');
    }
    try {
      await db.runTransaction(async tx => {
        const current = await tx.get(doc);
        if (!current.exists || !isDeepStrictEqual(current.data(), expected)
          || !byPath.get(doc.path).owns(current.data())) throw new Error('Q exact owned snapshot changed.');
        action(tx);
      });
      if (action.value === null) committed.delete(doc.path);
      else committed.set(doc.path, structuredClone(action.value));
    } catch (error) {
      unsafe = true;
      throw error;
    }
  }
  return Object.freeze({
    get seedCommitted() { return seedCommitted; },
    async preflight() {
      if (preflighted) throw new Error('Q duplicate preflight.');
      const snapshots = await Promise.all(entries.map(({ doc }) => doc.get()));
      if (snapshots.some(snapshot => snapshot.exists)) throw new Error('Q fixture collision; no cleanup permitted.');
      preflighted = true;
    },
    async seedCreate(doc, value) {
      known(doc);
      if (!preflighted || seedCommitted || unsafe) throw new Error('Q seed refused.');
      try {
        await db.runTransaction(async tx => {
          if ((await tx.get(doc)).exists) throw new Error('Q seed collision; no adoption.');
          tx.create(doc, value);
        });
        seedCommitted = true;
        committed.set(doc.path, structuredClone(value));
      } catch (error) {
        unsafe = true; // Includes ALREADY_EXISTS and ambiguous create: never adopt or delete.
        throw error;
      }
    },
    async createOwned(doc, value) {
      ready(doc);
      try {
        await db.runTransaction(async tx => {
          if ((await tx.get(doc)).exists) throw new Error('Q fixture create collision; no adoption.');
          tx.create(doc, value);
        });
        committed.set(doc.path, structuredClone(value));
      } catch (error) { unsafe = true; throw error; }
    },
    replaceOwned: (doc, expected, replacement) => {
      const action = tx => tx.set(doc, replacement);
      action.value = replacement;
      return exactMutation(doc, expected, action);
    },
    deleteOwned: (doc, expected) => {
      const action = tx => tx.delete(doc);
      action.value = null;
      return exactMutation(doc, expected, action);
    },
    async cleanup() {
      if (!preflighted || !seedCommitted || unsafe) throw new Error('Q cleanup refused after uncertain ownership.');
      const snapshots = await Promise.all(entries.map(({ doc }) => doc.get()));
      for (let index = 0; index < entries.length; index++) {
        const { doc, owns } = entries[index];
        if (snapshots[index].exists && (!committed.has(doc.path)
          || !isDeepStrictEqual(snapshots[index].data(), committed.get(doc.path)) || !owns(snapshots[index].data()))) {
          throw new Error(`Q ownership mismatch; cleanup refused: ${doc.path}`);
        }
      }
      for (let index = 0; index < entries.length; index++) {
        if (!snapshots[index].exists) continue;
        const { doc, owns } = entries[index], expected = snapshots[index].data();
        await db.runTransaction(async tx => {
          const current = await tx.get(doc);
          if (!current.exists || !isDeepStrictEqual(current.data(), expected) || !owns(current.data())) {
            throw new Error(`Q cleanup replacement refused: ${doc.path}`);
          }
          tx.delete(doc);
        });
        committed.delete(doc.path);
      }
      const after = await Promise.all(entries.map(({ doc }) => doc.get()));
      assert.ok(after.every(snapshot => !snapshot.exists), 'Q exact final absence');
    }
  });
}
