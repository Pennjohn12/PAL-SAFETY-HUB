# PAL source and release alignment

Observed November 28, 2026, approximately 7:27 p.m. New York (November 29 UTC).

## Current status

**GitHub source, Staging and Production are not yet aligned. This branch is for review, not deployment.**

| Location | Verified version or scope |
| --- | --- |
| Public GitHub main | `ab30e77c6332cda808c5be2ce3f34f35b5a40224`, September 30 documentation on the earlier app baseline |
| This source import | Committed application/configuration/test source from local `dbf429a5e3a06330cc7abab8bc45172a6019ea11`, November 17 |
| Production Hosting | Finalized version `cdede765df9cab9f`; released August 30, 11:56:38 UTC; 67 files |
| Staging Hosting | Finalized version `ce0dcb55fcb37d0d`; released August 31, 00:16:38 UTC; 62 files |
| Production server inventory | 32 deployed function entries, counted by region and name |
| Staging server inventory | 29 deployed function entries, counted by region and name |

The function inventories have 17 region/name pairs in common, 15 only in Production and 12 only in Staging. Equal names do not establish equal code, settings or permissions. No function was invoked during this inspection. Deployment inventory does not prove enabled behavior.

Production's public `projects.html` is 967,355 bytes, SHA-256 `853025cc3d3180223a7d6035de5bc9c54a54ab0c8f3a9a8194735b591d907e3b`; its Git blob matches `91e964a04f0574813981f6d9d5cb7bfa7027c3de:projects.html`. Staging's is 967,407 bytes, SHA-256 `8bd0b9f047d7f3c1c58dfb1bbf7bee97314f1d0aaf9e1acc72f71f05ae2e41cb`; its Git blob matches `d958c77d9875ef6f0d4f883824fd75974a301114:projects.html`. This identifies those files, not complete release source trees.

The page differences include account-registration verification and server-controlled role operations, not just environment names. Copying Production over Staging would discard those changes. Copying Staging over Production without its server dependencies would leave unsupported operations.

The shared public environment selector has the same 2,236 bytes and SHA-256 `f89cd64d80928a58613f0953f586b7fa069dd9ede7e8960bd1f0b7856c0bcdb9` in both. Test and production project selection must remain separate even when app source matches.

## What this branch includes

- 2,197 committed application/configuration/test source files captured from the November 17 checkpoint. The two locally modified app files are taken from that commit, not from uncommitted working copies.
- Existing public review documentation, updated to distinguish source from released functionality.
- Hosting exclusions for internal tools, tests, evidence, temporary files and source rules. These are packaging changes only; nothing was deployed.

Private run receipts, machine-specific execution plans, credentials, caches, generated outputs, media binaries, uncommitted work and separate employee-certification work are not imported. Dave's private snapshot contains the separately labelled uncommitted/supplemental source. Historical local passes are not credited to the whole imported branch. Excluded private fixtures/plans mean this public source copy is not a self-contained execution bundle.

Existing orientation slides/images already present on public main are preserved unchanged. No new files under `PAL_CONTROL`, `output`, `outputs`, or `tmp` are published. Import verification matched 2,193 source Git objects exactly; the four intentional differences are `.gitignore` and the three root-folder Hosting configurations. Existing whitespace in imported source is preserved to avoid invalidating its recorded byte identities.

## Required release path

1. Review and merge source in GitHub; keep incomplete controls inactive. Do not push private execution history or evidence.
2. Prepare a clean, explicit release file list from one exact Git commit. Include separately versioned media deliberately; never deploy the whole working directory. Record every file hash and the backend/rules versions required by that frontend.
3. Finish and qualify the missing connected controls. Package 6 still needs current native Storage/journal/session qualification, exact upload/scanner/identity bindings, private-upload compatibility, and a real same-version journey. Package 7's Staging account controls require their matched server release before Production promotion. Other package gates remain as recorded in the private checklist.
4. Deploy that reviewed release to Staging, with synthetic test data and Staging-specific identity, secrets and resource bindings. Verify normal workflows and access denials, and retain the exact release/version result.
5. Promote the same approved code and file hashes to Production after Staging acceptance. Keep Production accounts, data, secrets, bucket names and service identities in Production; do not copy them into Staging.
6. Verify live file hashes and server/rules versions against the release record. Keep an exact prior-version rollback plan. Repeat this GitHub -> Staging -> Production sequence for future changes.

## Still needed before a deployment can be prepared

- A complete version comparison for backend artifacts, deployed rules, scanner service and their environment bindings. The fresh function-name inventory alone is insufficient.
- The missing implementation and qualification above. This is not solved by another generic approval.
- One exact deployment manifest, required dependencies, synthetic acceptance cases and rollback targets. Do not run a broad `firebase deploy` from this review branch or activate incomplete features merely to make versions equal.

The source snapshot and read-only inventory changed no live settings or data. The original working checkout and all prior evidence remain preserved.
