# PAL source and release alignment

Observed November 28, 2026, New York. Hosting/function metadata was captured around 7:27 p.m.; the signed-in app, deployed rules and Storage service-account roles were checked later in the same session.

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

### Deployed rules and required service permission

The complete active rules text displayed by Firebase Console was copied without editing, normalized from CRLF to LF, hashed, and matched to retained Git objects. This verifies displayed source, not rule behavior against live records.

| Rules | Staging Git blob | Production Git blob |
| --- | --- | --- |
| Firestore | `89f676e76a4f888f31b87c1085e54ef605ee9190` | `d727e67b7063b9bc385632bbaa99857597218f45` |
| Storage | `af6143bdd1a6f19b7eada378bd78eb4d9a17e29d` | `b6d55a48f07893c36cd9917eec3ee78050b8ac18` |

These are different between environments and from the newer rules in this review branch. They must be included in release compatibility review, not silently replaced.

The initial inspection found a warning in both Storage Rules pages that cross-service database calls were not configured. In each project's IAM view, with Google-provided grants included, the matching Google-managed Firebase Storage service agent had the Cloud Storage for Firebase Service Agent role but no Firebase Rules Firestore Service Agent role. This was configuration evidence; no real upload/download was attempted to demonstrate a failure.

[Firebase documents](https://firebase.google.com/docs/rules/manage-deploy#manage_permissions_for_cross-service_cloud_storage_security_rules) that Storage rules using Firestore require this connection permission. The [Firebase Rules Firestore Service Agent role](https://docs.cloud.google.com/iam/docs/roles-permissions/firebaserules) is `roles/firebaserules.firestoreServiceAgent`, containing `datastore.entities.get`. John approved adding only that role to each project's own Firebase Storage service agent, preserving its existing roles, with Staging verified before Production.

**Permission result, November 28 — complete in both environments:** Staging's one role addition was saved and verified in IAM. The first Production attempt stopped before its editor opened because browser control timed out; no Production Save occurred in that attempt. John then explicitly approved resumption, including non-mutating browser-control recovery before Save. Production's one Save completed, and IAM now shows the approved role alongside its original role. The fully loaded Firebase Storage Rules pages in both environments no longer show the cross-service warning or Fix issue button. No submitted Save was retried, no other grants were changed, and rollback was unnecessary. This is configuration verification, not upload/download compatibility or rule behavior against live records. No rules were edited, no app data was accessed, and no deployment or runtime test ran.

## What this branch includes

- Initial import: 2,197 committed application/configuration/test source files captured from the November 17 checkpoint.
- Follow-up: the existing local mobile ticket controls (27 insertions/one deletion) are preserved in `projects.html`, adding mobile Close/Edit buttons that call the existing handlers. No live browser acceptance is claimed.
- Employee-certification work: 27 source/test/tool paths from isolated checkpoint `16db0c13d4e6ec80387702f51abbaa7bc8a6b2f0`. Twenty-six match that checkpoint's Git objects exactly; `projects.html` additionally preserves the mobile ticket patch. Two private working/acceptance notes are excluded. Employee uploads remain disabled and unregistered.
- The uncommitted, unregistered `functions/daily-safety-revision-settlement-candidate.js` is included as source for review, matching original working blob `569b74d09943e1f08730bcfffd356f8439ee66b9`. No test or deployment acceptance is inferred for it.
- Existing public review documentation, updated to distinguish source from released functionality.
- Hosting exclusions for internal tools, tests, evidence, temporary files and source rules. These are packaging changes only; nothing was deployed.

Private run receipts, machine-specific execution plans, credentials, caches, generated outputs and media binaries are not imported. Only the specifically identified uncommitted changes above are included. Dave's private snapshot preserves the earlier working/supplemental copies and notes. Historical local passes are not credited to the whole imported branch. Excluded private fixtures/plans mean this public source copy is not a self-contained execution bundle.

Existing orientation slides/images already present on public main are preserved unchanged. No new files under `PAL_CONTROL`, `output`, `outputs`, or `tmp` are published. The initial import matched 2,193 source Git objects exactly, with four intentional packaging differences (`.gitignore` and the three root-folder Hosting configurations). The follow-up exceptions and added sources are listed above. Existing source whitespace is preserved.

### Files still shown in GitHub Desktop

| Local work | Treatment and release status |
| --- | --- |
| Existing mobile `projects.html` patch | Included here without changing the original dirty checkout; needs visual acceptance before release. |
| Partial employee changes in `functions/index.js`, three untracked employee modules and their test | The complete later isolated employee version is included here. The owner module matches the original working copy; the renewal/repository/test versions are later versions from the isolated checkpoint. Original copies remain preserved, not overwritten. Do not deploy the partial original server edit alone. |
| Isolated employee UI, server, transport, runtime and tests | Included for review with upload capability off. A qualified build environment, immutable scanner signature layer, isolated Staging deployment and accepted synthetic journey are still required. Source availability is not feature activation. |
| Daily-safety settlement candidate | Included as inactive source, without adding an endpoint. It still needs connected integration and acceptance. |
| Private control notes, receipts, test roots, archives, caches, output/tmp and machine-specific plans | Preserved locally; excluded from public source and Hosting. They are not app files waiting to be deployed. |
| Older JR payroll worktree | Preserved as an older separate snapshot; not copied over the newer integrated source. |
| Large orientation media | Not committed by this source import. A future release must deliberately preserve/version the required media; absence from GitHub is not permission to drop it from Hosting. |

The original checkouts have not been cleaned or reset. GitHub Desktop can therefore continue showing their changes even after the selected source has been copied into this separate review branch.

## Required release path

1. Review and merge source in GitHub; keep incomplete controls inactive. Do not push private execution history or evidence.
2. Prepare a clean, explicit release file list from one exact Git commit. Include separately versioned media deliberately; never deploy the whole working directory. Record every file hash and the backend/rules versions required by that frontend.
3. Finish and qualify the missing connected controls. Package 6 still needs current native Storage/journal/session qualification, exact upload/scanner/identity bindings, private-upload compatibility, and a real same-version journey. Package 7's Staging account controls require their matched server release before Production promotion. Other package gates remain as recorded in the private checklist.
4. Deploy that reviewed release to Staging, with synthetic test data and Staging-specific identity, secrets and resource bindings. Verify normal workflows and access denials, and retain the exact release/version result.
5. Promote the same approved code and file hashes to Production after Staging acceptance. Keep Production accounts, data, secrets, bucket names and service identities in Production; do not copy them into Staging.
6. Verify live file hashes and server/rules versions against the release record. Keep an exact prior-version rollback plan. Repeat this GitHub -> Staging -> Production sequence for future changes.

## Prepared website package and server dependency map

The November 28 local preparation produced **110 website files / 129,810,583 bytes** from source checkpoint `c0508a899b1167738a67bf4cdb692ba1e460a591`: 109 exact committed Git blobs plus the existing 75,203,963-byte orientation video. Every written file and the complete output file set were verified. The manifest aggregate SHA-256 is `bb9dc0661f038e9f3f3a14944473f6775540861f118135fe01029e6f24236a4a`. The earlier working-copy inventory had CRLF differences in 28 files; each difference was verified to be line endings only, and the prepared package uses committed bytes. The original checkouts were not normalized or edited.

The local package contains separate pending Hosting-only configurations with explicit Staging and Production sites, sharing the same `public` directory. Existing environment-specific headers are preserved. No backend, rules, tools, tests, private evidence or configuration files are inside that public directory. The media hash is `c416a79598d3bf7d82c9dbbb78286477780afcdce95e18648e01ce92e1cc8526`; its equality to the current live asset still needs verification. The preparation command is `tools/prepare-hosting-alignment.mjs`; it reads source and writes a fresh local directory only. **This is a verified local package, not an approved deployment or live acceptance.**

Source tracing found 43 explicit exports across the five configured app entry points. Comparison below reuses the saved November 28 deployment inventory; it is not a fresh cloud observation or proof of matching implementation.

| Source group | Explicit exports | Staging inventory | Production inventory | Release implication |
| --- | ---: | --- | --- | --- |
| Ordinary app services (`functions`) | 14 | Missing all 14 | All 14 region/name pairs present | Staging must receive qualified counterparts before it can test the same ordinary workflows. |
| Public intake/vault | 17 | All names present | All names present | Several deployment hashes differ within and between environments; image/source/settings equivalence remains open. |
| Account administration | 4 | All names present | Missing all four | Production frontend promotion depends on its matched account service and MFA qualification. |
| Employee identity linking | 7 | All names present | Missing all seven | Preserve activation boundaries; presence in Staging is not permission to enable or promote. |
| Staging health endpoint | 1 | Present | Absent | Intentional Staging-only endpoint, not a required Production addition. |

Of the 26 direct callables configured in `assets/js/config/pal-firebase.js`, 10 have no matching Staging region/name entry: email, text, safety drafting, integration health, employee center/form submission, and the four daily-access operations. Production lacks the four configured account-management calls. This identifies missing dependencies, not proof that each path was invoked or failed. The extra Production `us-central1/submitEmployeeFieldForm` differs from the configured `us-east1` caller; preserve it until callers and rollback are established. No deletion is proposed.

The scanner preparation script also referenced an omitted source patch. `scanner/clamav-v3.6.0/pal-hardening.patch` has now been restored as exact Git blob `96d9f1c115bf27b141f2001ffe746726d5a66990` from the retained November 17 checkpoint. Its patch structure covers 11 upstream paths and parses successfully; it was not applied, built, installed or executed. The new scanner README explains these limits. No scanner image-equivalence credit is inferred.

### Next approval boundary: consolidated release comparison R01

Prepared, **not run or approved**: one read-only session across `pal-safety-hub-staging` and `pal-safety-hub` to verify website file hashes/rollback versions, deployed function and scanner images/revisions/traffic, runtime identities and named non-secret configuration, plus the directly related bucket and invocation-policy metadata. Use existing authorized Google tooling/Console, with official documentation and installed-tool inspection included so setup does not require a new approval for each field.

Limits: 60 minutes after verified readiness; at most 100 metadata calls, 160 function/service summary rows, 80 current/traffic revision details, six bucket metadata reads, six invocation-policy reads, six official documentation pages, 60 browser views/four temporary tabs, and 8 MiB retained filtered evidence. Sub-limits count within the total call budget. No submitted failed or uncertain request is repeated; recoverable UI navigation/setup errors before submission may be repaired, and independent read lanes may continue. Stop an affected lane on errors, unsupported safe projection, new/broader consent, concurrent rollout or exceeded limits.

No app endpoints, customer/employee records, object contents, logs, secret values, tokens in output, SDK/emulator tests, downloads of source/images/packages, installation, builds, deployments, activation, traffic/permission/bucket/rules changes, deletion or cleanup. No paid compute is started. Existing roles, user tabs, source and evidence are preserved. The output is a concrete release comparison and the next executable release/test proposal; it does not itself authorize deployment. Exact target lists, input hashes and inspection limits are retained in the private alignment evidence directory.

## Still needed before a deployment can be prepared

- A complete version comparison for backend artifacts, scanner service and their environment bindings. Deployed rule source is now identified above, but same-version behavior is not yet qualified. The function-name inventory alone is insufficient.
- Runtime private-upload compatibility and Package 6 acceptance. The Storage-to-Firestore service permission prerequisite is now verified in both environments.
- The missing implementation and qualification above. This is not solved by another generic approval.
- The website artifact and its local manifest are prepared above. The server/rules release manifest, synthetic acceptance cases and verified live rollback targets still need completion after the read-only comparison. Do not run a broad `firebase deploy` from this review branch or activate incomplete features merely to make versions equal.

Source publication and read-only inventory changed no live settings or data. The separately approved Firebase Storage service-agent role additions in Staging and Production are the only live changes recorded above. The original working checkout and all prior evidence remain preserved.
