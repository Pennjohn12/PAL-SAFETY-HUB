# PAL source and release alignment

Updated November 29, 2026, New York. The November 28 inventory and ALIGN-R01 inspected serving revisions, named storage settings and invocation policies. ALIGN-R02 checked build prerequisites and the current Hosting channel. ALIGN-R03 has now created and verified the dedicated Staging build foundation. Findings below distinguish these configuration changes from live application acceptance.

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

### ALIGN-R01 result and corrected release package

**Executed under John's approval, with limitations recorded.** The read-only session collected 61 function entries, 62 Cloud Run services, 65 revision descriptions, four bucket metadata records, six related invocation policies, and file metadata for the two named Hosting versions. Every one of the 62 observed traffic targets maps to a retained revision and immutable image digest. These are configuration observations, not workflow tests or source/image-equivalence proof. Private filtered evidence and hashes remain outside this public repository.

Production's current Hosting release still points to `cdede765df9cab9f`. R01's Staging channel command exited successfully but its JSON could not be parsed; it was not retried under R01. The separately approved ALIGN-R02 read subsequently confirmed `ce0dcb55fcb37d0d` as Staging's current finalized Hosting version, released August 31 at 00:16:38 UTC. Both R01 file lists fit one page. All paths and four selected file hashes per site were retained; this is not a retained hash manifest for every deployed file.

| Boundary | Staging observation | Production observation | Required work |
| --- | --- | --- | --- |
| Upload issuer actually serving traffic | `00005-ril`, 100%; default Compute identity; image `000fae07d22b…` | `00001-kup`, 100%; default Compute identity; image `e7f5fff114c0…` | Build/qualify the corrected issuer and effective authority. Staging's newer `00006-csg` specifies the intended vault account but is not serving and has no resolved image digest in this record. The identity gap remains open. |
| Scanner actually serving traffic | `00010-p6g`, 100%; image `ab00939cb01d…`; rescan callback only | `00002-mc8`, 100%; image `e0de7bbb029e…`; initial and rescan callbacks | Qualify the selected Staging scanner/callback combination before changing traffic. Staging `00015-qvl` has both callback settings and the newer image, but is not serving. `00017-2d2` has only the rescan callback. No traffic switch is implied. |
| Service-level invocation policy | Scanner and initial callback have no direct `roles/run.invoker` binding in their returned policies; rescan callback names the scanner account | Scanner and both callbacks name the Production scanner account | Check effective inherited/conditional authority and actual token audiences. An empty direct policy is not proof of no inherited permission; a named binding is not runtime acceptance. |
| Default upload bucket | Fine-grained access; public-access prevention `inherited`; metageneration 4; default ACL includes project owners/editors/viewers | Same access modes; metageneration 3; project-scoped default ACL | Resolve private-object behavior together with ordinary-file compatibility. These settings alone prove neither public exposure nor private-upload acceptance. No bucket change is proposed here. |
| Quarantine bucket | Uniform access, public-access prevention enforced, metageneration 21 | Uniform access, public-access prevention enforced, metageneration 6 | Preserve these settings and qualify the exact runtime object's ownership/version/authority. No object was listed or read. |

The configuration maps confirm the earlier missing-service inventory. Production explicitly carries disabled retention/retry settings on the relevant vault services. Staging's employee-link activation settings are disabled. An absent setting elsewhere is not treated as proof of runtime behavior. The scanner's configured callback URL is not evidence of the audience it actually sends in a token.

**Local preservation correction completed:** the earlier 110-file package omitted six already-published static URLs: the narration text, the maintenance page, and four nested Jobsite Resources pages. The packaging tool and root Hosting exclusions now retain those exact tracked paths. This does not activate maintenance mode or alter the separate Jobsite Resources site. The fresh package has **116 files / 129,841,791 bytes**, 115 committed Git blobs from `4d6a94fd121a24b42bf199a74992bf0f9199f5d0` plus the existing video; all written bytes and the complete file set were verified. Its aggregate SHA-256 is `61e831582fee3bf5e0b54df70db532db20647b4dc65e9ffa03469f9a40cf3a71`. The previous package is preserved.

The local video's gzip-level-9 SHA-256 is `1d2f6bfb3bae885f8a873f32f4b87b185a4adfe8470804e8e29f666ffbb84059`, exactly matching the media hash returned for both named Hosting versions. This resolves the video preservation comparison without downloading it again. Its raw SHA-256 remains `c416a79598d3bf7d82c9dbbb78286477780afcdce95e18648e01ce92e1cc8526`. The new app/config files still differ from the inspected releases.

The remaining path omissions are Firebase's reserved `/__/firebase/` initialization URLs and publicly served rules-source files. Reserved provider endpoints must not be copied into the app package. Omitting static rules-source URLs must be explicitly included in release approval; it does not change the separately deployed active rules. Equality of the six preserved static files to their currently served encoded bytes remains unqualified; only their paths and exact selected Git bytes are established.

The session stayed read-only after the separately approved Cloud Shell authorization. No application endpoint, live record, object content, SDK/emulator test, installation, build, deployment, traffic/rules/bucket/IAM change or cleanup ran. The Staging channel parsing failure was not retried. A malformed local aggregate-hash projection was discarded without repeating its metadata request. Revision condition fields were unavailable and carry no readiness credit. Remote inspection ended at the conservative browser-view budget; only local reconciliation followed. User tabs and all evidence were preserved, and the owned temporary inspection tab was closed.

### ALIGN-R02 result: build prerequisites

**The approved read-only pass is closed.** It made 21 metadata requests: 16 succeeded, one established that the proposed build account is absent, three account-policy reads failed, and one effective-access evaluation was unavailable. Six public documentation pages and retained installed-tool source were reviewed. No build, deployment, source/image/package transfer, installation, app-data access or permission/settings change ran. No submitted failed request was retried. The filtered metadata transfer matched its remote SHA-256, `d3f7d8890dc979f64dc842f1d60c6ebddd57434c073b4a883628cd44b6d43d58`; private evidence remains outside this repository.

| Verified prerequisite | Result and consequence |
| --- | --- |
| Dedicated build identity | `pal-staging-p6-build` does not exist. The current Cloud Build default is the Compute account, which has project Editor. That broad default must not silently replace the proposed dedicated account. |
| Caller and enabled services | John's eight requested project permissions were returned. Cloud Build, Artifact Registry and Cloud Run APIs are enabled. This does not establish every future resource-specific permission. |
| Image preservation | `gcf-artifacts` has a DELETE policy for any-tag artifacts older than 86,400 seconds. The pending recipe's destination cannot be relied on to preserve candidate and rollback images. A separate retained destination is proposed; the existing policy has not been changed. |
| Source bucket | The named source bucket is in US-CENTRAL1, metageneration 2, with locked uniform access, versioning and seven-day soft delete. Its lifecycle can delete noncurrent versions after three newer versions. No object was listed or read; these settings are not an archive-retention guarantee. |
| Scanner invocation authority | Project IAM names the Staging scanner in `roles/run.invoker`. R01's empty direct initial-callback policy therefore cannot establish lack of invocation permission. Effective deny/conditional authority and actual token audience remain unqualified. |
| Upload/scanner bucket grants | The vault account has object-user access on the default bucket and object-creator access on quarantine; the scanner has object-admin access on quarantine. These grants do not prove private-upload behavior or normal-file compatibility. |
| Current Staging Hosting | The current channel is confirmed as finalized `ce0dcb55fcb37d0d`. No Hosting release changed. |

Three service-account policy requests mistakenly used GET; the installed SDK source subsequently confirmed that the method requires POST. Their 404 errors are not evidence that those existing accounts or policies are absent. A supported Policy Troubleshooter request returned `SERVICE_DISABLED`; that API was not enabled and the remaining proposed evaluations were skipped. Both limitations are recorded without claiming effective-access acceptance.

Installed gcloud 592.0.0 source shows that local submission generates a randomized source object name, records the returned object generation, creates a build and uses the returned operation metadata to identify it. Asynchronous submission avoids automatic log streaming; cancellation addresses a specified build. This source review does not qualify actual transport retry/lost-acknowledgement behavior, source creation preconditions, cancellation completion, dependency execution or image startup. No unchanged passing suite was repeated.

### ALIGN-R03 result: Staging build foundation complete

**All five approved changes succeeded and were read back.** The session completed November 29 at 05:45:25 UTC, with credentials and raw policy variables cleared by 05:47:09 UTC. It made 15 metadata/permission reads, five mutations and one owned-operation status read. The two initial 404 responses established that the new account and repository did not already exist. No submitted request failed or was retried.

| Completed configuration | Verified result |
| --- | --- |
| Dedicated build identity | `pal-staging-p6-build@pal-safety-hub-staging.iam.gserviceaccount.com`, immutable unique ID `112729042195689433796`. No keys or runtime grants were created. |
| Preserved image destination | New `us-central1/pal-reviewed-releases` Docker repository: immutable tags, no cleanup policies, cleanup dry-run enabled and vulnerability scanning disabled. The creation operation completed. No image was uploaded. |
| Source permission | Only the new build account was added as `roles/storage.objectViewer`, conditional on the exact `pal-p6-targeted-upload-build-r01/source/` object prefix in the existing source bucket. |
| Output permission | Only the new build account received `roles/artifactregistry.writer` on the new repository. |
| Build logging permission | Only the new build account was added to the existing unconditional Staging `roles/logging.logWriter` binding. |

For each of the three policy writes, canonical comparison confirmed that the write response and fresh readback exactly matched the original policy plus the approved addition. Existing bindings were preserved. Source-bucket settings also matched their pre-write projection except for metageneration advancing from 2 to 3 after the IAM update. Versioning, lifecycle, locked uniform access, public-access prevention and seven-day soft delete were unchanged. The old `gcf-artifacts` deletion policy, application buckets, runtime identities and Production were untouched.

The filtered remote report was copied locally and verified against its remote byte count and SHA-256: 7,441 bytes, `2338be2ef4569136136445cdd5670945263f8b36e3daa35f3f76a49df4a2cf98`. Private evidence remains outside the repository. Two initial local shell formatting/account-selection issues were corrected before any API request; no account configuration or submitted request was retried. No build, source/image transfer, dependency installation, app-data access, deployment, activation or cleanup ran. The existing Cloud Shell tab was preserved at its normal prompt; no owned background application process was started.

**Local integration completed:** the source recipe now targets `pal-reviewed-releases/pal-p6-targeted-upload:source-37976d7478c829ad`. The two affected offline checks passed, including rejection of the old `gcf-artifacts` destination. They used retained text/JSON fixtures and built-in Node modules; no SDK, network, image or build executed. The 54,751-byte targeted source archive is unchanged, SHA-256 `37976d7478c829adbe8c2bcef3edf8003d02ede5a3c5c77f6f77583c862d35b9`. This verifies recipe preparation, not image equivalence or private-upload behavior.

### ALIGN-R04 result and candidate-build preparation

**Completed November 29 under the specific approval.** All three current-caller permission checks returned HTTP 200 and every requested permission: use of the dedicated build account, build creation/status/cancellation, service usage/log inspection, and source-object create/read. No permission was added. These checks do not establish service-agent or build-runtime success.

The four-request public Docker metadata chain resolved `buildpacksio/lifecycle:0.21.14` to exactly one Linux/amd64 manifest. Its 2,522 bytes match SHA-256 `ab9758c4ed750f3549fe6ad98152aeaeda51879a5ddd0b3231baea439fb88926`; the 1,392-byte index hash is `cbb03f9ef71e9b80416445cfee8b6869805e98924090c49ee03404daa73bab3a`. The recipe now passes that immutable reference explicitly. No config blob, layer or binary was downloaded or executed. The expected anonymous 401 challenge was part of the approved authentication sequence; no failed request was retried.

The eight approved method references established create-only Storage upload and regional build/create/get/cancel contracts. The retained `gcloud builds submit` precondition gap was reused, not retested. The generated supervisor therefore uses bounded direct requests rather than that historical argument vector. The Google and Docker tokens were cleared, foreground requests completed, and the existing Cloud Shell tab was preserved. The 6,292-byte filtered report was verified against remote SHA-256 `02327376dd15eddb58289e6ba6483d9eaefb73c26024627e7ad271e96a0f4d10`. Private evidence remains outside this repository. No source transfer, installation, build, deployment, app-data access or settings change occurred.

**Local preparation is concrete:** `tools/package6-targeted-upload-build-supervisor-source.mjs` generates the unchanged 54,751-byte source archive, exact Build JSON, Bash supervisor and native offline harness. It prepares 29 transfer commands with checksum admission and no overwrite. The supervisor requires source/image destination absence, `ifGenerationMatch=0`, acknowledged source generation/content and exact-generation readback before a single build submission. It associates the returned build with the submitted source, account and configuration before taking cancellation authority. Lost creation acknowledgements stop without resubmission or guessed cancellation. Primary and closure outcomes remain separate; an accepted cancel requires independent terminal observation. Successful-build acceptance requires exact source provenance and output-image digest. The image is not deployed or started as an app by this preparation.

Five distinct new/affected built-in Node checks passed. Only affected transfer/transport checks were repeated after subsequent local refinements. At R04 closure, the ten native Bash/jq fake-transport cases were prepared but unrun; their subsequent execution is recorded under R05 below. Prior SDK/emulator and application checks were not repeated.

### ALIGN-R05 result: native checks passed; candidate build failed

**The approved attempt ran once on November 29.** All 27 input pins matched. Four exact files totaling 76,716 decoded bytes were transferred into the fresh private Cloud Shell folder. All ten native Bash/jq cases passed using fake HTTP responses and no-op delays: normal completion, existing source, lost upload acknowledgement, wrong upload hash, changed generation, lost build acknowledgement, wrong build owner, failed observation, failed closure and wrong provenance. These qualify the tested supervisor contracts; they are not live provider fault-injection tests.

The real source upload then succeeded with create-if-absent protection, exact MD5/CRC32C/size admission and generation-bound metadata readback. Google fetched that exact source generation, and its build provenance contains the matching archive SHA-256 and MD5. The dedicated account and pinned build configuration were verified from the returned build.

| Executed milestone | Verified outcome |
| --- | --- |
| Native supervisor qualification | 10/10 passed; no unchanged application or emulator suite rerun. |
| Source upload and readback | 54,751-byte archive, SHA-256 `37976d7478c829adbe8c2bcef3edf8003d02ede5a3c5c77f6f77583c862d35b9`, generation `1795938118138021`. |
| Candidate build | `19984b33-415b-46e4-b88a-e8056d82d7cc`, created 07:41:58 UTC, finished 07:44:37 UTC, overall **FAILURE**. |
| Managed steps | Both `build-targeted-upload` and `record-targeted-upload-image` returned **SUCCESS**. The final PUSH phase followed them. |
| Image acceptance | **Not established.** Final metadata has no accepted output-image digest or explanatory failure detail. A successful step is not a successful overall build. |
| Closure and preservation | Terminal failure and supervisor exit confirmed; 13 explicit API requests, one source upload, one build create, zero cancels/retries. Owned temporary terminal closed; original user terminal, source, partial output and evidence preserved. |

The managed build consumed the source package and ran the pinned build images. This advances beyond source-only preparation, but does not prove frozen-dependency closure, app startup, private-upload compatibility or a deployable image. No service, traffic, IAM, bucket setting, application data or Production release changed. No cleanup ran.

The final receipt (7,887 bytes, SHA-256 `4e4d204de0720ac9de1ec99d556c2ab777183a1dff55d2c9f43cf1cba805c97c`) and the remote evidence manifest (15,328 bytes, SHA-256 `e837d6e3bb25e1908c7ff2449b24a0566a7b1b4810788ee1dedfd5e6826e3d72`) were copied locally and hash-verified. The remote manifest covers 109 files / 313,714 bytes before the manifest itself. Private execution receipts remain outside this public repository.

### Next executable boundary

**ALIGN-R06 completed November 29, 08:49:26 UTC.** The one read-only invocation exited successfully after three requests: the exact tag and two log pages. The tag exists at digest `sha256:53e96da27ebc3eccdd653ffcb08c3b0f1ad063cb89dc1ad6d515c26bf88ef5f9`. The captured log explicitly identifies the final error: the publisher could not update that tag because repository tag immutability is enabled. Cloud Build exhausted ten internal push attempts; the R05 supervisor submitted only one build and did not resubmit it. The log's internal retry count must not be confused with that one-run limit.

The cause is the prepared recipe's duplicate publication: `pack --publish` followed by Cloud Build's top-level `images[]` publication after the Docker pull. The repository protection remains intact. The current source-only recipe now omits `images[]`, retaining pack as the sole publisher and the pinned Docker pull as readback. Future output-digest acceptance must use separately associated registry/exporter evidence; it cannot assume `results.images` will be supplied by Cloud Build. This corrected configuration has not been executed or approved for another build.

**Three affected offline checks passed (310.5826 ms).** They verify the corrected composition, exact preservation of all four historical R05 artifact hashes, and historical transfer round-trip. The R05 generator now identifies its output as consumed historical evidence and exposes no active transfer or invocation. Prior native cases and unchanged application/emulator tests were not rerun. No security setting, permission, app source, lockfile or archive was weakened or changed to obtain these results.

The 45,278-byte filtered report matched SHA-256 `8e87ba1af73e025df58ff2f5289a7aebf3bdf291df9a161113dfa043ed50a863`. The 1,985-byte remote manifest matched `8e8163afc0a10d9e179ebc131b3fd963babe5bbd0b8d48e4d13a2439b311162d`; it covers 16 files / 398,036 bytes before the manifest itself. All evidence and the existing image/source are preserved. No cloud mutation, rebuild, deployment or cleanup ran in R06.

**Remaining image qualification:** the two permitted pages contained 400 final-push messages and still had a continuation token. They establish the error, not a full-log review or the earlier exporter digest, selected toolchain and launch process. R05 remains a failed build, and the tag alone is not source/image acceptance.

### ALIGN-R07 result: source-to-image association verified

**Completed November 29, 10:03:52 UTC.** All 13 pins matched and the transferred reader passed its native syntax check. One invocation made two successful read-only requests: the exact immutable image metadata and one earlier-build log page. That page returned all 379 entries in the approved 07:41:58–07:44:03 UTC window, with no continuation token. No request was retried. The two official [image method](https://docs.cloud.google.com/artifact-registry/docs/reference/rest/v1/projects.locations.repositories.dockerImages/get) and [resource](https://docs.cloud.google.com/artifact-registry/docs/reference/rest/v1/projects.locations.repositories.dockerImages) contracts matched the prepared request.

- [x] Associate the corrected 54,751-byte source archive with the preserved candidate digest. R05's exact source-generation/SHA-256 provenance, R07's exporter digest, the subsequent Docker pull digest, and Artifact Registry's immutable image URI all agree on `sha256:53e96da27ebc3eccdd653ffcb08c3b0f1ad063cb89dc1ad6d515c26bf88ef5f9`.
- [x] Review the actual install/detection output: Node **22.23.5**, pnpm **11.19.0**, 307 installed packages, an up-to-date lock with resolution skipped, and the two permitted `@firebase/util` and `protobufjs` postinstall scripts. The three direct packages report Functions Framework 5.0.5, firebase-admin 13.10.0 and firebase-functions 6.6.0. Only runtime, pnpm and label-image buildpacks participated; the default process is `web`.
- [x] Verify the image's 11 source files and three installed direct-package versions, actual launcher/startup, disabled-upload HTTP denial and owned shutdown. R08 executed the exact isolated check; R09 accepted its complete probe and shutdown receipts. This does not establish a complete installed-dependency inventory or live-upload behavior.

The image metadata reports 482,541,869 bytes and upload time 07:43:10 UTC. Its reported 1980 build timestamp is preserved as metadata, not used as the actual build date. **R05 remains FAILURE** because its final duplicate publication failed; R07 establishes the provenance of the output that survived. No rebuild is needed merely to recover that association. This does not close the live correction, private-upload compatibility, source recovery for other services, or any whole Package 6 outcome.

The filtered report is 58,697 bytes, SHA-256 `d206ea3f0494f4da478c09ee8eb033ef17440a1ca79145f10560b7fc2da9e891`. The 1,627-byte remote manifest matched `694ad02ddce1d8975c192f63b4cf40d890821ca1d531bb673aaaf03d48469141`, covering 13 files / 429,944 bytes before the manifest itself. Tokens and temporary shell variables were cleared; the original terminal returned to its prompt. All evidence, the source object and candidate image remain preserved. R07 made no cloud mutation and did not run an image, deployment or app-data operation.

### ALIGN-R08: isolated job succeeded; log acceptance resolved by R09

**Executed once on November 29 under John's exact approval.** All 55 input pins matched. The six approved Docker command references were reviewed, and the three exact inputs transferred with matching checksums into a fresh private folder. All nine native Bash/jq safety cases passed using fake transport and no credentials or network. The real supervisor then submitted one qualification job using the existing dedicated account, pinned helper and preserved image digest.

The admitted configuration checks launcher metadata, all 11 source files, Node and three direct-package versions; starts the image once; makes one synthetic disabled-upload request; and stops its associated container. The candidate has no external networking, host credential mounts or exposed ports, and uses one CPU, 512 MiB, 128 processes, a read-only root, 64 MiB temporary filesystem and dropped capabilities. Upload activation, retention and retry remain disabled. The enclosing job's limits are 600 seconds execution and 300 seconds queue.

| R08 milestone | Observed result |
| --- | --- |
| Native supervisor checks | **9/9 passed**, including lost acknowledgement, wrong ownership/configuration, observation/closure failures, failed job, false success and missing worker evidence. |
| Isolated managed job | `0311dc95-20ec-4dfb-9b91-ca8f1f76df15`: **SUCCESS**, with its one `qualify-existing-image` step also **SUCCESS**. Created 13:49:56 UTC; finished 13:51:10 UTC. |
| Required probe and container-stop receipts | **Open at R08 closure; accepted separately in R09 below.** R08's single permitted log read returned an empty page with a continuation marker. R08 prohibited continuation; no second R08 log read occurred. |
| Supervisor and job closure | Supervisor exited at 13:51:29 UTC with `IMAGE_EVIDENCE_UNCONFIRMED` / `TERMINAL_SUCCESS`. Six API requests, one job create, zero uploads/cancels/retries. |
| Live application | No rebuild, new image publication, deployment, traffic change, permission change, application-data operation or cleanup. |

The successful exact job did not itself replace the separately required probe and shutdown log receipts. R09 subsequently resolved that evidence gap without rerunning the image. The existing source/image association remains valid; R05's earlier overall failure and R08's evidence-unconfirmed exit remain historical results.

The retained report is 17,985 bytes, SHA-256 `a751e497b57c7aff9c6d4e3a3aa9bfd061f442f10f327460ddb9e63e3c30b551`. The complete remote manifest is 12,151 bytes, SHA-256 `90efea5ea86d911f7deaa410ac03cd1d2f3bcb929d47e165075148dcb13c4b04`, covering 70 files / 615,929 bytes before the manifest itself. Both copies matched the remote lengths and hashes. Evidence capture closed at 13:53:54 UTC. The owned monitor closed, original tab and all evidence were preserved; the original tab subsequently displayed disconnected. The job was already terminal and the supervisor had returned. No process or test was restarted.

The earlier three local preparation checks and final affected composition check are reused unchanged. They were not rerun for this result. The new native cases above are fake-transport checks, distinct from the actual isolated managed job.

### ALIGN-R09: isolated candidate acceptance complete

**Completed November 29, 17:29:33 UTC.** All 19 input pins matched; the 5,936-byte transferred reader matched its checksum and passed native syntax validation. The one read-only invocation returned all **24 log entries in one page**, with no continuation token, and exited zero. No retry, image execution, rebuild or deployment occurred.

The exact probe reports 11 source files, Node 22.23.5, firebase-admin 13.10.0, firebase-functions 6.6.0, Functions Framework 5.0.5, and the expected disabled-upload denial. Its single shutdown receipt is `PAL_R08_WORKER PRIMARY=QUALIFIED CLOSURE=OWNED_CONTAINER_STOPPED`. Local comparison matched the admitted R08 job script, decoded worker, probe and expected image/file manifest to the retained sources. The complete ordered log has one probe and one matching closure, without contradictory outcomes. This accepts the isolated startup/file/version/disabled-response/shutdown check of image `sha256:53e96da27ebc3eccdd653ffcb08c3b0f1ad063cb89dc1ad6d515c26bf88ef5f9`.

The copied report is 5,452 bytes, SHA-256 `7c6e4f1d41572287ab027a9a425b3c44f6042d76ca4bc9b91508bcb7d9aba8fb`. Its complete owned-root manifest is 2,220 bytes, SHA-256 `1606d6b40a969093d22514e2dd50c8977642201b43511cde98135da484121114`, covering 11 files / 40,790 bytes before the manifest itself. Both copies match their remote hashes. The acceptance receipt is 1,937 bytes, SHA-256 `f643f30849bd110bb2c127d8b26e43d379cd4172229ad79b71fd834dc3951762`. Credential variables were cleared and the original terminal returned to its prompt; all evidence is preserved. Prior tests were not repeated.

This closes one concrete candidate milestone. Live runtime authority, private uploads and ordinary-file compatibility, scanner bindings and the real document journey remain open. The image is not deployed, and GitHub main, Staging and Production remain unaligned.

### ALIGN-R10: release preflight completed; current traffic preserved

**Completed November 29, 17:44:44 UTC.** All 17 input pins matched. The 10,842-byte reader passed checksum and native syntax admission. One invocation completed all **eight read-only requests**, exited zero and made no retry or cloud mutation. Eight official documentation pages were reviewed within the approved limit. The existing terminal and all evidence were preserved; no background app process was started.

- [x] Confirm the supported management route: Google documents Cloud Run Admin API management of existing Functions v2 services. The Cloud Run service definition is authoritative. This does not require rebuilding the already-verified candidate merely to deploy it. [Google's management comparison](https://docs.cloud.google.com/run/docs/functions/comparison).
- [x] Check current release permissions: John received every requested permission, including service update and use of the intended runtime account. The account exists and is not reported disabled. No grants were added. Relevant direct/project bindings do not establish complete effective runtime access to application data.
- [x] Capture the current service's actual release boundary: generation 6, observed generation 6, latest-created revision `00006-csg` failed with a missing-image error; `00005-ril` still serves 100%. These agree with the retained November 28 map. The desired template names the vault account, but that is not the identity of the older serving revision.
- [x] Identify the traffic hazard: desired traffic follows **LATEST**, rather than explicitly naming the working revision. A new ready revision could therefore receive users automatically. The proposed candidate explicitly fixes all traffic to `createpublicintakeuploadv2-00005-ril`; it has no tag or public test URL.
- [ ] Resolve and validate the exact image-update configuration. The current template contains `baseImageUri` and its build configuration enables automatic base-image updates. Generic image deployment support alone does not settle how those fields should change for this separately-built immutable candidate.
- [ ] Deploy and qualify the targeted correction, then prove private-upload and ordinary-file compatibility. **No deployment, activation, application request, IAM/bucket change or Production action occurred in R10.**

The filtered report is 12,966 bytes, SHA-256 `322af4c8b81104c808d319d3e6bc49f695d49a27ebba5acab2e5f00e8acfe39f`. The private acceptance receipt is 2,360 bytes, SHA-256 `b4a3ad35cd4ed9c7497e14919eec0b8bc78586225b37f9a930bbfe7946d77c62`. All 26 pre-manifest files total 69,170 bytes and have mode 0600. The 5,081-byte manifest's own zero-byte construction entry is excluded from final self-verification; its completed bytes were separately hash-verified as `b1c0cd95ce4fc1c8b2cd90209e42cc3d2c22c4191353c9a6c849afa8ff11dc5e`. Total retained remote bytes are 74,251. Private raw configuration and policies remain outside this repository.

### ALIGN-R11: contract review stopped before execution

**John approved ALIGN-R11; the documentation review started November 29 at 17:57:54 UTC. All 18 input pins matched.** The revision-GET documentation retrieval returned a timeout, leaving that required contract unverified. No further retrieval of that failed page was attempted. The original combined documentation output was truncated; it is not treated as reviewed evidence. The available Container, Service and Operation references support the proposed base-update fields and operation association, but do not replace the missing revision contract. No transfer, native invocation, credential request, provider validation or Staging change occurred. The 45-minute execution window never started.

The three unchanged release-preparation files specify one `validateOnly=true` request for this same service after a fresh unchanged-service comparison and a read of its exact serving revision. They preserve ordinary environment/configuration values privately, retain the intended account, keep upload/retention/retry disabled, propose the accepted image digest, explicitly retain old-revision traffic, and limit the future candidate to minimum zero / maximum one instance, one CPU and 512 MiB. Removing the container base-image reference and disabling automatic updates remains a proposed configuration, not an applied change. The old build/source metadata is not represented as provenance for the candidate.

**John approved ALIGN-R12; its two reference reads ran November 29 at 18:04 UTC. All 20 pins matched.** The [Revision resource reference](https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services.revisions) loaded and confirms the immutable revision, runtime-account, container and readiness fields. The exact method page again returned a retrieval timeout. R12 expressly prohibited another reader and required both references before execution, so no transfer, native check, credential request or provider validation ran. Its execution clock never started. This is a documentation-access failure, not a failed Staging validation.

**John approved ALIGN-R13. It stopped at transfer checksum admission on November 29, 18:14:42 UTC.** All 22 local pins matched and the fresh private working folder was created. Duke transcribed one base64 character incorrectly while transferring the validator; the decoded 7,326-byte file failed its SHA-256 check. Both the script and its encoded intermediate are preserved, with their hashes confirming the single-character cause. The incorrect script was never executed. The other two files, native cases, browser reference read, credential request and provider validation did not run. No service setting or app data changed.

**John approved ALIGN-R14. Its direct upload completed November 29 at 19:33:57 UTC.** All 29 pins matched. The existing Cloud Shell session was renewed under the approved same-account authorization, and `.pal-align-r14` was created with owner-only access. The form visibly showed that directory before the single three-file upload, but Cloud Shell's completion table reported the home directory instead. Exact-path checks confirmed the three intended destination files were absent. The three home-directory files match every approved size and SHA-256 (16,144 bytes total); they are owned by John, have one link each and mode 0644. No overwrite prompt appeared; prior existence at those unexpected paths was not captured and is not claimed. The destination-mismatch stop rule prevented copying, permission changes, native testing or provider validation. The uploaded files and previous failed transfer remain preserved.

- [x] Finish the exact revision-method contract review. The separately approved browser read succeeded: [revisions.get](https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services.revisions/get) uses the prepared full revision resource path, an empty GET body, a Revision response and the existing cloud-platform scope. The temporary reference tab was closed. This completes the missing documentation gate; it is not a provider-validation pass.
- [x] Transfer and identify the three exact validation files. Their bytes are now present and checksum-verified in Cloud Shell, although the uploader did not use the selected private directory.
- [x] Place the verified files in the intended private directory. Approved **ALIGN-R15** exclusively copied all three files, reverified their hashes and owner-only mode 0600, and preserved the home-directory originals. No re-upload, overwrite or application-code change occurred.
- [x] Run the nine native Bash/jq checks. All nine passed once with synthetic responses and a receipt bound to the three exact files. These qualify the tested validator paths; they do not prove a live upload journey.
- [ ] Complete provider-validation acceptance and confirm the service remains unchanged afterward. **R15 ran once and stopped after four requests.** The initial service GET exactly matched the retained generation-6 baseline; the serving-revision GET confirmed its expected account/configuration and returned an immutable image digest. The validate-only PATCH returned HTTP 200 with an operation name and proposed Service metadata, but no `done` or `response`. The first lookup of that returned operation gave HTTP 404 `NOT_FOUND`. The validator exited 1, preserved evidence and cleared its token. No retry or final service GET ran; primary validation and post-validation state were unconfirmed at R15 closure. R16 subsequently confirmed unchanged state below. The request had no deployment branch.

The retained proposed-Service metadata matches the submitted containers, account, revision and traffic. It omits requested `minInstanceCount: 0` and `enableAutomaticUpdates: false`; the container base-image field is absent. R16 resolves the meaning of the omitted scalar values below; the validate-only operation lifetime/completion gap remains open. A 200 response, 404 lookup or proposed generation 7 is not proof of deployment, completed validation, or unchanged live state. The exact serving-revision response identifies the old image as `sha256:000fae07d22b8cbb73ae82eee3c42eb037b04051d127e14c5bf70662775cbed9`; it is separate from the candidate image and does not establish full restoration acceptance.

Remote R15 evidence is preserved: 78 files / 128,480 bytes before the 8,539-byte checksum manifest. Its SHA-256 is `4743bf34717867d39ef21675331dd4d7cb3ef3de91d4e0f6ee186db0f4b0d217`. The local record contains the result and provider-file hashes; a complete local copy of the manifest was not verified. A subsequent evidence-download control unexpectedly selected a home-folder transfer despite the entered manifest path. Duke canceled it; the UI reported zero items transferred. That control was not retried. Raw responses remain private in Cloud Shell.

### ALIGN-R16: unchanged live service verified; default-value contract resolved

**Completed November 29, 21:18:02 UTC, within the original approved window.** All 17 pins and checkpoint 63bb3a72 matched again after John restored the browser connection. The one read-only invocation exited zero: one Service GET, zero validation PATCHes and no retry. The entire returned Service equals the retained baseline, including its etag; its 7,222-byte response also matches SHA-256 `54952eb1a5614320067203019b78e3d4c52e486ba159780cd7d63620a6d351fa`. Generation and observed generation remain 6; `00005-ril` still serves 100%. The candidate was not deployed. The foreground returned and its EXIT handler cleared the credential variable.

- [x] Confirm the live service remained unchanged after R15. This closes the earlier post-validation observation gap, without changing R15's unconfirmed validation result.
- [x] Resolve the two omitted scalar defaults from primary source. At googleapis/googleapis commit `fc38bc195c0db21fbf363f2b6d824b191e7496d1`, `RevisionScaling.min_instance_count` and `BuildConfig.enable_automatic_updates` use implicit proto3 presence. An omitted scalar represents its default zero/false value within the present parent object. [Pinned field definitions](https://github.com/googleapis/googleapis/blob/fc38bc195c0db21fbf363f2b6d824b191e7496d1/google/cloud/run/v2/vendor_settings.proto), [ProtoJSON presence rules](https://protobuf.dev/programming-guides/json/).
- [x] Prepare the narrow source correction. The response guard now allows those two absent defaults while retaining rejection of missing parents, explicit null, wrong types/non-default values, unexpected scaling fields, wrong identity/image/revision/traffic, errors and unfinished operations. The old source outside this response guard is byte-identical. This is source preparation, not a native or provider pass.
- [x] Qualify the changed response guard with the 23 native Bash/jq cases. Approved R17 passed all 23 once, including four valid default representations and 19 denials. These call the actual changed function; they make no transport or credential call and create no deployment authorization marker. The earlier nine native cases were not repeated.
- [ ] Resolve full provider-validation acceptance and complete the deployment/restoration implementation. The reviewed Service/Operation declarations do not establish that the returned operation's 404 means success. Metadata-only remains a proposal, not a completed operation or a live-state witness. No repeat validation is authorized or bundled into the proposed native check.

The seven R16 evidence files total 8,389 bytes in the private remote root. The sanitized 842-byte service summary was copied through narrow terminal lines and matched SHA-256 `8f4846af49843fafe986a1e382071e656f76e7eb34c58ae551537b7881efa5f2`. The completion receipt is 3,841 bytes, SHA-256 `2d4a81bc55087f972803ba642a843902126d7be8f824da9e200a945214382c22`. Raw configuration stays private; all earlier evidence and John's tab are preserved. No download control, app request, configuration/IAM change, cleanup or deployment occurred.

**ALIGN-R17 completed November 29 at 21:28:25 UTC.** All 14 input pins matched. One approved transfer placed the two exact source files (13,196 bytes) in a fresh private Cloud Shell directory; their byte counts, hashes, owner-only modes and single-link ownership matched before execution. The 90-second supervisor and 60-second native-check limit were preserved. All **23 focused actual-function Bash/jq checks passed**: four accepted default representations and 19 denials. The foreground exited zero. No credentials, cloud API, provider validation, deployment, app data or cleanup was involved, and the earlier nine cases were not repeated.

The complete copied report is 3,349 bytes, SHA-256 `e71415291b1fa97337234a63ff015329a9bd77676fc165f45181d39f54908621`; its length/hash and all 23 distinct results were verified locally. The preserved remote manifest covers 56 pre-manifest files / 37,493 bytes, all owner `jvpanettiere`, mode 0600, one link. That 6,530-byte manifest has SHA-256 `926c22efc28ce5ca514a35f2f88764cf7f64b66ec1e3d64544093b6a282e7e5b`; it remains remote, with its identity and totals in the copied report. Total remote evidence is 47,372 bytes. The 2,402-byte execution receipt has SHA-256 `d8c091177e2fb45d065149ff5a4bbfe4e551c2cf00b4251da6ff4a373ee037ce`.

R17 qualifies only validator SHA-256 `826a9bcc5024acbdea2e7df706da1be8cf4c51c8a285b36f1bf4d699ac1aea2a` and focused-check SHA-256 `e5ee7e3216af4c133343da23bae57cbe34af3cde996fb0a0749602cad287bdca`. It does not turn the earlier provider operation404 into successful validation or authorize deployment. The next bounded proposal, ALIGN-R18, is a text-only inspection of the installed Google Cloud Run client implementation to resolve that response boundary. No SDK import, credentials, API request or new validation is proposed. The actual release/restoration implementation and provider acceptance are still open.

The [documented validation option](https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/patch) does not persist the request or update resources. The proposed invocation has no actual deployment branch. It admits a completed, associated validation response and separately verifies the service is unchanged afterward; an HTTP 200 alone is insufficient. The serving revision's returned image representation is retained for review, not assumed to be immutable-image proof. Unknown/changed fields, errors or uncertain validation stop without another request to apply the change.

Local source review checked the endpoint restrictions, one validation/no retry, exact three-file transfer reconstruction, credential handling, traffic and disabled-gate composition. **The nine native Bash/jq fake-transport cases passed under R15**: normal completion, changed baseline, wrong serving account, enabled gate, duplicate environment name, lost acknowledgement, wrong validation result, pending operation and changed post-validation service. No unchanged application, SDK or emulator test was repeated. The original R11 request is historical; its native gate is now satisfied for the exact R14/R15 source bytes, while provider acceptance remains open as recorded above.

The future release/restoration outline is now concrete: admit this exact baseline and etag; keep the working revision at 100%; create only the disabled, untagged candidate after separate deployment approval; verify its image/configuration/identity and retained old traffic; do not activate it until scoped app qualification. Preserve both old revisions, source, image and evidence. Restoring user traffic means naming `00005-ril` explicitly, **not** restoring LATEST after creating a candidate. A full executable deployment/restoration supervisor and final serving-image acceptance are still needed after R11; they are not advertised as ready for deployment approval.

## Still needed before a deployment can be prepared

- The serving backend/scanner version map is retained. The targeted upload candidate has source-to-image provenance, isolated runtime acceptance and the general supported management route. Exact custom-image configuration validation, executable deployment/restoration, live effective authority, other services' source/image equivalence and actual scanner audience remain open. Deployed rule source is identified above, but same-version behavior is not yet qualified.
- Runtime private-upload compatibility and Package 6 acceptance. The Storage-to-Firestore service permission prerequisite is now verified in both environments.
- The missing implementation and qualification above. This is not solved by another generic approval.
- The corrected website artifact and its local manifest are prepared above. The server/rules release manifest, synthetic acceptance cases and executable rollback procedures still need completion. Prior Hosting and serving revision targets are identified; restoration has not been executed. Do not run a broad `firebase deploy` from this review branch or activate incomplete features merely to make versions equal.

Source publication and read-only inventory changed no live settings or data. The external changes recorded above are the separately approved Firebase Storage service-agent role additions, ALIGN-R03's Staging build foundation, and ALIGN-R05's source upload and candidate-build attempt with preserved partial output. No application deployment or app-data change has occurred. The original working checkout and all prior evidence remain preserved.
