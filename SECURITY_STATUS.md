# Security status and evidence boundaries

Updated November 29, 2026. This is a review orientation document, not a certification or independent security attestation. [Current release alignment](RELEASE_ALIGNMENT.md) records the source import and fresh live observations.

## Which version is being reviewed?

This branch contains a source-only import from local checkpoint `dbf429a5e3a06330cc7abab8bc45172a6019ea11`, the later employee-certification source from `16db0c13d4e6ec80387702f51abbaa7bc8a6b2f0`, the existing mobile ticket patch, an inactive daily-safety candidate, and release-documentation/Hosting exclusion fixes. It is based on public main `ab30e77c6332cda808c5be2ce3f34f35b5a40224`; the private development history has not been pushed. No application runtime, SDK, container build or deployment was executed for this source import. Source identity and syntax checks do not establish runtime acceptance.

The retained November 17 Package 6 R09 record reports a local Firestore SDK/emulator pass: 13 journey stages, three denials, 35 synthetic writes and verified shutdown. Authentication, scanner and object behavior were simulated. The retained Package 8 R04 record reports six local Firestore cases with 14 synthetic records and 12 operations. Neither is a complete live-workflow qualification. These results were not rerun for this import.

Current full Storage execution, identity/MFA, private scanner invocation, browser integration, recovery, and release qualification remain incomplete. Package 6's original six outcomes remain open. Retention enforcement and inactive routes must stay disabled. Private records and exact execution plans are excluded from this public branch; tests that depend on them are not represented as runnable or passing here.

The employee-certification upload UI remains unavailable and its new host/worker adapters are unregistered. The imported implementation preserves history and contains owner-bound contracts, but its actual private services, native provider behavior, scanner signature layer and isolated synthetic journey remain unqualified. No new employee upload authority is enabled by publishing this branch.

Release preparation initially assembled 110 website files. ALIGN-R01's subsequent metadata comparison identified six existing static URLs omitted from that draft; the corrected local package now contains 116 files, all readback-verified, with a shared file set and separate environment configurations. The orientation video's encoded hash matches both inspected Hosting versions. This is packaging/preservation evidence only. Source tracing identified missing ordinary Staging services and missing Production account/link services; the fresh inventories confirmed that coverage difference. The scanner's previously omitted hardening patch is restored unchanged for source completeness; only patch structure/source identity were checked, not scanner execution.

The approved read-only ALIGN-R01 comparison retained 65 revision descriptions and mapped all 62 observed traffic targets to immutable image digests. Staging's live issuer still uses the default Compute account despite a newer unused revision specifying the intended vault account; its scanner still serves the older revision with no initial callback setting. Both default upload buckets remain fine-grained with inherited public-access prevention; both quarantine buckets have uniform access and enforced prevention. These observations do not prove private-upload compatibility. Production's current Hosting version was confirmed in R01; the separately approved R02 read resolved R01's Staging current-channel parsing gap and confirmed finalized version `ce0dcb55fcb37d0d`.

ALIGN-R02 is closed. It established that the dedicated build account was missing and that the existing artifact repository has a one-day deletion policy. Project IAM includes the scanner's invocation role; an empty direct service policy does not establish missing inherited permission. Three account-policy reads used the wrong HTTP method and failed without retry; effective-access evaluation was unavailable because its API is disabled. Those limitations remain recorded, not counted as acceptance.

**ALIGN-R03 completed the dedicated Staging build foundation:** the new build account and immutable-tag repository were created, followed by the three approved source-prefix read, repository writer and build-logging grants. All five changes succeeded and were read back; canonical comparisons verified preservation of unrelated permissions and source-bucket settings. No source/image upload, build, installation, deployment or app-data access occurred. The local recipe now uses the new repository and two affected offline checks passed. Actual runtime authority and build behavior remain unqualified.

**ALIGN-R04 completed:** all three caller-permission checks returned the requested permissions, and the public lifecycle image's Linux/amd64 manifest was checksum-verified. No image layer, source transfer, installation, build or deployment ran in R04. Eight method references informed a concrete direct-request supervisor with create-only source upload, receipt/readback association, bounded build observation and cancellation restricted to its associated build ID. The source archive remains unchanged and the lifecycle reference is now immutable. Five distinct affected local checks passed; the ten native Bash/jq cases were prepared for the subsequently approved R05.

**ALIGN-R05 ran once:** all ten native Bash/jq fake-transport cases passed. The real create-only source upload and exact-generation readback succeeded, and Google recorded the matching source SHA-256 and MD5. Both managed build steps succeeded, but the overall build ended in **FAILURE** after its final publishing phase. The final metadata has no explanatory failure detail or accepted output-image digest. Thirteen explicit API requests included one upload and one build creation; no cancel or retry ran. Terminal failure and supervisor exit were verified, the temporary monitor terminal was closed, and evidence/partial artifacts were preserved.

This was actual managed build execution, not just a local model. It does not establish an accepted image, complete dependency closure, app startup, private-upload compatibility, deployment or Package 6 completion. No app settings, traffic, live records or Production release changed.

**ALIGN-R06 identified the publishing error:** the recipe published with pack and then attempted another publication through Cloud Build's `images[]`. The final push was rejected by immutable-tag protection. The exact candidate tag is preserved at digest `sha256:53e96da27ebc3eccdd653ffcb08c3b0f1ad063cb89dc1ad6d515c26bf88ef5f9`. Three read-only requests completed; no cloud mutation or rebuild ran. The 400 retained messages cover final publishing only, not the earlier exporter/launch details. The managed final publisher made ten internal attempts; the supervisor never resubmitted the build.

The current local recipe now has one publisher, with immutability preserved. Three affected checks passed, including exact preservation of the historical R05 files and removal of active instructions for its consumed request. The corrected recipe is unexecuted.

**ALIGN-R07 completed the candidate's source-to-image association.** Its two read-only requests obtained exact image metadata and all 379 messages in the approved earlier-build window. R05's source provenance, the exporter digest, the Docker pull digest and the registry URI agree. The install output identifies Node 22.23.5, pnpm 11.19.0, 307 packages with lock resolution skipped, and only the two allowed postinstall scripts. The default process is `web`; its actual launch, installed-file identity and HTTP behavior remain unqualified. The earlier failed-build status remains unchanged. No image was rebuilt, executed or deployed in R07.

**ALIGN-R08 ran once.** All nine native fake-transport checks passed. The isolated managed job and its single image-check step returned **SUCCESS**. However, the required log read returned an empty page with a continuation marker; R08 allowed no continuation. The supervisor therefore correctly reported `IMAGE_EVIDENCE_UNCONFIRMED` with `TERMINAL_SUCCESS`, exited and preserved evidence. Six API requests, one job create, zero uploads/cancels/retries; no rebuild, deployment, activation or live-data operation. Detailed file/startup/disabled-response/container-stop acceptance remains open until its receipts are reviewed, despite the successful exact job.

**ALIGN-R09 completed the isolated candidate acceptance.** The transferred reader passed checksum/native syntax validation; one read-only request returned all 24 entries with no continuation and exited zero. Exactly one probe reports the expected 11 source files, Node and direct-package versions, and disabled-upload HTTP denial. Exactly one closure reports `PRIMARY=QUALIFIED CLOSURE=OWNED_CONTAINER_STOPPED`. The successful R08 job's script, decoded worker, probe and image/file manifest match the retained sources. Both copied evidence files match remote checksums; the complete manifest covers 11 files / 40,790 bytes. R08's historical evidence-unconfirmed result is preserved, with acceptance recorded separately. No image test, build or prior passing suite was repeated.

**ALIGN-R10 completed eight read-only checks on November 29.** The caller has the requested update and intended-account act-as permissions. Generation 6 still has a failed latest revision pointing to a missing image; the older `00005-ril` serves 100%. The desired identity is not proof of the serving identity. Google supports managing this Functions v2 service through Cloud Run, but the exact custom-image/base-update configuration still requires validation. No deployment or application operation occurred.

**Prepared ALIGN-R11** performs native fake-transport checks, the remaining official contract review and one non-persisting provider validation. Its candidate pins old-revision traffic and the verified image, preserves ordinary configuration, keeps all three activation/retention/retry gates disabled, and proposes minimum zero / maximum one instance. Source and transfer checks completed; the nine native cases and provider validation are unrun. No actual deployment branch exists in this preparation. Live private-upload compatibility, scanner integration, executable deployment/restoration and whole Package 6 acceptance remain open. GitHub, Staging and Production remain unaligned.

The November 28 read-only comparison also found different active Firestore/Storage rule sources in Staging and Production, plus a cross-service permission warning in both. Under John's subsequent specific approvals, each named Firebase Storage service agent received the documented Firestore lookup role. IAM confirms the new and original roles in both environments, and both fully loaded Storage Rules pages no longer show the warning. The initial Production browser-control failure occurred before Save; its explicitly approved resumption completed with one Save and no retry. No rules, live data, deployments or runtime tests were changed or executed. Configuration verification does not establish full workflow acceptance; see the alignment document for remaining release gates.

## What evidence means

| Evidence | Establishes | Does not establish |
| --- | --- | --- |
| Source change | A control is represented in that version | That it was tested or deployed |
| Automated local test | The tested assertions passed under that setup | All production behaviors are safe |
| Emulator test | Specified isolated behavior passed | Live provider or IAM behavior |
| Synthetic Staging test | Specified integration behavior passed in Staging | Production activation or real-account compatibility |
| Deployment inventory | Observed deployed version/configuration at a stated time | Complete application security |
| Independent review | Findings within its stated scope | Certification beyond that scope |

## Continuing work

The security program includes account and role authority, stronger verification for privileged operations, employee linking, project authorization, sensitive-document workflows, auditability, recovery, and operational release controls. Completion and release must be tracked per component and environment. This document deliberately does not assign a blanket “complete” status to the program.

Existing-account compatibility, live provider behavior, remaining legacy access paths, and Production readiness require separate evidence where not already verified. No automatic account migration, role rewrite, or Production deployment is implied by these documents.

## Limited repository credential check

A preparatory pattern scan of public-main history examined 472 text blobs for selected private-key and credential patterns. It skipped 38 binary blobs and three oversized blobs. Matches were Firebase browser API-key configuration; the selected private credential patterns did not produce findings in scanned text.

This is not a comprehensive secret audit: other branches, skipped content, unknown credential formats, and live API restrictions were not cleared by that check. Firebase browser keys are not by themselves private credentials; see [Firebase guidance](https://firebase.google.com/docs/projects/api-keys). Security depends on authorization and appropriate restrictions, not hiding client configuration.

## Historical documentation

Older rule notes, proposals, integration guides, and deployment instructions reflect their original context. Where they conflict with newer security work, request the exact current implementation and evidence rather than relying on historical instructions. Do not represent planned controls as features already protecting Production.
