# PAL scanner source overlay

`pal-hardening.patch` is the retained source overlay for Google's
`GoogleCloudPlatform/docker-clamav-malware-scanner` at commit
`0db019c9f09494215aa4485b71094e9b8d5ea90b`. Its Git blob is
`96d9f1c115bf27b141f2001ffe746726d5a66990`, restored unchanged from PAL's
November 17 source checkpoint. It was omitted from the initial source import;
the accompanying preparation script requires it.

The patch contains container/dependency changes, startup validation, authoritative
object metadata handling, and initial-scan/rescan callback code and tests.
Publishing it does not identify the currently deployed scanner image or prove
that the patched callbacks are running. Current source/image equivalence and
Staging acceptance remain open; see [release alignment](../../RELEASE_ALIGNMENT.md).

`prepare-and-test.ps1` clones the pinned upstream source, applies this overlay,
installs dependencies, runs an audit/build and executes tests. Do not run it as a
source-review or deployment command: those network, installation and execution
actions require their own approved scope. It was not run for this import.
The old test count is not new validation of this source publication.

No image, dependency archive, private evidence or credentials are included here.
This directory is excluded from website Hosting. Build, image qualification,
environment-specific identity/callback configuration and deployment remain
separate steps; no service is activated by this source restoration.
