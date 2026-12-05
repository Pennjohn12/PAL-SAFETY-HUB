# PAL Safety Hub

PAL Safety Hub is a Firebase-backed web application supporting safety reporting, employee onboarding, project workflows, and document access.

## Start here

- [Current source and release alignment](RELEASE_ALIGNMENT.md): November 28 source import, verified live versions, and remaining release gates. **This review branch is not a deployment candidate.**
- [Architecture overview](ARCHITECTURE.md): components and security boundaries.
- [Security status](SECURITY_STATUS.md): what this snapshot does and does not demonstrate.
- [IT review guide](SECURITY_REVIEW.md): scope, priorities, and reporting guidance.

## Source version and ongoing security work

Updated November 28, 2026. This branch imports committed application, configuration, and test source from local checkpoint `dbf429a5e3a06330cc7abab8bc45172a6019ea11` (November 17) onto public main `ab30e77c6332cda808c5be2ce3f34f35b5a40224`. It also includes the later isolated employee-certification source, the existing mobile ticket controls, and an inactive daily-safety candidate, as itemized in the alignment record. Private development history and execution evidence are excluded. Employee uploads remain disabled; original local copies and Dave's private snapshot are preserved.

Production and Staging still serve their recorded August releases. Importing source into GitHub does not deploy it. Read the current alignment record before attempting any release.

The security program is ongoing. Local tests, emulator tests, synthetic Staging tests, and Production release are separate milestones. This source is available for technical review, not as a claim that all planned hardening is complete or independently certified.

## Repository map

| Location | Purpose |
| --- | --- |
| `index.html`, `projects.html` | Main browser pages and workflows |
| `assets/` | Shared browser assets and configuration |
| `functions/` | Server-side Firebase Functions |
| `firestore.rules`, `storage.rules` | Database and object-access rules |
| `firebase*.json`, `.firebaserc` | Hosting, service, and project configuration |
| `tests/` | Automated checks included in this snapshot |
| `tools/` | Supporting source tools; private run plans and evidence are excluded |
| `jobsiteresources-site/` | Related jobsite-resource site materials |

Orientation materials, proposals, and older implementation notes are supporting documents, not proof of current deployed controls. Verify the age and scope of role-assignment and deployment instructions before relying on them.

## Reviewing safely

Start with a source-only review; live account access is not required to read the code. Do not run deployment scripts, connect tests to live projects, or use real employee records as test data. Dynamic testing requires an agreed environment and synthetic test scope.

Report findings privately to the repository owner through the agreed review channel. Include the reviewed commit, component, impact, and evidence. Do not place credentials, personal data, or exploit details in public issues.

## Public configuration

This repository is public: source review does not require write access. Firebase browser configuration is designed for client applications; authorization must be enforced by backend controls and Security Rules, with appropriate API restrictions. See [Firebase API-key guidance](https://firebase.google.com/docs/projects/api-keys). Private credentials and sensitive records must not be included in review submissions.
