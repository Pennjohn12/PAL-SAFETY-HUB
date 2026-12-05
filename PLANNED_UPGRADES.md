# Planned PAL upgrades

## Upgrade #1 — Daily Safety and Report Forms

Recorded November 30, 2026 at John's request. **Status: parked for future work; implementation has not started.**

### Purpose

Give supervisors and foremen a guided, question-by-question way to complete daily paperwork. Their answers populate the existing form. Preserve the daily safety sheet's exact appearance and existing crew-signature methods.

### Daily safety workflow

1. Select **New Daily Safety** and choose the project and job number. Show only projects the signed-in foreman is assigned and authorized to access. John proposed typed entry or dropdown selection; recommended behavior is to fill the job number from the selected project. Typed information must not grant project access.
2. Choose or enter the date.
3. Choose two topics discussed, using typed answers or a preloaded topic library. John can supply topics; AI can help prepare suggestions for review.
4. Describe work locations and tasks. Allow typed entries and multiple crew/location/task rows, such as one crew spraying fireproofing on floor 15 and another cleaning floor 12.
5. For each topic, enter or select a hazard, then enter or select its control. Suggested text remains editable and must reflect actual work conditions.
6. Add comments, either typed or chosen from reviewed reusable wording.
7. Show a preview of the completed existing safety sheet. The foreman reviews and corrects it, confirms the preparer and date, and signs using the existing typed-name signature approach. Bind the signer to the signed-in authorized person; wording should confirm review and approval, including any assisted text.
8. Collect crew signatures through the existing supported methods.

Manual entry and assistance belong in one flow rather than separate manual and AI forms. AI suggestions must not invent site conditions, inspections or completed safety actions. The foreman remains responsible for reviewing the completed sheet before signing.

### Daily reports and proposed conveniences

Include daily report forms in this upgrade, using the same guided-entry approach. Their exact questions and field mapping remain to be defined. Start with daily safety, then reuse the approach for daily reports.

Proposed conveniences discussed: Back/Next navigation, saved progress, automatic project/job association and repeatable work-location rows. Preserve the security requirements for project access, signer identity and revisions after signing.

Initial assessment: feasible as a medium-sized feature; no app rebuild is needed. Detailed effort and scheduling remain to be assessed when this upgrade is resumed.

### Current place

John asked to set this upgrade aside. It is not part of the active security fixes. The security discussion has covered **issues #5 through #8**. John authorized the local correction to issue #7's concurrent email accounting; see `SECURITY_STATUS.md` for its implementation and validation status. The review originally had seven findings; its SSN-disclosure addendum brought the total to eight. Discussion does not close a finding or establish a deployed fix.

## Additional security options for later review

Recorded November 30, 2026 at John's request. Keep these Google/Firebase options available if needed or requested; no settings changes or implementation are authorized by saving this note.

- Document-specific Firebase rules, server authorization and narrowly scoped service permissions.
- Private document storage with Public Access Prevention and compatible uniform access controls. Preserve ordinary file workflows; signed download links require their own controls.
- Firebase Authentication with Identity Platform, including authenticator-app MFA and server-enforced fresh verification for sensitive actions.
- Firebase App Check as an additional defense against abusive requests, alongside user authorization.
- Google Data Access audit logs plus trusted PAL records associating operations with the requesting user. Verify coverage and usage costs before enabling additional logging.
- Customer-managed encryption keys through Cloud KMS for additional control over encryption-key management.

These are available capabilities, not a record that all are enabled in PAL. Optional enhancements do not replace required repairs to document access, approval consumption, MFA enforcement or authoritative activity logging. In particular, existing/prepared sensitive-document protections do not close issue #4's duplicate approval-consumption defect.

## Deferred decision — Email allowance and overage policy

John asked on November 30, 2026 to correct concurrent email accounting now and decide the business policy later. Preserve the existing configured monthly allowance (default: 3,000 recipient-sends) and current stop-at-limit behavior during this correction.

Later decide whether the limit should stop additional sends, warn administrators while allowing continued sending, or permit automatic additional usage within an approved budget. Check the provider's actual plan, charges and notification behavior before selecting or enabling an overage policy. Sending one message to ten recipients counts as ten recipient-sends. No increased allowance, paid overage, provider-plan change or new alert guarantee is approved by this note.
