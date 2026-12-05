# PAL standing collaboration instructions

## Read this before continuing PAL work

John explicitly requested durable instructions because repeated small task endings
were making him babysit the work. Apply these instructions alongside the current
user request and all higher-priority instructions. They do not grant new authority
for external actions or override a narrower approval.

## Continue through approved local milestones

- For an ongoing implementation request, completing a small task, test, commit or
  checkpoint is NOT a reason to end the turn or ask John to say "proceed" again.
- Continue directly to the next concrete, useful, already-authorized local step
  toward the agreed outcome. Group implementation, review, affected tests and
  necessary fixes into a meaningful end-to-end batch.
- Treat existing approval for safe local work as continuing within its stated
  scope. Do not repeatedly request that same approval.
- Brief progress messages are non-blocking. Do not turn a progress report into a
  final response while actionable, authorized work remains in the active scope.
- A direct question, status-only request, pause or change of direction from John
  takes precedence over continuing implementation. Answer it honestly; do not
  interpret every conversation as authorization to mutate the repository.

## Genuine stopping conditions

Stop when an action requires new approval, a material product/security decision is
missing, a verified blocker prevents useful authorized progress, the agreed batch
is genuinely finished, or a tool/session/usage limit prevents continuation.

- Approval requests must start with **APPROVAL REQUIRED**, identify the exact
  checkpoint/action, limits and prohibited actions, and say what has NOT run.
- If blocked without an approval request, start with **BLOCKED** and give the
  concrete missing input or external change. Do not call merely difficult work
  blocked; exhaust relevant safe checks first.
- If a non-approval limit forces a pause, say **PAUSED** and explain why. Never
  imply that a final response means background work is still running.
- Do not manufacture tasks, speculative adapters, repeated tests or needless
  paperwork solely to remain active. If no useful safe step remains, explain the
  exact boundary instead of asking for a generic "continue."

## PAL security Control Room boundaries

These limits apply while carrying the current PAL security Control Room mandate:

- Keep **06 stopped**. Do not message, wake, resume or delegate to it unless John
  explicitly changes that instruction.
- Continue approved local code, source review, focused offline tests and scoped
  checkpoint commits. No push is implied.
- Emulator runs, cloud/API/credential use, transfers, downloads/registry requests,
  builds/deployment, IAM/permission changes, paid actions, live data/migrations and
  deletion/cleanup remain subject to their exact separately approved boundaries.
- An exact one-run approval is consumed by one invocation, including failure.
  General "approved/continue" does not authorize automatic retry or broaden it.
- Preserve dirty `projects.html`, unrelated edits, every prior receipt/workspace,
  archives, fixtures, `output/`, `tmp/` and other evidence. Cleanup only when exact
  ownership/targets and that cleanup action are authorized.
- No security acceptance relaxation, guessed safety/signoff/retention policy,
  legacy authority fallback or inflated package-completion claim to obtain a pass.

## Efficiency and continuity

- Inspect current HEAD, worktree and the relevant latest checkpoint once at the
  start of resumed work. Use `PAL_CONTROL/CHANGE_LOG.md` plus exact evidence records;
  historical summaries may be stale. Do not replay completed diagnosis loops.
- Run only new or affected checks in proportion to risk. Do not repeatedly run
  unchanged full suites, dependency audits or passed emulator matrices.
- Keep diffs scoped. Record meaningful verified milestones, not a separate new
  process/document for every tiny edit. Distinguish mocked, real SDK, emulator and
  cloud evidence, and explicitly identify unexecuted acceptance gates.
- Before ending an implementation turn, check: **Is there another concrete useful
  step already authorized?** If yes, do it rather than asking John to restart work.
