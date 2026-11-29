# AST/pure result-parser tests ONLY. Does not invoke runner, SDK, ports or Java.
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$runner=Join-Path $PSScriptRoot '..\tools\package8-daily-completion-run.ps1'
$tokens=$null;$errors=$null;$tree=[Management.Automation.Language.Parser]::ParseFile($runner,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'COMPLETION_SUPERVISOR_PARSE_FAILED'}
$definitions=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-DailyCompletionEvidence'},$false))
if($definitions.Count -ne 1){throw 'COMPLETION_EVIDENCE_FUNCTION_MISSING'}
. ([scriptblock]::Create($definitions[0].Extent.Text))
$stages=@('GUARD_PASS','SEEDED','JOURNEY_PASS','ORIGINAL_PRESERVED_PASS','CURRENT_AUTH_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS')
$lines=@('TAP version 13')+@($stages|ForEach-Object{'# P8_DAILY_COMPLETION_RUNTIME_'+$_})+@(
  '# Subtest: daily completion preserves original with request-bound signatures and finalization',
  'ok 1 - daily completion preserves original with request-bound signatures and finalization','  ---','  duration_ms: 123.45',"  type: 'test'",'  ...',
  '1..1','# tests 1','# suites 0','# pass 1','# fail 0','# cancelled 0','# skipped 0','# todo 0','# duration_ms 234.56')
$valid=$lines -join "`n"
if(-not (Get-DailyCompletionEvidence $valid '' 0).Pass){throw 'STANDARD_TAP_REJECTED'}
foreach($case in @(
  ($valid+"`n# SDK warning"),($valid.Replace('# suites 0','# suites 1')),($valid.Replace('# suites 0','')),
  ($valid.Replace('# pass 1','# pass 0')),($valid.Replace('# fail 0','# fail 1')),
  ($valid.Replace('# P8_DAILY_COMPLETION_RUNTIME_SEEDED','# P8_DAILY_COMPLETION_RUNTIME_MATRIX_PASS')),
  ($valid.Replace('# P8_DAILY_COMPLETION_RUNTIME_CLOSED_PASS','')),
  ($valid+"`n# tests 1"),($valid+"`n# P8_DAILY_COMPLETION_RUNTIME_CLOSED_PASS"))){
  if((Get-DailyCompletionEvidence $case '' 0).Pass){throw 'INVALID_TAP_ACCEPTED'}
}
if((Get-DailyCompletionEvidence $valid 'private provider error' 0).Pass -or (Get-DailyCompletionEvidence $valid '' 1).Pass){throw 'FAILED_PROCESS_ACCEPTED'}
Write-Output 'P8_DAILY_COMPLETION_SUPERVISOR_OFFLINE_PASS|AST|STANDARD_TAP|DENIALS|NO_RUNNER_EXECUTION'
