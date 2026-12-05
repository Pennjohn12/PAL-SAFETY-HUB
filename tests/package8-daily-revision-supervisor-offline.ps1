# AST/pure result-parser tests ONLY. Does not invoke runner, SDK, ports or Java.
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$runner=Join-Path $PSScriptRoot '..\tools\package8-daily-revision-run.ps1'
$tokens=$null;$errors=$null;$tree=[Management.Automation.Language.Parser]::ParseFile($runner,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'REVISION_SUPERVISOR_PARSE_FAILED'}
$definitions=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-DailyRevisionEvidence'},$false))
if($definitions.Count -ne 1){throw 'REVISION_EVIDENCE_FUNCTION_MISSING'}
. ([scriptblock]::Create($definitions[0].Extent.Text))
$stages=@('GUARD_PASS','SEEDED','JOURNEY_PASS','ORIGINAL_PRESERVED_PASS','CURRENT_AUTH_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS')
$lines=@('TAP version 13')+@($stages|ForEach-Object{'# P8_DAILY_REVISION_RUNTIME_'+$_})+@(
  '# Subtest: daily revision preserves original with audited mapping and own signatures',
  'ok 1 - daily revision preserves original with audited mapping and own signatures','  ---','  duration_ms: 123.45',"  type: 'test'",'  ...',
  '1..1','# tests 1','# suites 0','# pass 1','# fail 0','# cancelled 0','# skipped 0','# todo 0','# duration_ms 234.56')
$valid=$lines -join "`n"
if(-not (Get-DailyRevisionEvidence $valid '' 0).Pass){throw 'STANDARD_TAP_REJECTED'}
foreach($case in @(
  ($valid+"`n# SDK warning"),($valid.Replace('# suites 0','# suites 1')),($valid.Replace('# suites 0','')),
  ($valid.Replace('# pass 1','# pass 0')),($valid.Replace('# fail 0','# fail 1')),
  ($valid.Replace('# P8_DAILY_REVISION_RUNTIME_SEEDED','# P8_DAILY_REVISION_RUNTIME_MATRIX_PASS')),
  ($valid.Replace('# P8_DAILY_REVISION_RUNTIME_CLOSED_PASS','')),
  ($valid+"`n# tests 1"),($valid+"`n# P8_DAILY_REVISION_RUNTIME_CLOSED_PASS"))){
  if((Get-DailyRevisionEvidence $case '' 0).Pass){throw 'INVALID_TAP_ACCEPTED'}
}
if((Get-DailyRevisionEvidence $valid 'private provider error' 0).Pass -or (Get-DailyRevisionEvidence $valid '' 1).Pass){throw 'FAILED_PROCESS_ACCEPTED'}
Write-Output 'P8_DAILY_REVISION_SUPERVISOR_OFFLINE_PASS|AST|STANDARD_TAP|DENIALS|NO_RUNNER_EXECUTION'
