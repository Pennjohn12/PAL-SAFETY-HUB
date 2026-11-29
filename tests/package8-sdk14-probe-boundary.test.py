"""Source-only checks: never launch pnpm, the runner or network clients."""
import ast
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / 'tools/package8-current-source-registry-validation.ps1'
EXTRACTOR = ROOT / 'tools/package8-current-source-extract.py'


class Sdk14ProbeBoundary(unittest.TestCase):
    def test_new_mode_is_exclusive_and_root_executed(self):
        source = RUNNER.read_text(encoding='utf-8')
        self.assertIn('[switch]$ApprovedSdk14Probe', source)
        self.assertIn('MODE_CONFLICT', source)
        self.assertIn("$Executor -ne 'CONTROL_ROOM'", source)
        self.assertIn('pal-p8-current-source-sdk14-probe-8de4d9b.lock', source)
        self.assertNotIn('Remove-Item -LiteralPath $executionLock', source)

    def test_exact_candidate_versions_without_forge_fork_or_waiver(self):
        source = RUNNER.read_text(encoding='utf-8')
        for target in ('14.5.0', '7.4.0', '3.1.8', '1.14.5', '2.0.8'):
            self.assertIn(target, source)
        self.assertIn("'--strict-peer-dependencies'", source)
        self.assertIn("'--ignore-scripts'", source)
        self.assertIn("'--frozen-lockfile'", source)
        self.assertIn('tarball:|node-forge', source)
        for forbidden in ('audit-level', 'ignoreCves', 'ignore-cves', '1.4.1', 'git+https', 'npm:@'):
            self.assertNotIn(forbidden, source)

    def test_resolution_is_probe_only_and_followed_by_frozen_validation(self):
        source = RUNNER.read_text(encoding='utf-8')
        start = source.index("$stage='SDK14_CANDIDATE'")
        resolve = source.index("$stage='SDK14_LOCK_RESOLUTION'")
        install = source.index("$stage='REGISTRY_INSTALL'")
        self.assertLess(start, resolve)
        self.assertLess(resolve, install)
        self.assertEqual(source.count("'--no-frozen-lockfile'"), 1)
        self.assertIn('SDK14_LOCK_INTEGRITY', source)
        self.assertIn('ISOLATED_PROBE_NOT_ADOPTED', source)
        self.assertIn('candidate-manifest.json', source)
        self.assertIn('P8_CURRENT_SOURCE_SDK14_PROBE_PASS', source)
        self.assertIn("$stage='PROD_AUDIT'", source)
        self.assertIn("'critical,high,info,low,moderate'", source)
        self.assertIn("$fixedEnvironment['npm_config_fetch_retries']='0'", source)

    def test_extractor_accepts_only_fixed_profile_and_baseline(self):
        source = EXTRACTOR.read_text(encoding='utf-8')
        ast.parse(source)
        self.assertIn("['--approved-secured-extraction', '--sdk14-probe']", source)
        self.assertIn('pal-p8-current-source-sdk14-probe-8de4d9b', source)
        self.assertNotIn('argparse', source)
        self.assertNotIn('subprocess', source)

    def test_actual_candidate_helper_is_pure_and_preserves_other_metadata(self):
        # Load only this AST-selected pure function, not the runner or its branches.
        command = r'''
          $ErrorActionPreference='Stop';Set-StrictMode -Version Latest
          $tokens=$null;$errors=$null
          $tree=[Management.Automation.Language.Parser]::ParseFile('tools/package8-current-source-registry-validation.ps1',[ref]$tokens,[ref]$errors)
          if($errors.Count){exit 1}
          $definitions=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-Sdk14Candidate'},$false))
          if($definitions.Count -ne 1){exit 1}
          . ([scriptblock]::Create($definitions[0].Extent.Text))
          # The consumed probe's transformation starts from its frozen baseline.
          $inputJson=(git show 4886cdeaaed0ca256746e2e7ce0386a868a382ea:functions-employee-link/package.json) -join "`n"
          if($LASTEXITCODE -ne 0){exit 1}
          $inputWorkspace=((git show 4886cdeaaed0ca256746e2e7ce0386a868a382ea:functions-employee-link/pnpm-workspace.yaml) -join "`n")+"`n"
          if($LASTEXITCODE -ne 0){exit 1}
          $result=Get-Sdk14Candidate $inputJson $inputWorkspace
          $before=$inputJson|ConvertFrom-Json;$after=$result.PackageJson|ConvertFrom-Json
          if($after.dependencies.'firebase-admin' -ne '14.5.0' -or $after.dependencies.'firebase-functions' -ne '7.4.0' -or $after.dependencies.'@google-cloud/functions-framework' -ne '5.0.5'){exit 1}
          $after.dependencies.'firebase-admin'='12.7.0';$after.dependencies.'firebase-functions'='6.6.0'
          if(($before|ConvertTo-Json -Depth 10) -cne ($after|ConvertTo-Json -Depth 10)){exit 1}
          foreach($line in @('  qs: 6.16.0','  uuid: 11.1.1','  fast-uri: 3.1.8',"  '@grpc/grpc-js': 1.14.5",'  proxy-addr: 2.0.8')){if(-not $result.WorkspaceYaml.Contains($line)){exit 1}}
          $rejected=$false;try{$null=Get-Sdk14Candidate ($inputJson.Replace('12.7.0','13.0.0')) $inputWorkspace}catch{$rejected=$true};if(-not $rejected){exit 1}
          $rejected=$false;try{$null=Get-Sdk14Candidate $inputJson ($inputWorkspace+'extra: true')}catch{$rejected=$true};if(-not $rejected){exit 1}
          Write-Output 'SDK14_PURE_CANDIDATE_HELPER_PASS'
        '''
        powershell = Path(r'C:\Users\JVPAN\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe')
        result = subprocess.run([str(powershell), '-NoProfile', '-Command', command], cwd=ROOT,
                                capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), 'SDK14_PURE_CANDIDATE_HELPER_PASS')
        self.assertEqual(result.stderr, '')


if __name__ == '__main__':
    unittest.main()
