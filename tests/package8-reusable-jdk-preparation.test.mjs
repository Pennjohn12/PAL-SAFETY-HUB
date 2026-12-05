import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const script = new URL('../tools/package8-prepare-reusable-jdk.ps1', import.meta.url);
const source = fs.readFileSync(script, 'utf8');
const pwsh = 'C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';

test('one-shot reusable JDK setup requires approval and never executes acquired code', () => {
  const result = spawnSync(pwsh, ['-NoProfile', '-File', fileURLToPath(script)], {encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(result.status, 1);
  assert.equal(result.stdout.trim(), 'P8_JDK_SETUP_STOP|SPECIFIC_APPROVAL_REQUIRED');
  assert.equal(result.stderr, '');
  assert.doesNotMatch(source, /Remove-Item|Start-Process|Invoke-Expression|pnpm|firebase\.exe|gcloud|SetEnvironmentVariable|setx|--version/);
  assert.match(source, /javaExecuted=\$false/);
  assert.match(source, /FileShare\]::None/);
  assert.match(source, /FileMode\]::CreateNew/);
  assert.match(source, /Executor -cne 'CONTROL_ROOM'/);
});

test('acquisition reuses exact reviewed archive, ACL and safe-manifest helpers only', () => {
  const helper = fs.readFileSync(new URL('../tools/package9-factor-transaction-emulator-run.ps1', import.meta.url));
  assert.equal(crypto.createHash('sha256').update(helper).digest('hex'), '5a6a5506d4321be01962f9dd8cfa3cfbc41cb0defa2f8629793f3d0ef62f53a8');
  assert.match(source, /FunctionDefinitionAst/);
  assert.match(source, /\. \(\[scriptblock\]::Create\(\$found\[0\]\.Extent\.Text\)\)/);
  assert.match(source, /microsoft-jdk-21\.0\.12\.1-windows-x64\.zip' \$zip 180/);
  assert.match(source, /201096952/);
  assert.match(source, /192441a9d27da813bada974bb88b4cf64d37a9589ed37f204374d411ca5ce07f/);
  assert.ok(source.indexOf('Read-ValidatedJdkRoot $zip') < source.indexOf('Expand-Archive'));
  assert.match(source, /\$javaItem\.Length -ne \$evidence\.JavaLength/);
  assert.match(source, /Get-JdkArchiveHash \$java\) -ne \$evidence\.JavaHash/);
  assert.match(source, /Require-ExactWorkspaceAcl \$root/);
  assert.match(source, /receipt\.json/);
});
