import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync,spawnSync} from 'node:child_process';
import {chmodSync,mkdirSync,readFileSync,rmSync,symlinkSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';

const repo=path.resolve(import.meta.dirname,'..');
const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/usr/bin/bash';
const source=readFileSync(path.join(repo,'tools/package8-v4-launcher-preflight-classifier.sh'),'utf8');
const sha=file=>execFileSync(bash,['-lc',"sha256sum -- \"$1\" | cut -d' ' -f1",'p8',file],{encoding:'utf8'}).trim();

test('classifier is fixed-path, bounded, and cannot invoke or mutate',()=>{
  assert.match(source,/readonly LAUNCHER='\/home\/jvpanettiere\/package8-v4-cloudshell-transfer-launcher\.sh'/);
  for(const value of ['2954','9eade87ad095e6bf6bf6371cdaa144b96bf36b3637f5625f6f6c0d8ee9365984','LAUNCHER_FAIL_TYPE','LAUNCHER_FAIL_PATH','LAUNCHER_FAIL_OWNER_MODE','LAUNCHER_FAIL_SIZE','LAUNCHER_FAIL_HASH','LAUNCHER_FAIL_CR','LAUNCHER_FAIL_SYNTAX','LAUNCHER_PREFLIGHT_PASS']) assert.ok(source.includes(value),value);
  assert.doesNotMatch(source,/\bgcloud\b|firebase|curl|wget|\/usr\/bin\/bash "\$LAUNCHER"|\brm\b|\bmv\b|unlink|deploy|iam/i);
  execFileSync(bash,['-n','tools/package8-v4-launcher-preflight-classifier.sh'],{cwd:repo,stdio:'pipe'});
});

test('exact helper classifies every predicate with one non-sensitive line',()=>{
  const owner=source.match(/observed_owner_mode\(\)\{[^\n]+\}\nexpected_owner_mode\(\)\{[^\n]+\}/);
  const match=source.match(/classify_launcher\(\)\{[\s\S]*?^\}/m);
  assert.ok(owner&&match);
  const root=path.join(tmpdir(),`p8-v4-classifier-${process.pid}-${Date.now()}`);
  mkdirSync(root,{mode:0o700});
  try{
    const uid=execFileSync(bash,['-lc','id -u'],{encoding:'utf8'}).trim();
    const run=(file,expectedPath,size,digest,ownerMode=`${uid}:600`)=>spawnSync(bash,['-lc',`exec 2>/dev/null; ${owner[0]}; ${match[0]}; TEST_OBSERVED="$5"; TEST_EXPECTED="$6"; observed_owner_mode(){ printf '%s' "$TEST_OBSERVED"; }; expected_owner_mode(){ printf '%s' "$TEST_EXPECTED"; }; classify_launcher "$1" "$2" "$3" "$4"`,'p8',file,expectedPath,String(size),digest,ownerMode,`${uid}:600`],{encoding:'utf8'});
    const resolved=file=>execFileSync(bash,['-lc','realpath -e -- "$1"','p8',file],{encoding:'utf8'}).trim();
    const valid=path.join(root,'valid.sh'); writeFileSync(valid,'#!/usr/bin/env bash\nprintf ok\\n\n',{encoding:'utf8',mode:0o600}); chmodSync(valid,0o600);
    const validHash=sha(valid), validSize=readFileSync(valid).length;
    const cases=[];
    cases.push(['TYPE',path.join(root,'missing.sh'),path.join(root,'missing.sh'),validSize,validHash,'LAUNCHER_FAIL_TYPE']);
    cases.push(['PATH',valid,path.join(root,'other.sh'),validSize,validHash,'LAUNCHER_FAIL_PATH']);
    const badMode=path.join(root,'mode.sh'); writeFileSync(badMode,readFileSync(valid),{mode:0o644}); chmodSync(badMode,0o644); cases.push(['OWNER_MODE',badMode,resolved(badMode),validSize,validHash,'LAUNCHER_FAIL_OWNER_MODE']);
    cases.push(['SIZE',valid,resolved(valid),validSize+1,validHash,'LAUNCHER_FAIL_SIZE']);
    cases.push(['HASH',valid,resolved(valid),validSize,'0'.repeat(64),'LAUNCHER_FAIL_HASH']);
    const cr=path.join(root,'cr.sh'); writeFileSync(cr,'#!/usr/bin/env bash\r\nprintf ok\r\n',{mode:0o600}); chmodSync(cr,0o600); cases.push(['CR',cr,resolved(cr),readFileSync(cr).length,sha(cr),'LAUNCHER_FAIL_CR']);
    const syntax=path.join(root,'syntax.sh'); writeFileSync(syntax,'#!/usr/bin/env bash\nif sensitive@example.invalid\n',{mode:0o600}); chmodSync(syntax,0o600); cases.push(['SYNTAX',syntax,resolved(syntax),readFileSync(syntax).length,sha(syntax),'LAUNCHER_FAIL_SYNTAX']);
    cases.push(['PASS',valid,resolved(valid),validSize,validHash,'LAUNCHER_PREFLIGHT_PASS']);
    for(const [label,file,expectedPath,size,digest,expected] of cases){const result=run(file,expectedPath,size,digest,label==='OWNER_MODE'?`${uid}:644`:undefined); assert.equal(result.stdout,`${expected}\n`,label); assert.equal(result.stderr,'',label); assert.equal(result.status,expected==='LAUNCHER_PREFLIGHT_PASS'?0:1,label); assert.doesNotMatch(result.stdout,/sensitive|@|\\|\//i,label);}
  }finally{rmSync(root,{recursive:true,force:true});}
});
