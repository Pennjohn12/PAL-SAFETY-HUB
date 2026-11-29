import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync,writeFileSync,mkdtempSync,rmSync,readdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
const repo=path.resolve(import.meta.dirname,'..'),bash='C:/Program Files/Git/bin/bash.exe';
const wrapper=readFileSync(path.join(repo,'tools/package8-v6-scheduler-selftest-wrapper.sh'),'utf8');
const posix=p=>p.replaceAll('\\','/').replace(/^([A-Za-z]):/,(_,d)=>`/${d.toLowerCase()}`);
const sha=b=>createHash('sha256').update(b).digest('hex');
test('scheduler-only wrapper pins exact source and excludes inventory mode and preserved evidence',()=>{
  const bytes=readFileSync(path.join(repo,'tools/package8-staging-readonly-inventory-v6.sh'));
  assert.ok(wrapper.includes(`SOURCE_SIZE='${bytes.length}'`));assert.ok(wrapper.includes(sha(bytes)));
  assert.match(wrapper,/PAL_P8_INVENTORY_MODE=scheduler-self-test-only PAL_P8_DIAGNOSTIC_MODE=/);
  assert.doesNotMatch(wrapper,/PAL_P8_INVENTORY_MODE=inventory|v5|V5|\$PARSER|\$DIAGNOSTIC\"/);
  assert.match(wrapper,/30s \/usr\/bin\/env -u BASH_ENV -u ENV/);
  assert.equal(spawnSync(bash,['-n','tools/package8-v6-scheduler-selftest-wrapper.sh'],{cwd:repo}).status,0);
});
for(const [name,body,success] of [
  ['pass',"printf '%s\\n' P6_SCHEDULER_SELF_TEST_PASS",true],
  ['failed',"printf '%s\\n' P6_SCHEDULER_SELF_TEST_FAIL; exit 1",false],
  ['nonzero',"printf '%s\\n' P6_SCHEDULER_SELF_TEST_PASS; exit 7",false],
  ['extra LF',"printf 'P6_SCHEDULER_SELF_TEST_PASS\\n\\n'",false],
  ['stderr',"printf '%s\\n' P6_SCHEDULER_SELF_TEST_PASS; echo secret@example.invalid >&2",false],
  ['diagnostic',"printf '%s\\n' P6_SCHEDULER_SELF_TEST_PASS; echo secret@example.invalid >&3",false],
]) test(`scheduler-only ${name} preserves fixed result and refuses repeat`,()=>{
  const root=mkdtempSync(path.join(tmpdir(),'p8-v6-selftest-'));
  try{
    const source=path.join(root,'source.sh'),evidence=path.join(root,'evidence'),file=path.join(root,'wrapper.sh');
    const bytes=Buffer.from(`#!/usr/bin/env bash\n${body}\n`);writeFileSync(source,bytes);
    let rendered=wrapper.replace(/readonly SOURCE='[^']+'/ ,()=>`readonly SOURCE='${posix(source)}'`)
      .replace(/readonly SOURCE_SIZE='\d+'/ ,()=>`readonly SOURCE_SIZE='${bytes.length}'`)
      .replace(/readonly SOURCE_SHA='[^']+'/ ,()=>`readonly SOURCE_SHA='${sha(bytes)}'`)
      .replace(/readonly EVIDENCE='[^']+'/ ,()=>`readonly EVIDENCE='${posix(evidence)}'`)
      .replace(/owned_file\(\) \{[^\n]+\}/,'owned_file() { [[ -f "$1" && ! -L "$1" ]]; }')
      .replace(/valid_root\(\) \{[^\n]+\}/,'valid_root() { [[ -d "$EVIDENCE" && ! -L "$EVIDENCE" ]]; }')
      .replace('/usr/bin/setsid --fork --wait ','')
      .replace(/for n in \$\(seq 1 50\); do child_pgid=.*?\|\| fail\n/s,'child_pgid="$child_pid"\n')
      .replace('stop_group "$child_pid" "$child_start" "$child_pgid" || failed=1','stop_one "$child_pid" "$child_start" "$$" || failed=1');
    writeFileSync(file,rendered);
    const run=()=>spawnSync(bash,[posix(file)],{encoding:'utf8',timeout:15000});
    const r=run();assert.equal(r.status,success?0:1,JSON.stringify(readdirSync(evidence).map(n=>[n,readFileSync(path.join(evidence,n),'utf8')])));assert.equal(r.stderr,'');assert.equal(r.stdout,`P8_SCHEDULER_V6_${success?'PASS':'FAIL'}\n`);
    const names=readdirSync(evidence).sort();assert.deepEqual(names,['STARTED','cleanup','diagnostic','diagnostic.raw','result','stage','stderr','stdout']);
    const snapshot=()=>names.map(n=>sha(readFileSync(path.join(evidence,n))));const before=snapshot();
    assert.equal(readFileSync(path.join(evidence,'cleanup'),'utf8'),'INVENTORY_EVIDENCE_CLEANUP_PASS\n');
    assert.equal(run().status,1);assert.deepEqual(snapshot(),before);
  }finally{rmSync(root,{recursive:true,force:true});}
});
