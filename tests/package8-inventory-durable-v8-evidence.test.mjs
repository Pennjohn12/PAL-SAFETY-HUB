import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {chmodSync, existsSync, lstatSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';

const repo=path.resolve(import.meta.dirname,'..');
const bash='C:/Program Files/Git/bin/bash.exe';
const wrapperSource=readFileSync(path.join(repo,'tools/package8-inventory-durable-v8-wrapper.sh'),'utf8');
const readbackSource=readFileSync(path.join(repo,'tools/package8-inventory-durable-v8-readback.sh'),'utf8');
const diagnosticReadbackSource=readFileSync(path.join(repo,'tools/package8-inventory-durable-v8-diagnostic-readback.sh'),'utf8');
const diagnosticSource=readFileSync(path.join(repo,'tools/package8-inventory-diagnostic-protocol-v8.sh'),'utf8');
const inventorySource=readFileSync(path.join(repo,'tools/package8-staging-readonly-inventory-v8.sh'),'utf8');
const posix=p=>p.replaceAll('\\','/').replace(/^([A-Za-z]):/,(_,d)=>`/${d.toLowerCase()}`);
const sha=b=>createHash('sha256').update(b).digest('hex');

test('v8 source emits only the reviewed fixed fd3 protocol',()=>{
  assert.match(inventorySource,/readonly DIAGNOSTIC_MODE="\$\{PAL_P8_DIAGNOSTIC_MODE-\}"/);
  assert.match(inventorySource,/printf 'P8_DIAG_V8 %s\\n' "\$1" >&3/);
  for(const event of ['P7_SELF_TEST_PASS','SESSION_PASS','PROPOSED_SA_ABSENT','PROPOSED_SA_PRESENT','FAIL_STARTUP','FAIL_P7_SELF_TEST','FAIL_SESSION','FAIL_PROPOSED_SA','FAIL_INFRASTRUCTURE','FAIL_PROCESSING','FAIL_FINAL_OUTPUT','SOURCE_SUCCESS','CLEANUP_PASS','CLEANUP_FAIL']) assert.ok(inventorySource.includes(event),event);
  assert.match(inventorySource,/diagnostic_event SOURCE_SUCCESS[^]*printf '%s\\n' 'READONLY_INVENTORY_PASS'|printf '%s\\n' 'READONLY_INVENTORY_PASS'[^]*diagnostic_event SOURCE_SUCCESS/);
  assert.doesNotMatch(inventorySource,/diagnostic_event.*\$processing_stage|P8_DIAG.*\$processing_stage/);
});

test('v8 wrapper is isolated, bounded, three-channel, and immutable',()=>{
  assert.match(wrapperSource,/readonly EVIDENCE='\/home\/jvpanettiere\/\.pal-p8-inventory-evidence-v8-156decf'/);
  assert.doesNotMatch(wrapperSource,/evidence-f940ae9/);
  assert.match(wrapperSource,/readonly DIAGNOSTIC_V8_LIMIT=8192/);
  assert.match(wrapperSource,/diagnostic\.pipe/);
  assert.match(wrapperSource,/PAL_P8_DIAGNOSTIC_MODE=fixed-fd3-v8/);
  assert.match(wrapperSource,/exec 3>"\$1"/);
  assert.match(wrapperSource,/diagnostic" == DIAGNOSTIC_V8_COMPLETE_SUCCESS/);
  assert.match(readbackSource,/files=\("\$EVIDENCE"\/\*\).*eq 8/);
  for(const source of [wrapperSource,readbackSource,diagnosticReadbackSource]) assert.doesNotMatch(source,/\bgcloud\b|\bfirebase\b|\bcurl\b|\bwget\b|access-token|impersonate/i);
});

function fixture(mode){
  const root=mkdtempSync(path.join(tmpdir(),'p8-v8-'));
  const source=path.join(root,'source.sh'), parser=path.join(root,'parser.sh'), diagnostic=path.join(root,'diagnostic.sh'), evidence=path.join(root,'evidence v8');
  const programs={
    pass:`printf 'P8_DIAG_V8 P7_SELF_TEST_PASS\\nP8_DIAG_V8 SESSION_PASS\\nP8_DIAG_V8 PROPOSED_SA_ABSENT\\nP8_DIAG_V8 STAGE_P8_COUNTS\\nP8_DIAG_V8 STAGE_P7_BINDING\\nP8_DIAG_V8 STAGE_P6_SCANNER_REVISION\\nP8_DIAG_V8 STAGE_P6_SCANNER_TRAFFIC\\nP8_DIAG_V8 STAGE_P6_CVD_SCHEDULER\\nP8_DIAG_V8 STAGE_P6_EVENTARC\\nP8_DIAG_V8 STAGE_API_CHECKS\\nP8_DIAG_V8 STAGE_IAM_COUNTS\\nP8_DIAG_V8 STAGE_MANIFEST\\nP8_DIAG_V8 SOURCE_SUCCESS\\nP8_DIAG_V8 CLEANUP_PASS\\n' >&3; printf 'GOOD\\n'`,
    processing:`printf 'P8_DIAG_V8 P7_SELF_TEST_PASS\\nP8_DIAG_V8 SESSION_PASS\\nP8_DIAG_V8 PROPOSED_SA_PRESENT\\nP8_DIAG_V8 STAGE_P8_COUNTS\\nP8_DIAG_V8 STAGE_P7_BINDING\\nP8_DIAG_V8 STAGE_P6_SCANNER_REVISION\\nP8_DIAG_V8 STAGE_P6_SCANNER_TRAFFIC\\nP8_DIAG_V8 FAIL_PROCESSING\\nP8_DIAG_V8 CLEANUP_PASS\\n' >&3; exit 23`,
    injected:`printf 'P8_DIAG_V8 P7_SELF_TEST_PASS\\nsecret@example.invalid\\nP8_DIAG_V8 CLEANUP_PASS\\n' >&3; printf 'GOOD\\n'`,
    empty:`printf 'GOOD\\n'`,
    overflow:`head -c 9000 /dev/zero >&3; printf 'GOOD\\n'`,
    stderr:`printf 'P8_DIAG_V8 FAIL_STARTUP\\nP8_DIAG_V8 CLEANUP_PASS\\n' >&3; printf 'secret@example.invalid' >&2; exit 1`,
  };
  writeFileSync(source,`#!/usr/bin/env bash\nset -Eeuo pipefail\n${programs[mode]}\n`);
  writeFileSync(parser,'#!/usr/bin/env bash\ngrep -qx GOOD "$1" && echo P8_INVENTORY_PARSE_PASS || echo P8_INVENTORY_PARSE_FAIL\n');
  writeFileSync(diagnostic,diagnosticSource);
  for(const f of [source,parser,diagnostic]) chmodSync(f,0o600);
  const render=text=>text
    .replace("readonly SOURCE='/home/jvpanettiere/pal-p8-staging-readonly-inventory-v8.sh'",`readonly SOURCE='${posix(source)}'`)
    .replace(/readonly SOURCE_SIZE='\d+'/,`readonly SOURCE_SIZE='${readFileSync(source).length}'`)
    .replace(/readonly SOURCE_SHA='[0-9a-f]+'/,`readonly SOURCE_SHA='${sha(readFileSync(source))}'`)
    .replace("readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-v8.sh'",`readonly PARSER='${posix(parser)}'`)
    .replace(/readonly PARSER_SHA='[0-9a-f]+'/,`readonly PARSER_SHA='${sha(readFileSync(parser))}'`)
    .replace("readonly DIAGNOSTIC='/home/jvpanettiere/pal-p8-inventory-diagnostic-protocol-v8.sh'",`readonly DIAGNOSTIC='${posix(diagnostic)}'`)
    .replace(/readonly DIAGNOSTIC_V8_SHA='[0-9a-f]+'/,`readonly DIAGNOSTIC_V8_SHA='${sha(readFileSync(diagnostic))}'`)
    .replace("readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-v8-156decf'",`readonly EVIDENCE='${posix(evidence)}'`)
    .replace('owned_file() { [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u:%a -- "$1")" == "$(id -u):600" ]]; }','owned_file() { [[ -f "$1" && ! -L "$1" ]]; }')
    .replace('valid_root() { [[ -d "$EVIDENCE" && ! -L "$EVIDENCE" && "$(realpath -e -- "$EVIDENCE")" == "$EVIDENCE" && "$(stat -c %u:%a -- "$EVIDENCE")" == "$(id -u):700" ]]; }','valid_root() { [[ -d "$EVIDENCE" && ! -L "$EVIDENCE" ]]; }')
    .replace('[[ -d "$EVIDENCE" && ! -L "$EVIDENCE" && "$(realpath -e -- "$EVIDENCE")" == "$EVIDENCE" && "$(stat -c %u:%a -- "$EVIDENCE")" == "$(id -u):700" ]]','[[ -d "$EVIDENCE" && ! -L "$EVIDENCE" ]]')
    .replace('/usr/bin/setsid --fork --wait ','')
    .replace(/for n in \$\(seq 1 50\); do child_pgid=.*?\|\| fail\n/s,'child_pgid="$child_pid"\n')
    .replace('stop_group "$child_pid" "$child_start" "$child_pgid" || failed=1','stop_one "$child_pid" "$child_start" "$$" || failed=1');
  const wrapper=path.join(root,'wrapper.sh'),readback=path.join(root,'readback.sh'),diagReadback=path.join(root,'diag-readback.sh');
  writeFileSync(wrapper,render(wrapperSource)); writeFileSync(readback,render(readbackSource)); writeFileSync(diagReadback,render(diagnosticReadbackSource));
  return {root,wrapper,readback,diagReadback,evidence};
}

for(const [mode,terminal,diagnostic] of [
  ['pass','P8_INVENTORY_V8_PASS\n','DIAGNOSTIC_V8_COMPLETE_SUCCESS\n'],
  ['processing','P8_INVENTORY_V8_FAIL\n','DIAGNOSTIC_V8_COMPLETE_FAIL_P6_SCANNER_TRAFFIC\n'],
  ['injected','P8_INVENTORY_V8_FAIL\n','DIAGNOSTIC_V8_INVALID\n'],
  ['empty','P8_INVENTORY_V8_FAIL\n','DIAGNOSTIC_V8_EMPTY\n'],
  ['overflow','P8_INVENTORY_V8_FAIL\n','INCOMPLETE\n'],
  ['stderr','P8_INVENTORY_V8_FAIL\n','DIAGNOSTIC_V8_COMPLETE_FAIL_STARTUP\n'],
]) test(`v8 ${mode} captures immutable independent evidence`,()=>{
  const f=fixture(mode);
  try{
    const run=spawnSync(bash,[posix(f.wrapper)],{encoding:'utf8',timeout:15000});
    assert.equal(run.stdout,terminal); assert.equal(run.stderr,''); assert.equal(run.status,mode==='pass'?0:1);
    const rb=spawnSync(bash,[posix(f.readback)],{encoding:'utf8'});
    assert.equal(rb.stdout,mode==='pass'?'PASS\nGOOD\n':'FAIL\n'); assert.equal(rb.stderr,'');
    const dr=spawnSync(bash,[posix(f.diagReadback)],{encoding:'utf8'});
    assert.equal(dr.stdout,diagnostic); assert.equal(dr.stderr,'');
    assert.deepEqual(readdirSync(f.evidence).sort(),['STARTED','cleanup','diagnostic','diagnostic.raw','result','stage','stderr','stdout']);
    for(const name of readdirSync(f.evidence)) assert.equal(lstatSync(path.join(f.evidence,name)).isFile(),true);
    const before=readdirSync(f.evidence).sort().map(n=>[n,sha(readFileSync(path.join(f.evidence,n)))]);
    assert.equal(spawnSync(bash,[posix(f.wrapper)],{encoding:'utf8'}).status,1);
    assert.deepEqual(readdirSync(f.evidence).sort().map(n=>[n,sha(readFileSync(path.join(f.evidence,n)))]),before);
  } finally {rmSync(f.root,{recursive:true,force:true});}
});

test('readbacks reject extra or partial evidence without exposing content',()=>{
  const f=fixture('pass');
  try{
    spawnSync(bash,[posix(f.wrapper)],{encoding:'utf8'});
    writeFileSync(path.join(f.evidence,'extra'),'secret@example.invalid');
    const rb=spawnSync(bash,[posix(f.readback)],{encoding:'utf8'});
    assert.equal(rb.stdout,'INCOMPLETE\n'); assert.doesNotMatch(rb.stdout,/secret|@/);
  } finally {rmSync(f.root,{recursive:true,force:true});}
});

test('pre-root provenance failure creates no v8 evidence',()=>{
  const f=fixture('pass');
  try{
    writeFileSync(f.wrapper,readFileSync(f.wrapper,'utf8').replace(/readonly SOURCE_SHA='[0-9a-f]+'/,`readonly SOURCE_SHA='${'0'.repeat(64)}'`));
    const run=spawnSync(bash,[posix(f.wrapper)],{encoding:'utf8'});
    assert.equal(run.stdout,'P8_INVENTORY_V8_FAIL\n'); assert.equal(existsSync(f.evidence),false);
  } finally {rmSync(f.root,{recursive:true,force:true});}
});

for(const signal of ['HUP','INT','TERM']) test(`${signal} interruption preserves non-PASS v8 evidence and removes all three FIFOs`,()=>{
  const f=fixture('pass');
  try{
    writeFileSync(f.wrapper,readFileSync(f.wrapper,'utf8').replace('write_record stage SOURCE || fail','write_record stage SOURCE || fail\nwhile :; do sleep 1; done'));
    const terminal=path.join(f.root,'terminal'),controller=path.join(f.root,'controller.sh');
    writeFileSync(controller,`#!/usr/bin/env bash\nset -m\n'${posix(f.wrapper)}' >'${posix(terminal)}' & pid=$!\nfor n in $(seq 1 60); do [[ -f '${posix(f.evidence)}/stage' ]] && [[ "$(cat '${posix(f.evidence)}/stage')" == SOURCE ]] && break; sleep .05; done\nkill -${signal} "$pid"\nfor n in $(seq 1 100); do kill -0 "$pid" 2>/dev/null || break; sleep .05; done\nkill -0 "$pid" 2>/dev/null && exit 9\nwait "$pid" 2>/dev/null || true\n`);
    const controlled=spawnSync(bash,[posix(controller)],{encoding:'utf8',timeout:15000});
    assert.equal(controlled.status,0); assert.equal(controlled.stderr,'');
    const rb=spawnSync(bash,[posix(f.readback)],{encoding:'utf8'});
    assert.notEqual(rb.stdout.startsWith('PASS\n'),true); assert.equal(rb.stderr,'');
    for(const pipe of ['stdout.pipe','stderr.pipe','diagnostic.pipe']) assert.equal(existsSync(path.join(f.evidence,pipe)),false);
  } finally {rmSync(f.root,{recursive:true,force:true});}
});

test('atomic record and three-FIFO cleanup faults cannot produce v8 PASS',()=>{
  for(const mutation of [
    s=>s.replace('mv -f -- "$tmp" "$EVIDENCE/$name" || return 1','false || return 1'),
    s=>s.replace('rm -- "$EVIDENCE/stdout.pipe" "$EVIDENCE/stderr.pipe" "$EVIDENCE/diagnostic.pipe" || fail','true')
      .replace('rm -- "$EVIDENCE/$pipe" || cleanup=INVENTORY_EVIDENCE_CLEANUP_FAIL','false || cleanup=INVENTORY_EVIDENCE_CLEANUP_FAIL'),
  ]){
    const f=fixture('pass');
    try{
      writeFileSync(f.wrapper,mutation(readFileSync(f.wrapper,'utf8')));
      const run=spawnSync(bash,[posix(f.wrapper)],{encoding:'utf8',timeout:15000});
      assert.notEqual(run.stdout,'P8_INVENTORY_V8_PASS\n'); assert.equal(run.stderr,'');
      if(existsSync(f.evidence)) assert.notEqual(spawnSync(bash,[posix(f.readback)],{encoding:'utf8'}).stdout.startsWith('PASS\n'),true);
    } finally {rmSync(f.root,{recursive:true,force:true});}
  }
});

test('helper termination retains identity through TERM and KILL absence polling',()=>{
  assert.match(wrapperSource,/kill -TERM "\$pid"[^]*proc_identity "\$pid"[^]*kill -KILL "\$pid"[^]*proc_identity "\$pid"/);
  assert.match(wrapperSource,/stop_one "\$diag_pid"/);
  assert.match(wrapperSource,/diagnostic\.pipe/);
});
