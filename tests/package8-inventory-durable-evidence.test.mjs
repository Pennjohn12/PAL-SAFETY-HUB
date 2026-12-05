import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import test from 'node:test';

const repo=path.resolve(import.meta.dirname,'..');
const bash='C:/Program Files/Git/bin/bash.exe';
const wrapperSource=readFileSync(path.join(repo,'tools/package8-inventory-durable-wrapper.sh'),'utf8');
const readbackSource=readFileSync(path.join(repo,'tools/package8-inventory-durable-readback.sh'),'utf8');
const parserSource=readFileSync(path.join(repo,'tools/package8-inventory-output-parser.sh'),'utf8');
const posix=p=>p.replaceAll('\\','/').replace(/^([A-Za-z]):/,(_,d)=>`/${d.toLowerCase()}`);
const sha=b=>createHash('sha256').update(b).digest('hex');
function evidenceSnapshot(root){
  return readdirSync(root).sort().map(name=>{
    const file=path.join(root,name), stat=lstatSync(file);
    return {name,type:stat.isFile()?'file':stat.isFIFO?.()?'fifo':stat.isDirectory()?'dir':'other',mode:stat.mode&0o777,size:stat.size,hash:stat.isFile()?sha(readFileSync(file)):null};
  });
}

test('durable evidence is private, fixed, bounded, atomic, and outside tmp',()=>{
  assert.match(wrapperSource,/readonly EVIDENCE='\/home\/jvpanettiere\/\.pal-p8-inventory-evidence-f940ae9'/);
  assert.doesNotMatch(wrapperSource,/readonly EVIDENCE='\/tmp/);
  for(const value of ['PROVENANCE','CAPTURE','SOURCE','VALIDATION','COMPLETE','TERMINATED','INVENTORY_EVIDENCE_CLEANUP_PASS','INVENTORY_EVIDENCE_CLEANUP_FAIL']) assert.ok(wrapperSource.includes(value));
  assert.match(wrapperSource,/mv -f -- "\$tmp" "\$EVIDENCE\/\$name"/);
  assert.match(wrapperSource,/head -c \$\(\(LIMIT \+ 1\)\)/);
  assert.match(readbackSource,/files=\("\$EVIDENCE"\/\*\)/);
  for(const source of [wrapperSource,readbackSource]) assert.doesNotMatch(source,/\bgcloud\b|\bfirebase\b|\bcurl\b|\bwget\b|access-token|impersonate/i);
});

function fixture(mode){
  const root=mkdtempSync(path.join(tmpdir(),'p8-durable-'));
  const source=path.join(root,'source.sh'), parser=path.join(root,'parser.sh'), evidence=path.join(root,'durable evidence');
  const body={pass:'printf "GOOD\\n"',fail:'exit 23',stderr:'printf secret >&2',overflow:"head -c 70000 /dev/zero | tr '\\0' x",timeout:'sleep 2'}[mode];
  writeFileSync(source,`#!/usr/bin/env bash\n${body}\n`); writeFileSync(parser,'#!/usr/bin/env bash\ngrep -qx GOOD "$1" && echo P8_INVENTORY_PARSE_PASS || echo P8_INVENTORY_PARSE_FAIL\n');
  chmodSync(source,0o600); chmodSync(parser,0o600);
  const render=(text)=>text
    .replace("readonly SOURCE='/home/jvpanettiere/pal-p8-staging-readonly-inventory-upload.sh'",`readonly SOURCE='${posix(source)}'`)
    .replace("readonly SOURCE_SIZE='38272'",`readonly SOURCE_SIZE='${readFileSync(source).length}'`)
    .replace(/readonly SOURCE_SHA='[0-9a-f]+'/,`readonly SOURCE_SHA='${sha(readFileSync(source))}'`)
    .replace("readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh'",`readonly PARSER='${posix(parser)}'`)
    .replace(/readonly PARSER_SHA='[0-9a-f]+'/,`readonly PARSER_SHA='${sha(readFileSync(parser))}'`)
    .replace("readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-f940ae9'",`readonly EVIDENCE='${posix(evidence)}'`)
    .replace('owned_file() { [[ -f "$1" && ! -L "$1" && "$(realpath -e -- "$1")" == "$1" && "$(stat -c %u:%a -- "$1")" == "$(id -u):600" ]]; }','owned_file() { [[ -f "$1" && ! -L "$1" ]]; }')
    .replace('valid_root() { [[ -d "$EVIDENCE" && ! -L "$EVIDENCE" && "$(realpath -e -- "$EVIDENCE")" == "$EVIDENCE" && "$(stat -c %u:%a -- "$EVIDENCE")" == "$(id -u):700" ]]; }','valid_root() { [[ -d "$EVIDENCE" && ! -L "$EVIDENCE" ]]; }')
    .replace('[[ -d "$EVIDENCE" && ! -L "$EVIDENCE" && "$(realpath -e -- "$EVIDENCE")" == "$EVIDENCE" && "$(stat -c %u:%a -- "$EVIDENCE")" == "$(id -u):700" ]]','[[ -d "$EVIDENCE" && ! -L "$EVIDENCE" ]]')
    .replace('/usr/bin/setsid --fork --wait ','')
    .replace('for n in $(seq 1 50); do child_pgid=$(group_child "$child_pid" 2>/dev/null) && break; sleep .02; done\n[[ "$child_pgid" =~ ^[1-9][0-9]*$ ]] || fail','child_pgid="$child_pid"')
    .replace('stop_group "$child_pid" "$child_start" "$child_pgid" || failed=1','stop_one "$child_pid" "$child_start" "$$" || failed=1')
    .replace('--kill-after=10s 300s','--kill-after=1s 1s');
  const wrapper=path.join(root,'wrapper.sh'), readback=path.join(root,'readback.sh');
  writeFileSync(wrapper,render(wrapperSource)); writeFileSync(readback,render(readbackSource));
  return {root,wrapper,readback,evidence};
}

for(const mode of ['pass','fail','stderr','overflow','timeout']) test(`durable ${mode} outcome survives a separate readback`,()=>{
  const f=fixture(mode);
  try{
    const first=spawnSync(bash,[posix(f.wrapper)],{encoding:'utf8'});
    assert.equal(first.stderr,'');
    assert.equal(first.stdout,mode==='pass'?'P8_INVENTORY_WRAPPER_PASS\n':'P8_INVENTORY_WRAPPER_FAIL\n');
    const second=spawnSync(bash,[posix(f.readback)],{encoding:'utf8'});
    assert.equal(second.stderr,''); assert.equal(second.stdout,mode==='pass'?'PASS\nGOOD\n':'FAIL\n');
    assert.equal(readFileSync(path.join(f.evidence,'stage'),'utf8'),'COMPLETE\n');
    assert.equal(readFileSync(path.join(f.evidence,'cleanup'),'utf8'),'INVENTORY_EVIDENCE_CLEANUP_PASS\n');
    const before=evidenceSnapshot(f.evidence);
    assert.equal(spawnSync(bash,[posix(f.wrapper)],{encoding:'utf8'}).status,1);
    assert.deepEqual(evidenceSnapshot(f.evidence),before);
  }finally{rmSync(f.root,{recursive:true,force:true});}
});

test('readback rejects partial final output and unexpected evidence children',()=>{
  const f=fixture('pass');
  try{
    spawnSync(bash,[posix(f.wrapper)],{encoding:'utf8'});
    writeFileSync(path.join(f.evidence,'extra'),'x'); chmodSync(path.join(f.evidence,'extra'),0o600);
    const r=spawnSync(bash,[posix(f.readback)],{encoding:'utf8'});
    assert.equal(r.stdout,'INCOMPLETE\n'); assert.equal(r.stderr,''); assert.equal(r.status,1);
  }finally{rmSync(f.root,{recursive:true,force:true});}
});

for(const stage of ['CAPTURE','SOURCE']) for(const signal of ['HUP','INT','TERM']) test(`${signal} at ${stage} preserves only fixed durable evidence`,()=>{
  const f=fixture('timeout');
  try{
    const rendered=readFileSync(f.wrapper,'utf8').replace(`write_record stage ${stage} || fail`,`write_record stage ${stage} || fail\nwhile :; do sleep 1; done`);
    writeFileSync(f.wrapper,rendered);
    const terminal=path.join(f.root,'terminal');
    const controller=path.join(f.root,'controller.sh');
    writeFileSync(controller,`#!/usr/bin/env bash\nset -m\n'${posix(f.wrapper)}' >'${posix(terminal)}' & pid=$!\nfor n in $(seq 1 50); do [[ -f '${posix(f.evidence)}/stage' ]] && [[ \"$(cat '${posix(f.evidence)}/stage')\" == ${stage} ]] && break; sleep .05; done\nkill -${signal} \"$pid\"\nfor n in $(seq 1 60); do kill -0 \"$pid\" 2>/dev/null || break; sleep .05; done\nkill -0 \"$pid\" 2>/dev/null && exit 9\nwait \"$pid\" 2>/dev/null || true\n`);
    const controlled=spawnSync(bash,[posix(controller)],{encoding:'utf8',timeout:10000});
    assert.equal(controlled.status,0); assert.equal(controlled.stderr,'');
    const rb=spawnSync(bash,[posix(f.readback)],{encoding:'utf8'});
    assert.match(rb.stdout,/^(FAIL|INCOMPLETE)\n$/); assert.doesNotMatch(rb.stdout,/secret|\/tmp|@/i);
    const before=evidenceSnapshot(f.evidence);
    assert.equal(spawnSync(bash,[posix(f.wrapper)],{encoding:'utf8'}).status,1);
    assert.deepEqual(evidenceSnapshot(f.evidence),before);
    for(const name of ['stdout.pipe','stderr.pipe']) assert.equal(existsSync(path.join(f.evidence,name)),false);
  }finally{rmSync(f.root,{recursive:true,force:true});}
});

test('pre-root provenance failure creates no durable evidence',()=>{
  const f=fixture('pass');
  try{
    writeFileSync(f.wrapper,readFileSync(f.wrapper,'utf8').replace(/readonly SOURCE_SHA='[0-9a-f]+'/,`readonly SOURCE_SHA='${'0'.repeat(64)}'`));
    const r=spawnSync(bash,[posix(f.wrapper)],{encoding:'utf8'});
    assert.equal(r.stdout,'P8_INVENTORY_WRAPPER_FAIL\n'); assert.equal(r.stderr,''); assert.equal(existsSync(f.evidence),false);
    assert.equal(spawnSync(bash,[posix(f.readback)],{encoding:'utf8'}).stdout,'NOT_STARTED\n');
  }finally{rmSync(f.root,{recursive:true,force:true});}
});

test('atomic record and FIFO cleanup faults cannot produce PASS',()=>{
  for(const mutation of [
    s=>s.replace('mv -f -- "$tmp" "$EVIDENCE/$name" || return 1','false || return 1'),
    s=>s.replace('rm -- "$EVIDENCE/stdout.pipe" "$EVIDENCE/stderr.pipe" || fail','true')
      .replace('rm -- "$EVIDENCE/$pipe" || cleanup=INVENTORY_EVIDENCE_CLEANUP_FAIL','false || cleanup=INVENTORY_EVIDENCE_CLEANUP_FAIL'),
  ]){
    const f=fixture('pass');
    try{
      writeFileSync(f.wrapper,mutation(readFileSync(f.wrapper,'utf8')));
      const r=spawnSync(bash,[posix(f.wrapper)],{encoding:'utf8',timeout:10000});
      assert.notEqual(r.stdout,'P8_INVENTORY_WRAPPER_PASS\n'); assert.equal(r.stderr,'');
      const rb=spawnSync(bash,[posix(f.readback)],{encoding:'utf8'});
      assert.notEqual(rb.stdout.startsWith('PASS\n'),true); assert.equal(rb.stderr,'');
      const before=evidenceSnapshot(f.evidence);
      assert.equal(spawnSync(bash,[posix(f.wrapper)],{encoding:'utf8'}).status,1);
      assert.deepEqual(evidenceSnapshot(f.evidence),before);
    }finally{rmSync(f.root,{recursive:true,force:true});}
  }
});

test('bounded helper shutdown escalates for an exact TERM-ignoring PID',()=>{
  const f=fixture('pass');
  try{
    const rendered=readFileSync(f.wrapper,'utf8')
      .replace('/usr/bin/head -c $((LIMIT + 1)) <"$EVIDENCE/stdout.pipe" >|"$EVIDENCE/stdout" & out_pid=$!; out_start=$(proc_identity "$out_pid") || fail; out_start=${out_start##*:}','/usr/bin/bash -c \'trap "" TERM; while :; do sleep 1; done\' & out_pid=$!; out_start=$(proc_identity "$out_pid") || fail; out_start=${out_start##*:}')
      .replace('write_record stage CAPTURE || fail','write_record stage CAPTURE || fail\nwhile :; do sleep 1; done');
    writeFileSync(f.wrapper,rendered);
    const controller=path.join(f.root,'ignore-term-controller.sh');
    writeFileSync(controller,`#!/usr/bin/env bash\nset -m\n'${posix(f.wrapper)}' >/dev/null & pid=$!\nfor n in $(seq 1 50); do [[ -f '${posix(f.evidence)}/stage' ]] && break; sleep .05; done\nkill -TERM \"$pid\"\nfor n in $(seq 1 100); do kill -0 \"$pid\" 2>/dev/null || break; sleep .05; done\nkill -0 \"$pid\" 2>/dev/null && exit 9\nwait \"$pid\" 2>/dev/null || true\n`);
    const r=spawnSync(bash,[posix(controller)],{encoding:'utf8',timeout:15000});
    assert.equal(r.status,0); assert.equal(r.stderr,'');
    assert.notEqual(spawnSync(bash,[posix(f.readback)],{encoding:'utf8'}).stdout.startsWith('PASS\n'),true);
  }finally{rmSync(f.root,{recursive:true,force:true});}
});

test('exact process identity mismatch is never signaled',()=>{
  const root=mkdtempSync(path.join(tmpdir(),'p8-identity-'));
  try{
    const stopOne=wrapperSource.slice(wrapperSource.indexOf('stop_one() {'),wrapperSource.indexOf('\ngroup_count()'));
    const stopGroup=wrapperSource.slice(wrapperSource.indexOf('stop_group() {'),wrapperSource.indexOf('\nstop_helpers()'));
    for(const [name,body,call] of [
      ['pid',stopOne,'stop_one 123 111 999'],
      ['group',stopGroup,'stop_group 123 111 456'],
    ]){
      const file=path.join(root,`${name}.sh`);
      writeFileSync(file,`#!/usr/bin/env bash\nevents=''\nkill() { [[ \"$1\" == -0 ]] && return 0; events=SIGNALED; return 0; }\nwait() { return 0; }\nproc_identity() { printf '%s\\n' '998:2:2:222'; }\ngroup_count() { printf '%s\\n' 1; }\n${body}\n${call}; rc=$?\nprintf 'RC=%s EVENTS=%s\\n' \"$rc\" \"$events\"\n`);
      const r=spawnSync(bash,[posix(file)],{encoding:'utf8'});
      assert.equal(r.stdout,'RC=1 EVENTS=\n'); assert.equal(r.stderr,'');
    }
  }finally{rmSync(root,{recursive:true,force:true});}
});

test('source execution is isolated and cleanup proves its whole process group absent',()=>{
  assert.match(wrapperSource,/\/usr\/bin\/setsid --fork --wait \/usr\/bin\/timeout/);
  assert.match(wrapperSource,/child_pgid=\$\(group_child "\$child_pid"/);
  assert.match(wrapperSource,/kill -TERM -- "-\$pgid"/);
  assert.match(wrapperSource,/kill -KILL -- "-\$pgid"/);
  assert.match(wrapperSource,/group_count "\$pgid"/);
});

test('proc stat parser handles legal hostile comm values and rejects malformed identity',()=>{
  const root=mkdtempSync(path.join(tmpdir(),'p8-proc-stat-'));
  try{
    const parserBlock=wrapperSource.slice(wrapperSource.indexOf('parse_proc_stat() {'),wrapperSource.indexOf('\nstop_one()'));
    const fields=(ppid,pgrp,session,start)=>`S ${ppid} ${pgrp} ${session} ${Array(15).fill('0').join(' ')} ${start} 0 0`;
    const valid=[
      ['100 (plain) '+fields(10,20,20,999),'100:10:20:20:999'],
      ['101 (worker name) '+fields(10,21,21,1000),'101:10:21:21:1000'],
      ['102 (odd ) name (x)) '+fields(10,22,22,1001),'102:10:22:22:1001'],
      [`103 (${'x'.repeat(200)} ) tail) `+fields(10,23,23,1002),'103:10:23:23:1002'],
    ];
    for(const [line,expected] of valid){
      const file=path.join(root,`${expected.slice(0,3)}.stat`); writeFileSync(file,line+'\n');
      const script=path.join(root,`${expected.slice(0,3)}.sh`); writeFileSync(script,`#!/usr/bin/env bash\n${parserBlock}\nparse_proc_stat '${posix(file)}'\n`);
      const r=spawnSync(bash,[posix(script)],{encoding:'utf8'}); assert.equal(r.stdout,expected+'\n'); assert.equal(r.status,0);
    }
    for(const [i,line] of ['104 no-delimiter '+fields(1,1,1,1),'105 (short) S 1 1','106 (bad) S x 1 1 '+Array(16).fill('0').join(' ')].entries()){
      const file=path.join(root,`bad${i}.stat`); writeFileSync(file,line+'\n');
      const script=path.join(root,`bad${i}.sh`); writeFileSync(script,`#!/usr/bin/env bash\n${parserBlock}\nparse_proc_stat '${posix(file)}' && exit 9\nexit 0\n`);
      assert.equal(spawnSync(bash,[posix(script)],{encoding:'utf8'}).status,0);
    }
  }finally{rmSync(root,{recursive:true,force:true});}
});

test('group readers count and select processes whose comm contains spaces and parentheses',()=>{
  const root=mkdtempSync(path.join(tmpdir(),'p8-proc-group-'));
  try{
    const parserBlock=wrapperSource.slice(wrapperSource.indexOf('parse_proc_stat() {'),wrapperSource.indexOf('\nstop_one()'));
    const groupBlock=wrapperSource.slice(wrapperSource.indexOf('group_count() {'),wrapperSource.indexOf('\nstop_group()'));
    const fields=(ppid,pgrp,session,start)=>`S ${ppid} ${pgrp} ${session} ${Array(15).fill('0').join(' ')} ${start} 0`;
    for(const [pid,line] of [[201,`201 (leader ) named) ${fields(50,201,201,900)}`],[202,`202 (descendant worker) ${fields(201,201,201,901)}`],[203,`203 (other) ${fields(60,203,203,902)}`]]){
      mkdirSync(path.join(root,String(pid))); writeFileSync(path.join(root,String(pid),'stat'),line+'\n');
    }
    const script=path.join(root,'group.sh');
    writeFileSync(script,`#!/usr/bin/env bash\nreadonly PROC_ROOT='${posix(root)}'\n${parserBlock}\n${groupBlock}\nprintf 'COUNT=%s CHILD=%s\\n' \"$(group_count 201)\" \"$(group_child 50)\"\n`);
    const r=spawnSync(bash,[posix(script)],{encoding:'utf8'}); assert.equal(r.stdout,'COUNT=2 CHILD=201\n'); assert.equal(r.status,0);
  }finally{rmSync(root,{recursive:true,force:true});}
});
