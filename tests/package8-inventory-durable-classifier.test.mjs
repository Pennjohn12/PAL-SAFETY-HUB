import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';

const root=path.resolve(import.meta.dirname,'..');
const source=fs.readFileSync(path.join(root,'tools/package8-inventory-durable-classifier.sh'),'utf8');
const bash='C:/Program Files/Git/bin/bash.exe';

test('classifier pins durable evidence and emits fixed classes only',()=>{
  assert.match(source,/readonly EVIDENCE='\/home\/jvpanettiere\/\.pal-p8-inventory-evidence-f940ae9'/);
  assert.match(source,/readonly WRAPPER_SHA='b68d8a6d/);
  assert.match(source,/readonly SOURCE_SHA='9cc5aeb9/);
  assert.match(source,/readonly PARSER_SHA='609e74dc/);
  for(const value of ['STDERR_NONEMPTY','STDOUT_EMPTY','OUTPUT_AT_CAP','PARSER_VALID_BUT_WRAPPER_FAILED','UNRECOGNIZED_OR_INCOMPLETE','SOURCE_FIXED_FAIL_','MILESTONE_AFTER_PROPOSED_SA']) assert.ok(source.includes(value),value);
  assert.doesNotMatch(source,/\bgcloud\b|\bfirebase\b|\bcurl\b|\bwget\b|access-token|\brm\b|\bmv\b|\bcp\b|chmod|chown/i);
  assert.doesNotMatch(source,/cat .*stdout|cat .*stderr|printf.*lines|echo.*lines/);
});

test('synthetic durable roots classify without changing evidence',()=>{
  const temp=fs.mkdtempSync(path.join(os.tmpdir(),'p8-durable-classifier-'));
  try {
    const evidence=path.join(temp,'evidence'), parser=path.join(temp,'parser.sh'), wrapper=path.join(temp,'wrapper.sh'), inventory=path.join(temp,'source.sh');
    fs.mkdirSync(evidence,{mode:0o700});
    fs.writeFileSync(parser,"#!/usr/bin/env bash\ngrep -qx 'VALID' \"$1\"&&echo P8_INVENTORY_PARSE_PASS||{ echo P8_INVENTORY_PARSE_FAIL;exit 1;}\n");
    fs.writeFileSync(wrapper,'#!/usr/bin/env bash\nexit 0\n'); fs.writeFileSync(inventory,'#!/usr/bin/env bash\nexit 0\n');
    for(const [n,v] of [['STARTED','STARTED\n'],['stage','COMPLETE\n'],['cleanup','INVENTORY_EVIDENCE_CLEANUP_PASS\n'],['result','P8_INVENTORY_WRAPPER_FAIL\n'],['stdout',''],['stderr','']]) fs.writeFileSync(path.join(evidence,n),v);
    const posix=p=>spawnSync(bash,['-lc',`cygpath -u '${p.replaceAll('\\','/')}'`],{encoding:'utf8'}).stdout.trim();
    const ep=posix(evidence), pp=posix(parser), wp=posix(wrapper), sp=posix(inventory);
    const hash=p=>spawnSync(bash,['-lc',`sha256sum '${p}'|cut -d' ' -f1`],{encoding:'utf8'}).stdout.trim();
    let fixture=source.replace("readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-f940ae9'",`readonly EVIDENCE='${ep}'`).replace("readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh'",`readonly PARSER='${pp}'`).replace(/readonly PARSER_SHA='[0-9a-f]+'/,`readonly PARSER_SHA='${hash(pp)}'`).replace("readonly WRAPPER='/home/jvpanettiere/pal-p8-inventory-durable-wrapper-6e6d79e.sh'",`readonly WRAPPER='${wp}'`).replace(/readonly WRAPPER_SHA='[0-9a-f]+'/,`readonly WRAPPER_SHA='${hash(wp)}'`).replace("readonly SOURCE='/home/jvpanettiere/pal-p8-staging-readonly-inventory-upload.sh'",`readonly SOURCE='${sp}'`).replace(/readonly SOURCE_SIZE=38272/,`readonly SOURCE_SIZE=${fs.statSync(inventory).size}`).replace(/readonly SOURCE_SHA='[0-9a-f]+'/,`readonly SOURCE_SHA='${hash(sp)}'`).replace(/owned_file\(\) \{[\s\S]*?\n\}/,`owned_file() { [[ -f "$1" && ! -L "$1" ]]; }`).replace(/\[\[ -d "\$EVIDENCE"[\s\S]*?\]\] \|\| emit UNRECOGNIZED_OR_INCOMPLETE/,`[[ -d "$EVIDENCE" && ! -L "$EVIDENCE" ]] || emit UNRECOGNIZED_OR_INCOMPLETE`);
    const script=path.join(temp,'classifier.sh');fs.writeFileSync(script,fixture);
    spawnSync(bash,['-lc',`chmod 700 '${ep}';chmod 600 '${pp}' '${wp}' '${sp}' '${posix(script)}' '${ep}'/*`]);
    const snapshot=()=>fs.readdirSync(evidence).sort().map(n=>[n,fs.readFileSync(path.join(evidence,n)).toString('hex')]);
    const run=(out,err='')=>{fs.writeFileSync(path.join(evidence,'stdout'),out);fs.writeFileSync(path.join(evidence,'stderr'),err);spawnSync(bash,['-lc',`chmod 600 '${ep}/stdout' '${ep}/stderr'`]);const before=snapshot();const r=spawnSync(bash,[script],{encoding:'utf8'});assert.deepEqual(snapshot(),before);assert.equal(r.stderr,'');assert.equal(r.status,0);return r.stdout.trim();};
    assert.equal(run(''),'STDOUT_EMPTY');
    assert.equal(run('x\n','secret@example.invalid'),'STDERR_NONEMPTY');
    assert.equal(run('x'.repeat(65536)),'OUTPUT_AT_CAP');
    assert.equal(run('VALID\n'),'PARSER_VALID_BUT_WRAPPER_FAILED');
    assert.equal(run('INVENTORY_CLEANUP_PASS\n'),'MILESTONE_BEFORE_P7');
    assert.equal(run('P7_PROCESSOR_SELF_TEST_PASS\nSESSION_PROJECT_PASS\nPROPOSED_SA_ABSENT\nINVENTORY_CLEANUP_PASS\n'),'MILESTONE_AFTER_PROPOSED_SA');
    assert.equal(run('P7_PROCESSOR_SELF_TEST_PASS\nSESSION_PROJECT_PASS\nPROPOSED_SA_ABSENT\nINVENTORY_FAIL_P7_FUNCTION_LIST_PROCESS\nINVENTORY_CLEANUP_PASS\n'),'SOURCE_FIXED_FAIL_P7_FUNCTION_LIST_PROCESS');
    for(const malformed of ['secret@example.invalid\nINVENTORY_CLEANUP_PASS\n','SESSION_PROJECT_PASS\nINVENTORY_CLEANUP_PASS\n','P7_PROCESSOR_SELF_TEST_PASS\nP7_PROCESSOR_SELF_TEST_PASS\nINVENTORY_CLEANUP_PASS\n','INVENTORY_FAIL_SECRET_PATH\nINVENTORY_CLEANUP_PASS\n']) assert.equal(run(malformed),'UNRECOGNIZED_OR_INCOMPLETE');
  } finally { fs.rmSync(temp,{recursive:true,force:true}); }
});
