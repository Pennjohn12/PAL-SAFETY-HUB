import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {spawnSync} from 'node:child_process';

const root = path.resolve(import.meta.dirname, '..');
const source = fs.readFileSync(path.join(root, 'tools/package8-inventory-attempt-classifier.sh'), 'utf8');

test('classifier is read-only, fixed-path, bounded, and data-minimized', () => {
  assert.match(source, /readonly ATTEMPT='\/tmp\/pal-p8-inventory-result-1f549e7'/);
  assert.match(source, /readonly PARSER_SHA='609e74dc/);
  assert.match(source, /readonly LIMIT=65536/);
  assert.match(source, /children\[0\].*STARTED/);
  assert.match(source, /SOURCE_FIXED_FAIL_/);
  assert.match(source, /STDERR_NONEMPTY/);
  assert.match(source, /OUTPUT_OVERFLOW_OR_CAPPED/);
  assert.match(source, /EMPTY_OUTPUT/);
  assert.match(source, /COMPLETE_OUTPUT_WITH_FAIL_RESULT/);
  assert.match(source, /UNRECOGNIZED_OR_INCOMPLETE/);
  assert.doesNotMatch(source, /\bgcloud\b|\bfirebase\b|\bcurl\b|\bwget\b|access-token|auth users|firestore documents|storage objects/i);
  assert.doesNotMatch(source, /\brm\b|\bmv\b|\bcp\b|\btruncate\b|chmod|chown/);
});

test('classifier validates ownership, modes, exact layout, failure result, and bounded streams', () => {
  for (const marker of ['realpath -e', 'stat -c %u', 'stat -c %a', 'stat -c %s', 'P8_INVENTORY_WRAPPER_FAIL']) {
    assert.ok(source.includes(marker), marker);
  }
  assert.match(source, /err_size == 0/);
  assert.match(source, /out_size > 0/);
  assert.match(source, /lines\[-2\]/);
});

test('classifier rejects duplicates, ordering errors, extra lines, and pass result layouts', () => {
  assert.match(source, /cleanup_line=\$\{lines\[-1\]\}/);
  assert.match(source, /cleanup_line.*INVENTORY_CLEANUP_PASS.*INVENTORY_CLEANUP_FAIL/);
  assert.match(source, /emit UNRECOGNIZED_OR_INCOMPLETE/g);
  assert.doesNotMatch(source, /cat .*stdout|cat .*stderr|printf.*line|echo.*line/);
});

test('classifier behavior is fixed for valid stages and malformed evidence', () => {
  const bash = 'C:/Program Files/Git/bin/bash.exe';
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'p8-classifier-'));
  try {
    const attemptNative = path.join(temp, 'attempt');
    const parserNative = path.join(temp, 'parser.sh');
    fs.mkdirSync(attemptNative, {mode: 0o700});
    fs.writeFileSync(path.join(attemptNative, 'STARTED'), 'STARTED\n');
    fs.writeFileSync(path.join(attemptNative, 'stderr'), '');
    fs.writeFileSync(path.join(attemptNative, 'result'), 'P8_INVENTORY_WRAPPER_FAIL\n');
    fs.writeFileSync(parserNative, '#!/usr/bin/env bash\necho P8_INVENTORY_PARSE_FAIL\n');
    const attempt = spawnSync(bash, ['-lc', `cygpath -u '${attemptNative.replaceAll('\\','/')}'`], {encoding:'utf8'}).stdout.trim();
    const parser = spawnSync(bash, ['-lc', `cygpath -u '${parserNative.replaceAll('\\','/')}'`], {encoding:'utf8'}).stdout.trim();
    const parserHash = spawnSync(bash, ['-lc', `sha256sum '${parser}' | cut -d' ' -f1`], {encoding:'utf8'}).stdout.trim();
    let fixture = source
      .replace("readonly ATTEMPT='/tmp/pal-p8-inventory-result-1f549e7'", `readonly ATTEMPT='${attempt}'`)
      .replace("readonly PARSER='/home/jvpanettiere/pal-p8-inventory-output-parser-upload.sh'", `readonly PARSER='${parser}'`)
      .replace(/readonly PARSER_SHA='[0-9a-f]+'/u, `readonly PARSER_SHA='${parserHash}'`)
      .replace('owned_file "$PARSER"', '[[ -f "$PARSER" && ! -L "$PARSER" ]]');
    const script = path.join(temp, 'classifier.sh'); fs.writeFileSync(script, fixture);
    spawnSync(bash, ['-lc', `chmod 700 '${attempt}'; chmod 600 '${parser}' '${script}' '${attempt}/STARTED' '${attempt}/stdout' '${attempt}/stderr' '${attempt}/result'`]);
    const run = (stdout, stderr='') => {
      fs.writeFileSync(path.join(attemptNative, 'stdout'), stdout); fs.writeFileSync(path.join(attemptNative, 'stderr'), stderr);
      spawnSync(bash, ['-lc', `chmod 600 '${attempt}/stdout' '${attempt}/stderr'`]);
      const r=spawnSync(bash,[script],{encoding:'utf8'}); return {out:r.stdout.trim(),err:r.stderr,code:r.status};
    };
    const cases = [
      ['ACCOUNT',['P7_PROCESSOR_SELF_TEST_PASS']],
      ['PROJECT',['P7_PROCESSOR_SELF_TEST_PASS']],
      ['FUNCTIONS',['P7_PROCESSOR_SELF_TEST_PASS','SESSION_PROJECT_PASS']],
      ['SA_COUNT',['P7_PROCESSOR_SELF_TEST_PASS','SESSION_PROJECT_PASS']],
      ['SA_DESCRIBE',['P7_PROCESSOR_SELF_TEST_PASS','SESSION_PROJECT_PASS']],
      ['SA_KEYS',['P7_PROCESSOR_SELF_TEST_PASS','SESSION_PROJECT_PASS']],
      ['SA_IAM',['P7_PROCESSOR_SELF_TEST_PASS','SESSION_PROJECT_PASS']],
      ['JSON',['P7_PROCESSOR_SELF_TEST_PASS','SESSION_PROJECT_PASS']],
      ['JSON',['P7_PROCESSOR_SELF_TEST_PASS','SESSION_PROJECT_PASS','PROPOSED_SA_ABSENT']],
      ['P7_FUNCTION_LIST_PROCESS',['P7_PROCESSOR_SELF_TEST_PASS','SESSION_PROJECT_PASS','PROPOSED_SA_ABSENT']],
      ['MANIFEST_HASH',['P7_PROCESSOR_SELF_TEST_PASS','SESSION_PROJECT_PASS','PROPOSED_SA_ABSENT']],
    ];
    for (const [stage,prefix] of cases) {
      const got=run(`${prefix.join('\n')}\nINVENTORY_FAIL_${stage}\nINVENTORY_CLEANUP_PASS\n`);
      assert.deepEqual(got, {out:`SOURCE_FIXED_FAIL_${stage}`,err:'',code:0}, spawnSync(bash,['-lc',`stat -c '%n %a %s' '${attempt}' '${parser}' '${attempt}'/*; realpath -e '${attempt}'; realpath -e '${parser}'`],{encoding:'utf8'}).stdout);
    }
    for (const prefix of [[],['P7_PROCESSOR_SELF_TEST_PASS','SESSION_PROJECT_PASS'],['P7_PROCESSOR_SELF_TEST_PASS','SESSION_PROJECT_PASS','PROPOSED_SA_ABSENT']]) {
      assert.equal(run(`${prefix.length ? `${prefix.join('\n')}\n` : ''}INVENTORY_FAIL_ACCOUNT\nINVENTORY_CLEANUP_PASS\n`).out,'UNRECOGNIZED_OR_INCOMPLETE');
    }
    for (const prefix of [[],['P7_PROCESSOR_SELF_TEST_PASS'],['P7_PROCESSOR_SELF_TEST_PASS','SESSION_PROJECT_PASS']]) {
      assert.equal(run(`${prefix.length ? `${prefix.join('\n')}\n` : ''}INVENTORY_FAIL_MANIFEST_HASH\nINVENTORY_CLEANUP_PASS\n`).out,'UNRECOGNIZED_OR_INCOMPLETE');
    }
    for (const stage of ['SA_DESCRIBE','SA_KEYS','SA_IAM']) assert.equal(run(`P7_PROCESSOR_SELF_TEST_PASS\nSESSION_PROJECT_PASS\nPROPOSED_SA_PRESENT\nINVENTORY_FAIL_${stage}\nINVENTORY_CLEANUP_PASS\n`).out,'UNRECOGNIZED_OR_INCOMPLETE');
    for (const prefix of [[],['P7_PROCESSOR_SELF_TEST_PASS']]) assert.equal(run(`${prefix.length ? `${prefix.join('\n')}\n` : ''}INVENTORY_FAIL_JSON\nINVENTORY_CLEANUP_PASS\n`).out,'UNRECOGNIZED_OR_INCOMPLETE');
    assert.equal(run('P7_PROCESSOR_SELF_TEST_PASS\nINVENTORY_FAIL_SECRET_EMAIL\nINVENTORY_CLEANUP_PASS\n').out,'UNRECOGNIZED_OR_INCOMPLETE');
    assert.equal(run('INVENTORY_FAIL_ACCOUNT\nINVENTORY_FAIL_PROJECT\nINVENTORY_CLEANUP_PASS\n').out,'UNRECOGNIZED_OR_INCOMPLETE');
    assert.equal(run('SESSION_PROJECT_PASS\nINVENTORY_FAIL_ACCOUNT\nINVENTORY_CLEANUP_PASS\n').out,'UNRECOGNIZED_OR_INCOMPLETE');
    assert.equal(run('').out,'EMPTY_OUTPUT');
    assert.equal(run('x\n','sensitive@example.invalid').out,'STDERR_NONEMPTY');
    assert.equal(run('x'.repeat(65536)).out,'OUTPUT_OVERFLOW_OR_CAPPED');
    assert.equal(run('x'.repeat(65535)).out,'UNRECOGNIZED_OR_INCOMPLETE');
    assert.equal(run('INVENTORY_CLEANUP_PASS\n').out,'NO_FIXED_FAILURE_BEFORE_P7');
    assert.equal(run('P7_PROCESSOR_SELF_TEST_PASS\nINVENTORY_CLEANUP_PASS\n').out,'NO_FIXED_FAILURE_AFTER_P7');
    assert.equal(run('P7_PROCESSOR_SELF_TEST_PASS\nSESSION_PROJECT_PASS\nINVENTORY_CLEANUP_PASS\n').out,'NO_FIXED_FAILURE_AFTER_SESSION');
    assert.equal(run('P7_PROCESSOR_SELF_TEST_PASS\nSESSION_PROJECT_PASS\nPROPOSED_SA_ABSENT\nINVENTORY_CLEANUP_PASS\n').out,'NO_FIXED_FAILURE_AFTER_PROPOSED_SA');
    assert.equal(run('SESSION_PROJECT_PASS\nINVENTORY_CLEANUP_PASS\n').out,'UNRECOGNIZED_OR_INCOMPLETE');
    assert.equal(run('INVENTORY_CLEANUP_FAIL\n').out,'CLEANUP_FAILED');
    assert.equal(run('P7_PROCESSOR_SELF_TEST_PASS\nSESSION_PROJECT_PASS\nPROPOSED_SA_ABSENT\nINVENTORY_CLEANUP_FAIL\n').out,'CLEANUP_FAILED');
    assert.equal(run('P7_PROCESSOR_SELF_TEST_PASS\nINVENTORY_FAIL_INTERNAL_STARTUP\nINVENTORY_CLEANUP_PASS\n').out,'SOURCE_FIXED_FAIL_INTERNAL_STARTUP');
    assert.equal(run('P7_PROCESSOR_SELF_TEST_PASS\nSESSION_PROJECT_PASS\nINVENTORY_FAIL_INTERNAL_SA_COUNT\nINVENTORY_CLEANUP_PASS\n').out,'SOURCE_FIXED_FAIL_INTERNAL_SA_COUNT');
    assert.equal(run('P7_PROCESSOR_SELF_TEST_PASS\nSESSION_PROJECT_PASS\nPROPOSED_SA_ABSENT\nINVENTORY_FAIL_INTERNAL_P7_BINDING\nINVENTORY_CLEANUP_PASS\n').out,'SOURCE_FIXED_FAIL_INTERNAL_P7_BINDING');
    assert.equal(run('P7_PROCESSOR_SELF_TEST_PASS\nINVENTORY_FAIL_INTERNAL_P7_BINDING\nINVENTORY_CLEANUP_PASS\n').out,'UNRECOGNIZED_OR_INCOMPLETE');
    assert.equal(run('P7_PROCESSOR_SELF_TEST_PASS\nSESSION_PROJECT_PASS\nPROPOSED_SA_ABSENT\nINVENTORY_FAIL_INTERNAL_FINAL_OUTPUT\nINVENTORY_CLEANUP_PASS\n').out,'UNRECOGNIZED_OR_INCOMPLETE');
  } finally { fs.rmSync(temp,{recursive:true,force:true}); }
});

test('failure groups remain ordered like the pinned inventory source', () => {
  const inventory=fs.readFileSync(path.join(root,'tools/package8-staging-readonly-inventory.sh'),'utf8');
  assert.ok(inventory.indexOf('P7_PROCESSOR_SELF_TEST_PASS') < inventory.indexOf('SESSION_PROJECT_PASS'));
  assert.ok(inventory.indexOf('SESSION_PROJECT_PASS') < inventory.indexOf('PROPOSED_SA_ABSENT'));
  const proposed=inventory.indexOf("printf '%s\\n' 'PROPOSED_SA_PRESENT'");
  for (const token of ['run_json SA_DESCRIBE','run_json SA_KEYS','run_json SA_IAM']) assert.ok(inventory.indexOf(token) < proposed,token);
  assert.ok(inventory.indexOf('run_json FUNCTIONS') < proposed);
  assert.ok(inventory.indexOf('run_json PROD_FUNCTIONS') > proposed);
  for (const token of ['fail ACCOUNT','fail PROJECT','run_json FUNCTIONS','uint_capture SA_COUNT','processing_stage=P7_BINDING','processing_stage=MANIFEST']) assert.ok(inventory.includes(token),token);
  assert.match(source,/1:ACCOUNT/); assert.match(source,/2:FUNCTIONS/); assert.match(source,/3:MANIFEST_HASH/);
});
