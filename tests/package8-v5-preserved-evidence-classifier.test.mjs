import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {chmodSync,copyFileSync,lstatSync,mkdtempSync,mkdirSync,readFileSync,readdirSync,rmSync,symlinkSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';

const source=readFileSync(new URL('../tools/package8-v5-preserved-evidence-classifier.sh',import.meta.url),'utf8');
const repo=path.resolve(import.meta.dirname,'..');
const bash='C:/Program Files/Git/bin/bash.exe';
const posix=p=>p.replaceAll('\\','/').replace(/^([A-Za-z]):/,(_,d)=>`/${d.toLowerCase()}`);
const sha=b=>createHash('sha256').update(b).digest('hex');
const fileSha=name=>sha(readFileSync(path.join(repo,name)));

test('pins exact preserved roots and installed artifacts',()=>{
  for(const value of ['.pal-p8-v5-orchestration-evidence-c7319af','.pal-p8-inventory-evidence-v5-a5187de','d35310b59cb1ac2cd618dfba6335588fb7450ed3293e96ba4f968e4e4bcf05d6','609e74dc5551d3777fd9c09a95c05f55c996b71600ca0f01baa88ed76e0321f0','9969103e2c9dda18a854cffb210f36e064db918dc0f8753c843cb13511ae61cd','b1977d5297a75f73641f73585492b12147455d85a706a7da67cb9a0c0539508a','1cbe86df7dec9d98224e6fdb029df9fc5e2ef8bc26e7381204725ca341676fdd','333ea15734d72d4f360da5a7d6ca1adc750c74ea72cd031996773696a818746f']) assert.ok(source.includes(value),value);
});

test('pins representative v2-v4 durable artifacts unchanged',()=>{
  const expected={
    'tools/package8-inventory-durable-v2-wrapper.sh':'e85619c7346ffaebcecd94aa7a1cae986f3c852d08da8e7bb980b0351faa851d',
    'tools/package8-inventory-durable-v2-readback.sh':'3db93bd6f7cdd826fdd0ebea890f5f55db983064d25411809cb6731be1403bb0',
    'tools/package8-inventory-durable-v3-wrapper.sh':'1df622347e1a0ebc3979a2ca7e00cac6fb503c2b7c145e9688435c0ff403b848',
    'tools/package8-inventory-durable-v3-readback.sh':'c7fa150af5f9bc21212f4ff3e8ab2a0ed687e2424fdea737e6842e7b7f0fef21',
    'tools/package8-inventory-durable-v4-wrapper.sh':'b4801334eb66786193cf3119624fc5eff4997989cb2a0297132e06f7ac690b05',
    'tools/package8-inventory-durable-v4-readback.sh':'7bc1bce089c5b5b2cb4abc2b367ac60964092b8af32435dee0384dcbedcdffa5',
    'tools/package8-v4-preserved-evidence-classifier.sh':'ae56a23848e0e82bd1dc1eac311d4eb0d8f8c1bf6731d02c9495dad459a99ad4',
  };
  for(const [name,digest] of Object.entries(expected)) assert.equal(fileSha(name),digest,name);
});

test('requires exact evidence schemas, ownership, caps, and recomputation',()=>{
  assert.match(source,/exact_members EVIDENCE_STATE "\$CONTROL" wrapper\.invoked[\s\S]*diagnostic\.exit/);
  assert.match(source,/exact_members EVIDENCE_STATE "\$EVIDENCE" STARTED stage stdout stderr diagnostic\.raw diagnostic result cleanup/);
  assert.match(source,/stat -c %u:%a/);
  for(const cap of ['64','128','65536','8192','70000']) assert.ok(source.includes(cap));
  assert.ok(source.indexOf('stat -c %s -- "$CONTROL/full.stdout"') < source.indexOf('/usr/bin/head -n 1 -- "$CONTROL/full.stdout"'));
  assert.match(source,/recomputed=.*"\$PROTOCOL" "\$EVIDENCE\/diagnostic\.raw"/);
  assert.match(source,/parser=.*"\$PARSER" "\$EVIDENCE\/stdout"/);
});

test('is read-only and emits only fixed classifications',()=>{
  assert.doesNotMatch(source,/\bgcloud\b|\bfirebase\b|\bcurl\b|\bwget\b|\bchmod\b|\brm\b|\bmv\b|\binstall\b|\bmkdir\b|\btruncate\b/);
  for(const value of ['P8_V5_EVIDENCE_INCOMPLETE','P8_V5_EVIDENCE_MISMATCH','P8_V5_EVIDENCE_INVALID','P8_V5_EVIDENCE_CAPPED','P8_V5_EVIDENCE_CLASS|']) assert.ok(source.includes(value));
  assert.match(source,/exec 2>\/dev\/null/);
});

function diagnostic(stage){
  const stages=['P8_COUNTS','P7_BINDING','P6_SCANNER_REVISION','P6_SCANNER_TRAFFIC','P6_SCHEDULER','P6_EVENTARC','API_CHECKS','IAM_COUNTS','MANIFEST'];
  const lines=['P8_DIAG_V5 P7_SELF_TEST_PASS','P8_DIAG_V5 SESSION_PASS','P8_DIAG_V5 PROPOSED_SA_ABSENT'];
  for(const s of stages){lines.push(`P8_DIAG_V5 STAGE_${s}`);if(s===stage) break;}
  lines.push('P8_DIAG_V5 FAIL_PROCESSING','P8_DIAG_V5 CLEANUP_PASS');
  return lines.join('\n')+'\n';
}

function fixture(stage='P6_SCANNER_REVISION'){
  const root=mkdtempSync(path.join(tmpdir(),'p8-v5-classifier-')),control=path.join(root,'control'),evidence=path.join(root,'evidence');
  mkdirSync(control);mkdirSync(evidence);
  const files={protocol:'package8-inventory-diagnostic-protocol-v5.sh',source:'package8-staging-readonly-inventory-v5.sh',wrapper:'package8-inventory-durable-v5-wrapper.sh',full:'package8-inventory-durable-v5-readback.sh',diag:'package8-inventory-durable-v5-diagnostic-readback.sh'};
  for(const [key,name] of Object.entries(files)) copyFileSync(path.join(repo,'tools',name),path.join(root,key+'.sh'));
  writeFileSync(path.join(root,'parser.sh'),'#!/usr/bin/env bash\nif [[ ${P8_TEST_PARSER_NONZERO-} == 1 ]]; then printf P8_INVENTORY_PARSE_FAIL; exit 9; elif [[ ${P8_TEST_PARSER_MALFORM-} == 1 ]]; then printf MALFORMED; elif grep -qx GOOD "$1"; then printf P8_INVENTORY_PARSE_PASS; exit 0; else printf P8_INVENTORY_PARSE_FAIL; exit 1; fi\n');
  const raw=diagnostic(stage),klass=`DIAGNOSTIC_V5_COMPLETE_FAIL_${stage}`;
  const put=(dir,name,value)=>writeFileSync(path.join(dir,name),value);
  put(control,'wrapper.invoked','WRAPPER\n');put(control,'wrapper.stdout','P8_INVENTORY_V5_FAIL\n');put(control,'wrapper.stderr','');put(control,'wrapper.exit','1\n');
  put(control,'full.invoked','FULL\n');put(control,'full.stdout','FAIL\n');put(control,'full.stderr','');put(control,'full.exit','1\n');
  put(control,'diagnostic.invoked','DIAGNOSTIC\n');put(control,'diagnostic.stdout',klass+'\n');put(control,'diagnostic.stderr','');put(control,'diagnostic.exit','0\n');
  put(evidence,'STARTED','STARTED\n');put(evidence,'stage','COMPLETE\n');put(evidence,'stdout','secret@example.invalid\n');put(evidence,'stderr','');put(evidence,'diagnostic.raw',raw);put(evidence,'diagnostic',klass+'\n');put(evidence,'result','P8_INVENTORY_V5_FAIL\n');put(evidence,'cleanup','INVENTORY_EVIDENCE_CLEANUP_PASS\n');
  let rendered=source.replace(`readonly CONTROL='/home/jvpanettiere/.pal-p8-v5-orchestration-evidence-c7319af'`,`readonly CONTROL='${posix(control)}'`).replace(`readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-v5-a5187de'`,`readonly EVIDENCE='${posix(evidence)}'`);
  const bindings=[['PROTOCOL','protocol',4476],['PARSER','parser',3561],['SOURCE','source',44069],['WRAPPER','wrapper',11259],['FULL','full',1917],['DIAG','diag',2384]];
  for(const [constant,key,oldSize] of bindings){const p=path.join(root,key+'.sh'),bytes=readFileSync(p);rendered=rendered.replace(new RegExp(`readonly ${constant}='[^']+'`),`readonly ${constant}='${posix(p)}'`).replace(new RegExp(`script_exact "\\$${constant}" ${oldSize} [0-9a-f]{64}`),`script_exact "$${constant}" ${bytes.length} ${sha(bytes)}`);}
  rendered=rendered.replace(/owned_root\(\)\{[^\n]+\}/,'owned_root(){ [[ -d "$1" && ! -L "$1" ]]; }').replace(/owned_file\(\)\{[^\n]+\}/,'owned_file(){ [[ -f "$1" && ! -L "$1" ]]; }');
  const classifier=path.join(root,'classifier.sh');writeFileSync(classifier,rendered);
  return {root,control,evidence,classifier,klass};
}

const snapshot=root=>readdirSync(root).sort().map(name=>{const p=path.join(root,name),s=lstatSync(p,{bigint:true});return [name,s.mode.toString(),s.size.toString(),s.mtimeNs.toString(),s.isFile()?sha(readFileSync(p)):'DIR'];});
const run=(f,env={})=>spawnSync(bash,[posix(f.classifier)],{encoding:'utf8',env:{...process.env,...env}});
const runArgs=(f,args=[],env={})=>spawnSync(bash,[posix(f.classifier),...args],{encoding:'utf8',env:{...process.env,...env}});

function setDiagnostic(f,raw,klass){
  writeFileSync(path.join(f.control,'diagnostic.stdout'),klass+'\n');
  writeFileSync(path.join(f.evidence,'diagnostic.raw'),raw);
  writeFileSync(path.join(f.evidence,'diagnostic'),klass+'\n');
}

for(const stage of ['P8_COUNTS','P7_BINDING','P6_SCANNER_REVISION','P6_SCANNER_TRAFFIC','P6_SCHEDULER','P6_EVENTARC','API_CHECKS','IAM_COUNTS','MANIFEST']) test(`real fixture classifies ${stage} without mutation`,()=>{
  const f=fixture(stage);try{const before=[snapshot(f.control),snapshot(f.evidence)],r=run(f);assert.equal(r.status,0);assert.equal(r.stderr,'');assert.equal(r.stdout,`P8_V5_EVIDENCE_CLASS|WRAPPER_FAIL_1|FULL_FAIL_1|${f.klass}_0|PARSER_FAIL|CONSISTENT\n`);assert.doesNotMatch(r.stdout,/secret|@/);assert.deepEqual([snapshot(f.control),snapshot(f.evidence)],before);}finally{rmSync(f.root,{recursive:true,force:true});}
});

test('all non-processing v5 protocol classes remain fixed and consistent',()=>{
  const completeStages=['P8_COUNTS','P7_BINDING','P6_SCANNER_REVISION','P6_SCANNER_TRAFFIC','P6_SCHEDULER','P6_EVENTARC','API_CHECKS','IAM_COUNTS','MANIFEST'].map(s=>`P8_DIAG_V5 STAGE_${s}`);
  const cases=[
    [['P8_DIAG_V5 FAIL_STARTUP','P8_DIAG_V5 CLEANUP_PASS'],'DIAGNOSTIC_V5_COMPLETE_FAIL_STARTUP'],
    [['P8_DIAG_V5 FAIL_P7_SELF_TEST','P8_DIAG_V5 CLEANUP_PASS'],'DIAGNOSTIC_V5_COMPLETE_FAIL_P7_SELF_TEST'],
    [['P8_DIAG_V5 P7_SELF_TEST_PASS','P8_DIAG_V5 FAIL_SESSION','P8_DIAG_V5 CLEANUP_PASS'],'DIAGNOSTIC_V5_COMPLETE_FAIL_SESSION'],
    [['P8_DIAG_V5 P7_SELF_TEST_PASS','P8_DIAG_V5 SESSION_PASS','P8_DIAG_V5 FAIL_PROPOSED_SA','P8_DIAG_V5 CLEANUP_PASS'],'DIAGNOSTIC_V5_COMPLETE_FAIL_PROPOSED_SA'],
    [['P8_DIAG_V5 P7_SELF_TEST_PASS','P8_DIAG_V5 SESSION_PASS','P8_DIAG_V5 PROPOSED_SA_ABSENT','P8_DIAG_V5 FAIL_INFRASTRUCTURE','P8_DIAG_V5 CLEANUP_PASS'],'DIAGNOSTIC_V5_COMPLETE_FAIL_INFRASTRUCTURE'],
    [['P8_DIAG_V5 P7_SELF_TEST_PASS','P8_DIAG_V5 SESSION_PASS','P8_DIAG_V5 PROPOSED_SA_ABSENT',...completeStages,'P8_DIAG_V5 FAIL_FINAL_OUTPUT','P8_DIAG_V5 CLEANUP_PASS'],'DIAGNOSTIC_V5_COMPLETE_FAIL_FINAL_OUTPUT'],
  ];
  for(const [lines,klass] of cases){
    const f=fixture();
    try{
      setDiagnostic(f,lines.join('\n')+'\n',klass);
      const before=[snapshot(f.control),snapshot(f.evidence)],r=run(f);
      assert.equal(r.status,0);assert.equal(r.stderr,'');
      assert.equal(r.stdout,`P8_V5_EVIDENCE_CLASS|WRAPPER_FAIL_1|FULL_FAIL_1|${klass}_0|PARSER_FAIL|CONSISTENT\n`);
      assert.deepEqual([snapshot(f.control),snapshot(f.evidence)],before);
    }finally{rmSync(f.root,{recursive:true,force:true});}
  }
});

test('real fixtures fail fixed on mismatch extra partial caps stderr exits and sensitive input',()=>{
  const cases=[
    [f=>writeFileSync(path.join(f.evidence,'diagnostic'),'DIAGNOSTIC_V5_INVALID\n'),'P8_V5_EVIDENCE_MISMATCH\n'],
    [f=>writeFileSync(path.join(f.control,'extra'),'x'),'P8_V5_EVIDENCE_INCOMPLETE\n'],
    [f=>rmSync(path.join(f.evidence,'cleanup')),'P8_V5_EVIDENCE_INCOMPLETE\n'],
    [f=>writeFileSync(path.join(f.evidence,'diagnostic.raw'),'x'.repeat(8193)),'P8_V5_EVIDENCE_CAPPED\n'],
    [f=>writeFileSync(path.join(f.control,'wrapper.stderr'),'secret@example.invalid'),'P8_V5_EVIDENCE_INVALID|STAGE_CONTROL_STDERR|REASON_NONEMPTY\n'],
    [f=>writeFileSync(path.join(f.control,'wrapper.exit'),'xyz\n'),'P8_V5_EVIDENCE_INVALID|STAGE_WRAPPER_RECORD|REASON_FORMAT_OR_PAIR\n'],
    [f=>writeFileSync(path.join(f.control,'wrapper.stdout'),'x'.repeat(65)),'P8_V5_EVIDENCE_CAPPED\n'],
    [f=>writeFileSync(path.join(f.control,'full.stdout'),'x'.repeat(70001)),'P8_V5_EVIDENCE_CAPPED\n'],
    [f=>writeFileSync(path.join(f.control,'diagnostic.stdout'),'x'.repeat(129)),'P8_V5_EVIDENCE_CAPPED\n'],
    [f=>writeFileSync(path.join(f.evidence,'stdout'),'x'.repeat(65537)),'P8_V5_EVIDENCE_CAPPED\n'],
    [f=>writeFileSync(path.join(f.evidence,'stderr'),'x'.repeat(65537)),'P8_V5_EVIDENCE_CAPPED\n'],
  ];
  for(const [mutate,expected] of cases){const f=fixture();try{mutate(f);const r=run(f);assert.equal(r.status,1);assert.equal(r.stderr,'');assert.equal(r.stdout,expected);assert.doesNotMatch(r.stdout,/secret|@|xyz/);}finally{rmSync(f.root,{recursive:true,force:true});}}
});

test('success tuple and parser-malformed result remain exact and fixed',()=>{
  const f=fixture();try{
    const raw=['P8_DIAG_V5 P7_SELF_TEST_PASS','P8_DIAG_V5 SESSION_PASS','P8_DIAG_V5 PROPOSED_SA_ABSENT','P8_DIAG_V5 STAGE_P8_COUNTS','P8_DIAG_V5 STAGE_P7_BINDING','P8_DIAG_V5 STAGE_P6_SCANNER_REVISION','P8_DIAG_V5 STAGE_P6_SCANNER_TRAFFIC','P8_DIAG_V5 STAGE_P6_SCHEDULER','P8_DIAG_V5 STAGE_P6_EVENTARC','P8_DIAG_V5 STAGE_API_CHECKS','P8_DIAG_V5 STAGE_IAM_COUNTS','P8_DIAG_V5 STAGE_MANIFEST','P8_DIAG_V5 SOURCE_SUCCESS','P8_DIAG_V5 CLEANUP_PASS'].join('\n')+'\n';
    writeFileSync(path.join(f.control,'wrapper.stdout'),'P8_INVENTORY_V5_PASS\n');writeFileSync(path.join(f.control,'wrapper.exit'),'0\n');writeFileSync(path.join(f.control,'full.stdout'),'PASS\nGOOD\n');writeFileSync(path.join(f.control,'full.exit'),'0\n');writeFileSync(path.join(f.control,'diagnostic.stdout'),'DIAGNOSTIC_V5_COMPLETE_SUCCESS\n');
    writeFileSync(path.join(f.evidence,'stdout'),'GOOD\n');writeFileSync(path.join(f.evidence,'diagnostic.raw'),raw);writeFileSync(path.join(f.evidence,'diagnostic'),'DIAGNOSTIC_V5_COMPLETE_SUCCESS\n');writeFileSync(path.join(f.evidence,'result'),'P8_INVENTORY_V5_PASS\n');
    const before=[snapshot(f.control),snapshot(f.evidence)],ok=run(f);assert.equal(ok.stdout,'P8_V5_EVIDENCE_CLASS|WRAPPER_PASS_0|FULL_PASS_0|DIAGNOSTIC_V5_COMPLETE_SUCCESS_0|PARSER_PASS|CONSISTENT\n');assert.equal(ok.status,0);assert.deepEqual([snapshot(f.control),snapshot(f.evidence)],before);
    const malformed=run(f,{P8_TEST_PARSER_MALFORM:'1'});assert.equal(malformed.stdout,'P8_V5_EVIDENCE_INVALID|STAGE_PARSER|REASON_NONZERO_OR_OUTPUT_INVALID\n');assert.equal(malformed.stderr,'');assert.equal(malformed.status,1);
    const nonzero=run(f,{P8_TEST_PARSER_NONZERO:'1'});assert.equal(nonzero.stdout,'P8_V5_EVIDENCE_INVALID|STAGE_PARSER|REASON_NONZERO_OR_OUTPUT_INVALID\n');assert.equal(nonzero.stderr,'');assert.equal(nonzero.status,1);
  }finally{rmSync(f.root,{recursive:true,force:true});}
});

test('cross-layer contradictions can never be labeled consistent',()=>{
  const cases=[
    f=>writeFileSync(path.join(f.evidence,'result'),'P8_INVENTORY_V5_PASS\n'),
    f=>{writeFileSync(path.join(f.control,'wrapper.stdout'),'P8_INVENTORY_V5_PASS\n');writeFileSync(path.join(f.control,'wrapper.exit'),'0\n');},
    f=>{writeFileSync(path.join(f.control,'full.stdout'),'PASS\n');writeFileSync(path.join(f.control,'full.exit'),'0\n');},
    f=>setDiagnostic(f,['P8_DIAG_V5 P7_SELF_TEST_PASS','P8_DIAG_V5 SESSION_PASS','P8_DIAG_V5 PROPOSED_SA_ABSENT','P8_DIAG_V5 STAGE_P8_COUNTS','P8_DIAG_V5 STAGE_P7_BINDING','P8_DIAG_V5 STAGE_P6_SCANNER_REVISION','P8_DIAG_V5 STAGE_P6_SCANNER_TRAFFIC','P8_DIAG_V5 STAGE_P6_SCHEDULER','P8_DIAG_V5 STAGE_P6_EVENTARC','P8_DIAG_V5 STAGE_API_CHECKS','P8_DIAG_V5 STAGE_IAM_COUNTS','P8_DIAG_V5 STAGE_MANIFEST','P8_DIAG_V5 SOURCE_SUCCESS','P8_DIAG_V5 CLEANUP_PASS'].join('\n')+'\n','DIAGNOSTIC_V5_COMPLETE_SUCCESS'),
    f=>writeFileSync(path.join(f.evidence,'stdout'),'GOOD\n'),
  ];
  for(const mutate of cases){const f=fixture();try{mutate(f);const r=run(f);assert.equal(r.status,1);assert.equal(r.stderr,'');assert.equal(r.stdout,'P8_V5_EVIDENCE_INVALID|STAGE_CONSISTENCY|REASON_CROSS_LAYER_MISMATCH\n');assert.doesNotMatch(r.stdout,/CONSISTENT|GOOD|secret|@/);}finally{rmSync(f.root,{recursive:true,force:true});}}
});

test('valid-looking protocol output with nonzero exit is invalid',()=>{
  const f=fixture();
  try{
    const protocol=path.join(f.root,'protocol.sh');
    writeFileSync(protocol,`#!/usr/bin/env bash\nprintf '%s\\n' '${f.klass}'\nexit 9\n`);
    const bytes=readFileSync(protocol),text=readFileSync(f.classifier,'utf8').replace(/script_exact "\$PROTOCOL" \d+ [0-9a-f]{64}/,`script_exact "$PROTOCOL" ${bytes.length} ${sha(bytes)}`);
    writeFileSync(f.classifier,text);
    const r=run(f);assert.equal(r.status,1);assert.equal(r.stderr,'');assert.equal(r.stdout,'P8_V5_EVIDENCE_INVALID|STAGE_PROTOCOL|REASON_NONZERO_OR_OUTPUT_INVALID\n');
  }finally{rmSync(f.root,{recursive:true,force:true});}
});

test('every fixed stage family suppresses malformed sensitive input',()=>{
  let f=fixture();try{let r=runArgs(f,['secret@example.invalid']);assert.equal(r.stdout,'P8_V5_EVIDENCE_INVALID|STAGE_ARGUMENTS|REASON_NONZERO_ARGUMENTS\n');assert.equal(r.stderr,'');assert.equal(r.status,1);}finally{rmSync(f.root,{recursive:true,force:true});}
  f=fixture();try{writeFileSync(f.classifier,readFileSync(f.classifier,'utf8').replace('for tool in bash','for tool in p8_missing_tool bash'));let r=run(f);assert.equal(r.stdout,'P8_V5_EVIDENCE_INVALID|STAGE_TOOLS|REASON_TOOL_MISSING\n');assert.equal(r.stderr,'');assert.equal(r.status,1);}finally{rmSync(f.root,{recursive:true,force:true});}
  const cases=[
    [f=>writeFileSync(path.join(f.control,'wrapper.invoked'),'x@y\n'),'P8_V5_EVIDENCE_INVALID|STAGE_CONTROL_INVOKED|REASON_MARKER_FORMAT_OR_VALUE\n'],
    [f=>writeFileSync(path.join(f.control,'wrapper.stderr'),'secret@example.invalid'),'P8_V5_EVIDENCE_INVALID|STAGE_CONTROL_STDERR|REASON_NONEMPTY\n'],
    [f=>writeFileSync(path.join(f.control,'full.stderr'),'secret@example.invalid'),'P8_V5_EVIDENCE_INVALID|STAGE_CONTROL_STDERR|REASON_NONEMPTY\n'],
    [f=>writeFileSync(path.join(f.control,'diagnostic.stderr'),'secret@example.invalid'),'P8_V5_EVIDENCE_INVALID|STAGE_CONTROL_STDERR|REASON_NONEMPTY\n'],
    [f=>writeFileSync(path.join(f.control,'wrapper.exit'),'x@y\n'),'P8_V5_EVIDENCE_INVALID|STAGE_WRAPPER_RECORD|REASON_FORMAT_OR_PAIR\n'],
    [f=>writeFileSync(path.join(f.control,'full.exit'),'x@y\n'),'P8_V5_EVIDENCE_INVALID|STAGE_FULL_RECORD|REASON_FORMAT_OR_PAIR\n'],
    [f=>writeFileSync(path.join(f.control,'diagnostic.stdout'),'secret@example.invalid\n'),'P8_V5_EVIDENCE_INVALID|STAGE_DIAGNOSTIC_RECORD|REASON_FORMAT_OR_PAIR\n'],
    [f=>writeFileSync(path.join(f.evidence,'STARTED'),'x@y\n'),'P8_V5_EVIDENCE_INVALID|STAGE_EVIDENCE_STARTED|REASON_FORMAT_OR_VALUE\n'],
    [f=>writeFileSync(path.join(f.evidence,'stage'),'x@y\n'),'P8_V5_EVIDENCE_INVALID|STAGE_EVIDENCE_STATE|REASON_FORMAT_OR_VALUE\n'],
    [f=>writeFileSync(path.join(f.evidence,'result'),'x@y\n'),'P8_V5_EVIDENCE_INVALID|STAGE_EVIDENCE_STATE|REASON_FORMAT_OR_VALUE\n'],
    [f=>writeFileSync(path.join(f.evidence,'cleanup'),'x@y\n'),'P8_V5_EVIDENCE_INVALID|STAGE_EVIDENCE_STATE|REASON_FORMAT_OR_VALUE\n'],
  ];
  for(const [mutate,expected] of cases){f=fixture();try{mutate(f);const before=[snapshot(f.control),snapshot(f.evidence)],r=run(f);assert.equal(r.status,1);assert.equal(r.stderr,'');assert.equal(r.stdout,expected);assert.doesNotMatch(r.stdout,/secret|@/);assert.deepEqual([snapshot(f.control),snapshot(f.evidence)],before);}finally{rmSync(f.root,{recursive:true,force:true});}}
});

test('zero-exit malformed protocol output is fixed and non-sensitive',()=>{
  const f=fixture();
  try{
    const protocol=path.join(f.root,'protocol.sh');writeFileSync(protocol,"#!/usr/bin/env bash\nprintf '%s\\n' 'secret@example.invalid'\n");
    const bytes=readFileSync(protocol),text=readFileSync(f.classifier,'utf8').replace(/script_exact "\$PROTOCOL" \d+ [0-9a-f]{64}/,`script_exact "$PROTOCOL" ${bytes.length} ${sha(bytes)}`);writeFileSync(f.classifier,text);
    const r=run(f);assert.equal(r.status,1);assert.equal(r.stderr,'');assert.equal(r.stdout,'P8_V5_EVIDENCE_INVALID|STAGE_PROTOCOL|REASON_NONZERO_OR_OUTPUT_INVALID\n');assert.doesNotMatch(r.stdout,/secret|@/);
  }finally{rmSync(f.root,{recursive:true,force:true});}
});

test('link evidence and installed-script byte drift fail closed',()=>{
  let f=fixture();try{const target=path.join(f.root,'target');writeFileSync(target,'COMPLETE\n');rmSync(path.join(f.evidence,'stage'));try{symlinkSync(target,path.join(f.evidence,'stage'));}catch{return;}const r=run(f);assert.equal(r.stdout,'P8_V5_EVIDENCE_INCOMPLETE\n');assert.equal(r.stderr,'');}finally{rmSync(f.root,{recursive:true,force:true});}
  f=fixture();try{writeFileSync(path.join(f.root,'source.sh'),readFileSync(path.join(f.root,'source.sh'),'utf8')+'\n');const r=run(f);assert.equal(r.stdout,'P8_V5_EVIDENCE_MISMATCH\n');assert.equal(r.stderr,'');}finally{rmSync(f.root,{recursive:true,force:true});}
});

test('owner and mode predicates are exact and any failed provenance gate denies',()=>{
  assert.match(source,/stat -c %u:%a[^\n]+\$\(id -u\):700/);
  assert.match(source,/stat -c %u:%a[^\n]+\$\(id -u\):600/);
  const f=fixture();
  try{
    const rendered=readFileSync(f.classifier,'utf8').replace(/owned_file\(\)\{[^\n]+\}/,'owned_file(){ return 1; }');
    writeFileSync(f.classifier,rendered);
    const r=run(f);assert.equal(r.status,1);assert.equal(r.stderr,'');assert.equal(r.stdout,'P8_V5_EVIDENCE_MISMATCH\n');
  }finally{rmSync(f.root,{recursive:true,force:true});}
});
