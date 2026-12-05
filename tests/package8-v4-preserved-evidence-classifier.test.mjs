import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {chmodSync,copyFileSync,lstatSync,mkdtempSync,mkdirSync,readFileSync,readdirSync,rmSync,symlinkSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';

const source=readFileSync(new URL('../tools/package8-v4-preserved-evidence-classifier.sh',import.meta.url),'utf8');
const repo=path.resolve(import.meta.dirname,'..');
const bash='C:/Program Files/Git/bin/bash.exe';
const posix=p=>p.replaceAll('\\','/').replace(/^([A-Za-z]):/,(_,d)=>`/${d.toLowerCase()}`);
const sha=b=>createHash('sha256').update(b).digest('hex');

test('pins exact preserved roots and installed artifacts',()=>{
  for(const value of ['.pal-p8-v4-orchestration-evidence-db63225','.pal-p8-inventory-evidence-v4-96356ac','15795b93086401848e535f3bd52a9eef5b1fd6b622b6390b5538d2f521a3f648','609e74dc5551d3777fd9c09a95c05f55c996b71600ca0f01baa88ed76e0321f0','5feb5644b3551023e4d98933b0641e887d411f5f4fb376207d4d1bfdd71520cc','b4801334eb66786193cf3119624fc5eff4997989cb2a0297132e06f7ac690b05','7bc1bce089c5b5b2cb4abc2b367ac60964092b8af32435dee0384dcbedcdffa5','8167bd218a8c6d9d7067ccdcadedff9ea2085a88a3a47a1cb323fda90bacbc7f']) assert.ok(source.includes(value),value);
});

test('requires exact evidence schemas, ownership, caps, and recomputation',()=>{
  assert.match(source,/exact_members "\$CONTROL" wrapper\.invoked[\s\S]*diagnostic\.exit/);
  assert.match(source,/exact_members "\$EVIDENCE" STARTED stage stdout stderr diagnostic\.raw diagnostic result cleanup/);
  assert.match(source,/stat -c %u:%a/);
  for(const cap of ['65536','8192','70000']) assert.ok(source.includes(cap));
  assert.match(source,/recomputed=.*"\$PROTOCOL" "\$EVIDENCE\/diagnostic\.raw"/);
  assert.match(source,/parser=.*"\$PARSER" "\$EVIDENCE\/stdout"/);
});

test('is read-only and emits only fixed classifications',()=>{
  assert.doesNotMatch(source,/\bgcloud\b|\bfirebase\b|\bcurl\b|\bwget\b|\bchmod\b|\brm\b|\bmv\b|\binstall\b|\bmkdir\b|\btruncate\b/);
  for(const value of ['P8_V4_EVIDENCE_INCOMPLETE','P8_V4_EVIDENCE_MISMATCH','P8_V4_EVIDENCE_INVALID','P8_V4_EVIDENCE_CAPPED','P8_V4_EVIDENCE_CLASS|']) assert.ok(source.includes(value));
  assert.match(source,/exec 2>\/dev\/null/);
});

function diagnostic(stage){
  const stages=['P8_COUNTS','P7_BINDING','P6_SCANNER_REVISION','P6_SCANNER_TRAFFIC','P6_SCHEDULER','P6_EVENTARC'];
  const lines=['P8_DIAG_V4 P7_SELF_TEST_PASS','P8_DIAG_V4 SESSION_PASS','P8_DIAG_V4 PROPOSED_SA_ABSENT'];
  for(const s of stages){lines.push(`P8_DIAG_V4 STAGE_${s}`);if(s===stage) break;}
  lines.push('P8_DIAG_V4 FAIL_PROCESSING','P8_DIAG_V4 CLEANUP_PASS');
  return lines.join('\n')+'\n';
}

function fixture(stage='P6_SCANNER_REVISION'){
  const root=mkdtempSync(path.join(tmpdir(),'p8-v4-classifier-')),control=path.join(root,'control'),evidence=path.join(root,'evidence');
  mkdirSync(control);mkdirSync(evidence);
  const files={protocol:'package8-inventory-diagnostic-protocol-v4.sh',source:'package8-staging-readonly-inventory-v4.sh',wrapper:'package8-inventory-durable-v4-wrapper.sh',full:'package8-inventory-durable-v4-readback.sh',diag:'package8-inventory-durable-v4-diagnostic-readback.sh'};
  for(const [key,name] of Object.entries(files)) copyFileSync(path.join(repo,'tools',name),path.join(root,key+'.sh'));
  writeFileSync(path.join(root,'parser.sh'),'#!/usr/bin/env bash\nif [[ ${P8_TEST_PARSER_MALFORM-} == 1 ]]; then printf MALFORMED; elif grep -qx GOOD "$1"; then printf P8_INVENTORY_PARSE_PASS; else printf P8_INVENTORY_PARSE_FAIL; fi\n');
  const raw=diagnostic(stage),klass=`DIAGNOSTIC_V4_COMPLETE_FAIL_${stage}`;
  const put=(dir,name,value)=>writeFileSync(path.join(dir,name),value);
  put(control,'wrapper.invoked','WRAPPER\n');put(control,'wrapper.stdout','P8_INVENTORY_V4_FAIL\n');put(control,'wrapper.stderr','');put(control,'wrapper.exit','1\n');
  put(control,'full.invoked','FULL\n');put(control,'full.stdout','FAIL\n');put(control,'full.stderr','');put(control,'full.exit','1\n');
  put(control,'diagnostic.invoked','DIAGNOSTIC\n');put(control,'diagnostic.stdout',klass+'\n');put(control,'diagnostic.stderr','');put(control,'diagnostic.exit','0\n');
  put(evidence,'STARTED','STARTED\n');put(evidence,'stage','COMPLETE\n');put(evidence,'stdout','secret@example.invalid\n');put(evidence,'stderr','');put(evidence,'diagnostic.raw',raw);put(evidence,'diagnostic',klass+'\n');put(evidence,'result','P8_INVENTORY_V4_FAIL\n');put(evidence,'cleanup','INVENTORY_EVIDENCE_CLEANUP_PASS\n');
  let rendered=source.replace(`readonly CONTROL='/home/jvpanettiere/.pal-p8-v4-orchestration-evidence-db63225'`,`readonly CONTROL='${posix(control)}'`).replace(`readonly EVIDENCE='/home/jvpanettiere/.pal-p8-inventory-evidence-v4-96356ac'`,`readonly EVIDENCE='${posix(evidence)}'`);
  const bindings=[['PROTOCOL','protocol',4476],['PARSER','parser',3561],['SOURCE','source',40876],['WRAPPER','wrapper',11259],['FULL','full',1917],['DIAG','diag',2384]];
  for(const [constant,key,oldSize] of bindings){const p=path.join(root,key+'.sh'),bytes=readFileSync(p);rendered=rendered.replace(new RegExp(`readonly ${constant}='[^']+'`),`readonly ${constant}='${posix(p)}'`).replace(new RegExp(`script_exact "\\$${constant}" ${oldSize} [0-9a-f]{64}`),`script_exact "$${constant}" ${bytes.length} ${sha(bytes)}`);}
  rendered=rendered.replace(/owned_root\(\)\{[^\n]+\}/,'owned_root(){ [[ -d "$1" && ! -L "$1" ]]; }').replace(/owned_file\(\)\{[^\n]+\}/,'owned_file(){ [[ -f "$1" && ! -L "$1" ]]; }');
  const classifier=path.join(root,'classifier.sh');writeFileSync(classifier,rendered);
  return {root,control,evidence,classifier,klass};
}

const snapshot=root=>readdirSync(root).sort().map(name=>{const p=path.join(root,name),s=lstatSync(p,{bigint:true});return [name,s.mode.toString(),s.size.toString(),s.mtimeNs.toString(),s.isFile()?sha(readFileSync(p)):'DIR'];});
const run=(f,env={})=>spawnSync(bash,[posix(f.classifier)],{encoding:'utf8',env:{...process.env,...env}});

for(const stage of ['P6_SCANNER_REVISION','P6_SCANNER_TRAFFIC','P6_SCHEDULER','P6_EVENTARC']) test(`real fixture classifies ${stage} without mutation`,()=>{
  const f=fixture(stage);try{const before=[snapshot(f.control),snapshot(f.evidence)],r=run(f);assert.equal(r.status,0);assert.equal(r.stderr,'');assert.equal(r.stdout,`P8_V4_EVIDENCE_CLASS|WRAPPER_FAIL_1|FULL_FAIL_1|${f.klass}_0|PARSER_FAIL|CONSISTENT\n`);assert.doesNotMatch(r.stdout,/secret|@/);assert.deepEqual([snapshot(f.control),snapshot(f.evidence)],before);}finally{rmSync(f.root,{recursive:true,force:true});}
});

test('real fixtures fail fixed on mismatch extra partial caps stderr exits and sensitive input',()=>{
  const cases=[
    [f=>writeFileSync(path.join(f.evidence,'diagnostic'),'DIAGNOSTIC_V4_INVALID\n'),'P8_V4_EVIDENCE_MISMATCH\n'],
    [f=>writeFileSync(path.join(f.control,'extra'),'x'),'P8_V4_EVIDENCE_INCOMPLETE\n'],
    [f=>rmSync(path.join(f.evidence,'cleanup')),'P8_V4_EVIDENCE_INCOMPLETE\n'],
    [f=>writeFileSync(path.join(f.evidence,'diagnostic.raw'),'x'.repeat(8193)),'P8_V4_EVIDENCE_CAPPED\n'],
    [f=>writeFileSync(path.join(f.control,'wrapper.stderr'),'secret@example.invalid'),'P8_V4_EVIDENCE_INVALID\n'],
    [f=>writeFileSync(path.join(f.control,'wrapper.exit'),'xyz\n'),'P8_V4_EVIDENCE_INVALID\n'],
    [f=>writeFileSync(path.join(f.control,'wrapper.stdout'),'x'.repeat(65)),'P8_V4_EVIDENCE_CAPPED\n'],
    [f=>writeFileSync(path.join(f.control,'full.stdout'),'x'.repeat(70001)),'P8_V4_EVIDENCE_CAPPED\n'],
    [f=>writeFileSync(path.join(f.control,'diagnostic.stdout'),'x'.repeat(129)),'P8_V4_EVIDENCE_CAPPED\n'],
    [f=>writeFileSync(path.join(f.evidence,'stdout'),'x'.repeat(65537)),'P8_V4_EVIDENCE_CAPPED\n'],
    [f=>writeFileSync(path.join(f.evidence,'stderr'),'x'.repeat(65537)),'P8_V4_EVIDENCE_CAPPED\n'],
  ];
  for(const [mutate,expected] of cases){const f=fixture();try{mutate(f);const r=run(f);assert.equal(r.status,1);assert.equal(r.stderr,'');assert.equal(r.stdout,expected);assert.doesNotMatch(r.stdout,/secret|@|xyz/);}finally{rmSync(f.root,{recursive:true,force:true});}}
});

test('success tuple and parser-malformed result remain exact and fixed',()=>{
  const f=fixture();try{
    const raw=['P8_DIAG_V4 P7_SELF_TEST_PASS','P8_DIAG_V4 SESSION_PASS','P8_DIAG_V4 PROPOSED_SA_ABSENT','P8_DIAG_V4 STAGE_P8_COUNTS','P8_DIAG_V4 STAGE_P7_BINDING','P8_DIAG_V4 STAGE_P6_SCANNER_REVISION','P8_DIAG_V4 STAGE_P6_SCANNER_TRAFFIC','P8_DIAG_V4 STAGE_P6_SCHEDULER','P8_DIAG_V4 STAGE_P6_EVENTARC','P8_DIAG_V4 STAGE_API_CHECKS','P8_DIAG_V4 STAGE_IAM_COUNTS','P8_DIAG_V4 STAGE_MANIFEST','P8_DIAG_V4 SOURCE_SUCCESS','P8_DIAG_V4 CLEANUP_PASS'].join('\n')+'\n';
    writeFileSync(path.join(f.control,'wrapper.stdout'),'P8_INVENTORY_V4_PASS\n');writeFileSync(path.join(f.control,'wrapper.exit'),'0\n');writeFileSync(path.join(f.control,'full.stdout'),'PASS\nGOOD\n');writeFileSync(path.join(f.control,'full.exit'),'0\n');writeFileSync(path.join(f.control,'diagnostic.stdout'),'DIAGNOSTIC_V4_COMPLETE_SUCCESS\n');
    writeFileSync(path.join(f.evidence,'stdout'),'GOOD\n');writeFileSync(path.join(f.evidence,'diagnostic.raw'),raw);writeFileSync(path.join(f.evidence,'diagnostic'),'DIAGNOSTIC_V4_COMPLETE_SUCCESS\n');writeFileSync(path.join(f.evidence,'result'),'P8_INVENTORY_V4_PASS\n');
    const before=[snapshot(f.control),snapshot(f.evidence)],ok=run(f);assert.equal(ok.stdout,'P8_V4_EVIDENCE_CLASS|WRAPPER_PASS_0|FULL_PASS_0|DIAGNOSTIC_V4_COMPLETE_SUCCESS_0|PARSER_PASS|CONSISTENT\n');assert.equal(ok.status,0);assert.deepEqual([snapshot(f.control),snapshot(f.evidence)],before);
    const malformed=run(f,{P8_TEST_PARSER_MALFORM:'1'});assert.equal(malformed.stdout,'P8_V4_EVIDENCE_INVALID\n');assert.equal(malformed.stderr,'');assert.equal(malformed.status,1);
  }finally{rmSync(f.root,{recursive:true,force:true});}
});

test('link evidence and installed-script byte drift fail closed',()=>{
  let f=fixture();try{const target=path.join(f.root,'target');writeFileSync(target,'COMPLETE\n');rmSync(path.join(f.evidence,'stage'));try{symlinkSync(target,path.join(f.evidence,'stage'));}catch{return;}const r=run(f);assert.equal(r.stdout,'P8_V4_EVIDENCE_INCOMPLETE\n');assert.equal(r.stderr,'');}finally{rmSync(f.root,{recursive:true,force:true});}
  f=fixture();try{writeFileSync(path.join(f.root,'source.sh'),readFileSync(path.join(f.root,'source.sh'),'utf8')+'\n');const r=run(f);assert.equal(r.stdout,'P8_V4_EVIDENCE_MISMATCH\n');assert.equal(r.stderr,'');}finally{rmSync(f.root,{recursive:true,force:true});}
});
