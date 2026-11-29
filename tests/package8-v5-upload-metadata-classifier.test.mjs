import test from 'node:test';
import assert from 'node:assert/strict';
import {chmodSync,mkdtempSync,readFileSync,rmSync,writeFileSync,mkdirSync,symlinkSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {tmpdir} from 'node:os';

const source=readFileSync(new URL('../tools/package8-v5-upload-metadata-classifier.sh',import.meta.url),'utf8');
const bash='C:/Program Files/Git/bin/bash.exe';
const posix=p=>p.replaceAll('\\','/');
const sha=s=>createHash('sha256').update(s).digest('hex');
function fixture(target,content='#!/usr/bin/env bash\nexit 0\n',edit=s=>s){
  const root=mkdtempSync(join(tmpdir(),'p8-meta-script-'));const script=join(root,'check.sh');
  const portable=source.replace(/^TARGET=.*$/m,`TARGET='${posix(target)}'`).replace(/^EXPECTED_SIZE=.*$/m,`EXPECTED_SIZE='${Buffer.byteLength(content)}'`).replace(/^EXPECTED_SHA=.*$/m,`EXPECTED_SHA='${sha(content)}'`).replace(/^resolved=.*$/m,'resolved="$TARGET"').replace(/^owner=.*$/m,"owner='1'").replace(/^current=.*$/m,"current='1'").replace(/^mode=.*$/m,"mode='644'");
  const rendered=edit(portable);
  writeFileSync(script,rendered);return{root,script,content};
}
const run=(f,args=[])=>spawnSync(bash,[posix(f.script),...args],{encoding:'utf8'});
function exact(r,line,status){assert.equal(r.status,status,`stdout=${r.stdout}`);assert.equal(r.stderr,'');assert.equal(r.stdout,line+'\n');assert.equal(r.stdout.trim().split(/\r?\n/).length,1);}

test('pins only one upload and contains no mutation or external surface',()=>{
  assert.match(source,/^TARGET='\/home\/jvpanettiere\/pal-p8-v5-preserved-evidence-classifier-29f60aa-upload\.sh'$/m);
  assert.match(source,/EXPECTED_SIZE='10218'/);assert.match(source,/EXPECTED_SHA='1f8e513b19af8a35ea846cfd98379989d6f8b594522f5dd301971cad45b07e5c'/);
  assert.doesNotMatch(source,/\.pal-p8-|orchestrat|wrapper|readback|gcloud|firebase|curl|wget|\b(?:rm|mv|cp|chmod|chown|touch|ln|mkdir|install)\b/);
});

test('real Git Bash absent arguments exact and mismatch results are fixed',()=>{
  const targetRoot=mkdtempSync(join(tmpdir(),'p8-meta-target-'));const target=join(targetRoot,'target.sh');const f=fixture(target);
  try{exact(run(f),'P8_V5_UPLOAD_ABSENT',0);exact(run(f,['secret@example.invalid']),'P8_V5_UPLOAD_CHECK_FAILED',1);writeFileSync(target,f.content);chmodSync(target,0o644);exact(run(f),'P8_V5_UPLOAD_EXACT|P8_V5_UPLOAD_POSTCHECK_UNCHANGED',0);writeFileSync(target,f.content+'x');exact(run(f),'P8_V5_UPLOAD_MISMATCH|P8_V5_UPLOAD_POSTCHECK_UNCHANGED',1);}finally{rmSync(f.root,{recursive:true,force:true});rmSync(targetRoot,{recursive:true,force:true});}
});

test('real Git Bash unsafe types modes and links emit one fixed line',()=>{
  const targetRoot=mkdtempSync(join(tmpdir(),'p8-meta-unsafe-'));const target=join(targetRoot,'target.sh');const f=fixture(target);
  try{mkdirSync(target);exact(run(f),'P8_V5_UPLOAD_UNSAFE',1);rmSync(target,{recursive:true});writeFileSync(target,f.content);let bad=fixture(target,f.content,s=>s.replace("mode='644'","mode='777'"));try{exact(run(bad),'P8_V5_UPLOAD_UNSAFE',1);}finally{rmSync(bad.root,{recursive:true,force:true});}rmSync(target);try{symlinkSync(join(targetRoot,'missing'),target);exact(run(f),'P8_V5_UPLOAD_UNSAFE',1);}catch{}}finally{rmSync(f.root,{recursive:true,force:true});rmSync(targetRoot,{recursive:true,force:true});}
});

test('real Git Bash processor failure and snapshot drift are check failed',()=>{
  const targetRoot=mkdtempSync(join(tmpdir(),'p8-meta-fail-'));const target=join(targetRoot,'target.sh');const content='#!/usr/bin/env bash\nexit 0\n';writeFileSync(target,content);chmodSync(target,0o644);
  let f=fixture(target,content,s=>s.replace('size="$(/usr/bin/stat -c %s -- "$TARGET")"','size="$(/usr/bin/false)"'));
  try{exact(run(f),'P8_V5_UPLOAD_CHECK_FAILED',1);}finally{rmSync(f.root,{recursive:true,force:true});}
  f=fixture(target,content,s=>s.replace('after="$(/usr/bin/stat',`printf x >> "$TARGET"\nafter="$(/usr/bin/stat`));
  try{exact(run(f),'P8_V5_UPLOAD_CHECK_FAILED',1);}finally{rmSync(f.root,{recursive:true,force:true});rmSync(targetRoot,{recursive:true,force:true});}
});
