import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {buildDocumentIntakeSupervisorSource} from '../tools/package6-document-intake-runtime-supervisor-source.mjs';
test('prepared supervisor derives from exact retained kernel implementation without changing historical runner',()=>{
  const old=fs.readFileSync(new URL('../tools/package6-client-server-rules-local-run-r09.ps1',import.meta.url));
  const result=buildDocumentIntakeSupervisorSource(()=>old),source=result.source;
  assert.equal(fs.readFileSync(new URL('../tools/package6-document-intake-runtime-local-run-r01.ps1',import.meta.url),'utf8'),source);
  const raw=old.toString('utf8').replaceAll('\r\n','\n');
  const kernel=s=>s.slice(s.indexOf('public sealed class P6OwnedProcessIdentity'),s.indexOf("\n'@",s.indexOf('public sealed class P6OwnedProcessIdentity')));
  const oldValidate=' internal bool Validate(IntPtr job){bool member;return Handle!=null&&!Handle.IsInvalid&&IsProcessInJob(Handle,job,out member)&&member;}';
  const newValidate=' internal bool Validate(IntPtr job){bool member;long created,exited,kernel,user;return Handle!=null&&!Handle.IsInvalid&&IsProcessInJob(Handle,job,out member)&&member&&GetProcessTimes(Handle,out created,out exited,out kernel,out user)&&created==CreationFileTimeUtc&&exited==0;}';
  assert.ok(kernel(raw).length>6000);assert.equal(kernel(source),kernel(raw).replace(oldValidate,newValidate));
  const paths=s=>s.slice(s.indexOf('function Get-P6PathMetadata'),s.indexOf('function Assert-P6KernelImageIdentity'));
  assert.equal(paths(source),paths(raw));
  assert.equal(result.manifest.executionReady,false);assert.equal(result.manifest.cleanupReady,false);
  assert.throws(()=>buildDocumentIntakeSupervisorSource(()=>Buffer.concat([old,Buffer.from('\n')])));
});
test('fresh Job membership and live client admission precede the one CLIENT release',()=>{
  const {source}=buildDocumentIntakeSupervisorSource();
  const gate=source.slice(source.indexOf('    if($listenersApproved -and -not $clientApproved'),source.indexOf('    if($clientApproved -and -not $listenersRechecked'));
  const snapshot=gate.indexOf('$ownedIds=@($job.Pids())'),unseen=gate.indexOf('$seen.Contains([int]$_)'),live=gate.indexOf("throw 'CLIENT_NOT_LIVE_IN_JOB'"),release=gate.indexOf('$process.StandardInput.Write("CLIENT');
  assert.ok(snapshot>=0&&unseen>snapshot&&live>unseen&&release>live);
  assert.ok(gate.includes('$job.StillOwns($clients[0].Identity)'));
});
