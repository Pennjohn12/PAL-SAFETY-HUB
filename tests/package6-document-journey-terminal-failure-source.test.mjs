import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {buildDocumentJourneyTerminalFailureSource} from '../tools/package6-document-journey-terminal-failure-source.mjs';

test('failure-only supervisor repair preserves exact shutdown, caps, ownership and consumed source',()=>{
 const before=fs.readFileSync(new URL('../tools/package6-document-journey-runtime-local-run-r04.ps1',import.meta.url));
 const built=buildDocumentJourneyTerminalFailureSource(),prior=before.toString('utf8');
 assert.equal(built.source.slice(built.source.indexOf("  $stage='SHUTDOWN_PROOF'")),prior.slice(prior.indexOf("  $stage='SHUTDOWN_PROOF'")));
 assert.equal(built.source.slice(0,built.source.indexOf('public sealed class P6JourneyTerminalFailureSignal')),prior.slice(0,prior.indexOf('public sealed class P6CappedStream')));
 assert.ok(built.source.includes("if($clock.ElapsedMilliseconds -ge 217000){throw 'SUPERVISOR_TIMEOUT'}"));
 assert.ok(built.source.includes('if(Bytes+count>2097152){Exceeded=true;return;}'));
 assert.ok(built.source.includes('await output.FlushAsync();TerminalFailure=true;'));
 assert.equal(built.manifest.patches,3);assert.equal(built.manifest.executionReady,false);
 assert.equal(built.manifest.nativeQualified,false);assert.equal(built.manifest.ownershipCredit,false);
 assert.equal(built.manifest.cleanupReady,false);
 assert.equal(fs.readFileSync(new URL('../tools/package6-document-journey-runtime-local-run-r04.ps1',import.meta.url)).equals(before),true);
 assert.throws(()=>buildDocumentJourneyTerminalFailureSource(()=>Buffer.concat([before,Buffer.from('\n')])),/PIN/);
});

test('actual C# detector accepts only complete exact failure lines across arbitrary read boundaries',()=>{
 const powershell='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
 assert.equal(createHash('sha256').update(fs.readFileSync(powershell)).digest('hex'),'2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233');
 const candidate=buildDocumentJourneyTerminalFailureSource().source;
 const start=candidate.indexOf('public sealed class P6JourneyTerminalFailureSignal');
 const end=candidate.indexOf("\n'@",start);
 assert.ok(start>0&&end>start);
 let captured=candidate.slice(start,end);
 const filePort='new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.Read)';
 assert.equal(captured.split(filePort).length,2);
 captured=captured.replace(filePort,'P6TerminalTestOutput.Create(path)');
 const script=`$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
using System.IO;
using System.Threading.Tasks;
${captured}
public static class P6TerminalTestOutput {
 public static MemoryStream Last;
 public static Stream Create(string path){Last=new MemoryStream();return Last;}
}
'@
$marker=[Text.Encoding]::ASCII.GetBytes("P6_JOURNEY_HOST_FAILED|EVIDENCE_RETAINED\x60n")
for($split=0;$split -le $marker.Length;$split++){
 $signal=[P6JourneyTerminalFailureSignal]::new()
 $a=[byte[]]::new($split);[Array]::Copy($marker,0,$a,0,$a.Length);$signal.Observe($a,$a.Length)
 if($signal.Seen -ne ($split -eq $marker.Length)){throw 'EARLY_SIGNAL'}
 $b=[byte[]]::new($marker.Length-$split);[Array]::Copy($marker,$split,$b,0,$b.Length);$signal.Observe($b,$b.Length)
 if(-not $signal.Seen){throw 'SPLIT_SIGNAL'}
}
foreach($text in @('P6_JOURNEY_HOST_PASS|SYNTHETIC_ONLY|NO_CLEANUP',('x'+[Text.Encoding]::ASCII.GetString($marker)),([Text.Encoding]::ASCII.GetString($marker).TrimEnd()+ 'x'),([Text.Encoding]::ASCII.GetString($marker).Replace('FAILED','failed')),([Text.Encoding]::ASCII.GetString($marker).Replace("\x60n","\x60r\x60n")))){
 $signal=[P6JourneyTerminalFailureSignal]::new();$b=[Text.Encoding]::ASCII.GetBytes($text);$signal.Observe($b,$b.Length)
 if($signal.Seen){throw 'FALSE_SIGNAL'}
}
$signal=[P6JourneyTerminalFailureSignal]::new();$b=[Text.Encoding]::ASCII.GetBytes(('x'*100000)+"\x60n");$signal.Observe($b,$b.Length)
if($signal.Seen){throw 'LONG_LINE'}
foreach($value in $marker){$signal.Observe([byte[]]@($value),1)}
if(-not $signal.Seen){throw 'BYTEWISE'}
$signal.Observe([byte[]]@(1,2,3,10),4);if(-not $signal.Seen){throw 'NOT_STICKY'}
$signal=[P6JourneyTerminalFailureSignal]::new();$signal.Observe($marker,$marker.Length-1);if($signal.Seen){throw 'INCOMPLETE'}
$signal=[P6JourneyTerminalFailureSignal]::new();$signal.Observe([byte[]]@(88),0);if($signal.Seen){throw 'COUNT'}
$denied=0;try{$signal.Observe($null,1)}catch{$denied++};try{$signal.Observe([byte[]]@(1),2)}catch{$denied++};try{$signal.Observe([byte[]]@(1),-1)}catch{$denied++}
if($denied -ne 3){throw 'INVALID_INPUT'}
$capture=[P6CappedStream]::new($true);$source=[IO.MemoryStream]::new($marker)
try{$null=$capture.Copy($source,'memory:stderr').GetAwaiter().GetResult()}finally{$source.Dispose()}
if(-not $capture.TerminalFailure -or $capture.Exceeded -or $capture.Bytes -ne $marker.Length){throw 'CAPTURE_SIGNAL'}
if([Convert]::ToBase64String([P6TerminalTestOutput]::Last.ToArray()) -cne [Convert]::ToBase64String($marker)){throw 'CAPTURE_EVIDENCE'}
$capture=[P6CappedStream]::new();$source=[IO.MemoryStream]::new($marker)
try{$null=$capture.Copy($source,'memory:stdout').GetAwaiter().GetResult()}finally{$source.Dispose()}
if($capture.TerminalFailure){throw 'STDOUT_SIGNAL'}
$large=[byte[]]::new(2097153);[Array]::Copy($marker,0,$large,2097153-$marker.Length,$marker.Length)
$capture=[P6CappedStream]::new($true);$source=[IO.MemoryStream]::new($large)
try{$null=$capture.Copy($source,'memory:capped').GetAwaiter().GetResult()}finally{$source.Dispose()}
if(-not $capture.Exceeded -or $capture.TerminalFailure -or $capture.Bytes -ne 2097152){throw 'CAPTURE_CAP'}
Write-Output 'P6_TERMINAL_SIGNAL_MODEL_PASS'
`;
 const output=execFileSync(powershell,['-NoProfile','-NonInteractive','-Command',script],{encoding:'utf8',timeout:30000,maxBuffer:65536,windowsHide:true});
 assert.equal(output.trim(),'P6_TERMINAL_SIGNAL_MODEL_PASS');
});
