// Source-only repair of the consumed R04 supervisor. Never starts a process,
// reads runtime output or changes the consumed runner. A future complete plan
// must pin and qualify this candidate before it can be used.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';

export const JOURNEY_TERMINAL_FAILURE_INPUT=Object.freeze({bytes:40949,
  sha256:'df4e6a9d00191d7be8f96fc03c5edb35765f397f6bd002a273de5872b7f153a1'});
const hash=value=>createHash('sha256').update(value).digest('hex');
const oldCapture=`public sealed class P6CappedStream {
 public volatile bool Exceeded;public long Bytes;
 public async Task Copy(Stream input,string path){using(var output=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.Read)){byte[] buffer=new byte[8192];int count;while((count=await input.ReadAsync(buffer,0,buffer.Length))>0){if(Bytes+count>2097152){Exceeded=true;return;}await output.WriteAsync(buffer,0,count);Bytes+=count;}await output.FlushAsync();}}
}`;

// A fixed-size, exact-line detector. No arbitrary output is retained in memory
// or interpolated into the error. This can only request failure containment.
export const JOURNEY_TERMINAL_SIGNAL_SOURCE=`public sealed class P6JourneyTerminalFailureSignal {
 static readonly byte[] Marker=System.Text.Encoding.ASCII.GetBytes("P6_JOURNEY_HOST_FAILED|EVIDENCE_RETAINED\\n");
 int matched;bool rejected;public bool Seen {get;private set;}
 public void Observe(byte[] bytes,int count){
  if(bytes==null||count<0||count>bytes.Length)throw new System.ArgumentException("P6_TERMINAL_SIGNAL_INPUT");
  for(int i=0;i<count;i++){
   byte value=bytes[i];
   if(!rejected){if(value==Marker[matched])matched++;else rejected=true;}
   if(value==10){if(!rejected&&matched==Marker.Length)Seen=true;matched=0;rejected=false;}
  }
 }
}`;
const newCapture=JOURNEY_TERMINAL_SIGNAL_SOURCE+`
public sealed class P6CappedStream {
 public volatile bool Exceeded;public volatile bool TerminalFailure;public long Bytes;
 readonly P6JourneyTerminalFailureSignal signal;
 public P6CappedStream(bool observeFailure=false){if(observeFailure)signal=new P6JourneyTerminalFailureSignal();}
 public async Task Copy(Stream input,string path){using(var output=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.Read)){byte[] buffer=new byte[8192];int count;while((count=await input.ReadAsync(buffer,0,buffer.Length))>0){if(Bytes+count>2097152){Exceeded=true;return;}await output.WriteAsync(buffer,0,count);Bytes+=count;
  if(signal!=null){signal.Observe(buffer,count);if(signal.Seen&&!TerminalFailure){await output.FlushAsync();TerminalFailure=true;}}
 }await output.FlushAsync();}}
}`;

export function buildDocumentJourneyTerminalFailureSource(read=()=>readFileSync(new URL('./package6-document-journey-runtime-local-run-r04.ps1',import.meta.url))){
 const bytes=read();
 if(!Buffer.isBuffer(bytes)||bytes.length!==JOURNEY_TERMINAL_FAILURE_INPUT.bytes||hash(bytes)!==JOURNEY_TERMINAL_FAILURE_INPUT.sha256)throw Error('P6_TERMINAL_SOURCE_PIN');
 const eol=bytes.includes(Buffer.from('\r\n'))?'\r\n':'\n';
 const adapt=value=>value.replaceAll('\n',eol);
 const edits=[
  [adapt(oldCapture),adapt(newCapture)],
  ['$stdout=[P6CappedStream]::new();$stderr=[P6CappedStream]::new()',
   '$stdout=[P6CappedStream]::new();$stderr=[P6CappedStream]::new($true)'],
  ["    if($stdout.Exceeded -or $stderr.Exceeded){throw 'OUTPUT_CAP'}"+eol+'    $jobIds=@($job.Pids())',
   "    if($stdout.Exceeded -or $stderr.Exceeded){throw 'OUTPUT_CAP'}"+eol+"    if($stderr.TerminalFailure){throw 'HOST_TERMINAL_FAILURE'}"+eol+'    $jobIds=@($job.Pids())']
 ];
 let source=bytes.toString('utf8');
 for(const [before,after]of edits){if(source.split(before).length!==2)throw Error('P6_TERMINAL_SOURCE_SHAPE');source=source.replace(before,()=>after);}
 let inverse=source;for(const [before,after]of [...edits].reverse())inverse=inverse.replace(after,()=>before);
 if(!Buffer.from(inverse).equals(bytes))throw Error('P6_TERMINAL_SOURCE_INVERSE');
 return Object.freeze({source,manifest:Object.freeze({inputSha256:JOURNEY_TERMINAL_FAILURE_INPUT.sha256,
  sourceSha256:hash(source),sourceBytes:Buffer.byteLength(source),patches:3,
  failureSignal:'EXACT_HOST_STDERR_LINE_AFTER_CAPTURE_FLUSH',markerBytes:41,boundedMatcherState:true,
  existingOwnedJobShutdownUnchanged:true,existingLimitsUnchanged:true,
  sourceOnly:true,executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,
  missing:Object.freeze(['COMPLETE_SUCCESSOR_PLAN_AND_INPUT_PINS','RUNTIME_TIMING_REPAIR','FRESH_EXACT_EXECUTION_APPROVAL','NATIVE_FAILURE_SIGNAL_QUALIFICATION'])})});
}
