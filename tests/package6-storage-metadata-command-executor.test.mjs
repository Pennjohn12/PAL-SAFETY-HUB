import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {createP6StorageMetadataCommandExecutor as create} from '../tools/package6-storage-metadata-command-executor.mjs';
import {createP6StorageMetadataCommandPort} from '../tools/package6-storage-metadata-command-port.mjs';
import {P6_METADATA_SESSION_COMMANDS as C} from '../tools/package6-storage-metadata-worker-contract.mjs';
import {createP6StorageMetadataSessionEnvironment as environment} from '../tools/package6-storage-metadata-session-environment.mjs';
const spec=(signal,argv=C.account)=>({executable:'/usr/lib/google-cloud-sdk/bin/gcloud',argv,cwd:'/home/jvpanettiere',env:environment(),signal,stdoutBytes:4096,stderrBytes:4096});
function fixture(){const signal=new AbortController(),calls=[],children=[];
  const execute=create({spawn:(...args)=>{calls.push(args);const child=new EventEmitter();child.stdout=new EventEmitter();child.stderr=new EventEmitter();children.push(child);return child;}});
  return {signal,calls,children,execute};
}
function success(child,value='synthetic\n',exitFirst=false){
  if(exitFirst)child.emit('exit',0,null);child.stdout.emit('data',Buffer.from(value));if(!exitFirst)child.emit('exit',0,null);child.emit('close',0,null);
}
const denied=p=>assert.rejects(p,/^Error: P6_METADATA_EXECUTOR_DENIED$/);
test('actual command port binds fixed native options, exact env and all three commands; exit may precede buffered stdout',async()=>{
  const f=fixture(),port=createP6StorageMetadataCommandPort({execute:f.execute,signal:f.signal.signal});assert.equal(f.calls.length,0);
  for(const [i,args]of Object.values(C).entries()){
    const running=port(args);assert.equal(f.calls.length,i+1);const [file,argv,options]=f.calls[i];
    assert.equal(file,'/usr/lib/google-cloud-sdk/bin/gcloud');assert.equal(argv,args);assert.deepEqual(options,{cwd:'/home/jvpanettiere',env:environment(),shell:false,detached:false,windowsHide:true,stdio:['ignore','pipe','pipe'],signal:f.signal.signal});
    success(f.children[i],'synthetic\n',i===1);assert.equal(await running,'synthetic\n');
  }
});
test('wrong executable/order/cwd/env/caps/signal and accessor inputs refuse spawn and remain sticky',async()=>{
  for(const change of [s=>s.executable='/bin/sh',s=>s.argv=[...C.account],s=>s.argv=C.token,s=>s.cwd='/tmp',s=>s.env={...environment()},s=>s.env=Object.assign(Object.create(null),environment(),{PRIVATE:'synthetic'}),s=>s.stdoutBytes=8192,s=>s.stderrBytes=0,s=>s.signal={aborted:false},s=>Object.defineProperty(s,'executable',{get(){throw Error('PRIVATE');}})]){
    const f=fixture(),s=spec(f.signal.signal);change(s);await denied(f.execute(s));await denied(f.execute(spec(f.signal.signal)));assert.equal(f.calls.length,0);
  }
  const f=fixture();f.signal.abort();await denied(f.execute(spec(f.signal.signal)));assert.equal(f.calls.length,0);
});
test('failed exit, any stderr, raw errors, stream errors and malformed UTF8 cannot return stdout or repeat',async()=>{
  for(const kind of ['exit','stderr','child-error','stdout-error','stderr-error','utf8','duplicate-exit']){
    const f=fixture(),p=f.execute(spec(f.signal.signal)),child=f.children[0];let reads=0;
    child.stdout.emit('data',Buffer.from('SYNTHETIC_PRIVATE'));
    if(kind==='stderr')child.stderr.emit('data',Buffer.from('SYNTHETIC_PRIVATE'));
    if(kind==='child-error')child.emit('error',{get message(){reads++;throw 0;}});
    if(kind==='stdout-error')child.stdout.emit('error',Error('PRIVATE'));
    if(kind==='stderr-error')child.stderr.emit('error',Error('PRIVATE'));
    if(kind==='utf8')child.stdout.emit('data',Buffer.from([0xc3,0x28]));
    child.emit('exit',kind==='exit'?1:0,null);if(kind==='duplicate-exit')child.emit('exit',0,null);child.emit('close');
    await denied(p);await denied(f.execute(spec(f.signal.signal,C.project)));assert.equal(f.calls.length,1);assert.equal(reads,0);
  }
});
test('stdout cap enforced per chunk, stderr discarded, no settlement before pipe close',async()=>{
  for(const kind of ['stdout','stderr','noexit']){
    const f=fixture(),p=f.execute(spec(f.signal.signal)),child=f.children[0];let settled=false;p.then(()=>{settled=true;},()=>{settled=true;});
    if(kind==='stdout'){child.stdout.emit('data',Buffer.alloc(4096));child.stdout.emit('data',Buffer.from('x'));}
    if(kind==='stderr')child.stderr.emit('data',Buffer.alloc(5000));
    if(kind!=='noexit')child.emit('exit',0,null);await Promise.resolve();assert.equal(settled,false);child.emit('close');await denied(p);
  }
  const f=fixture(),p=f.execute(spec(f.signal.signal));success(f.children[0],'x'.repeat(4096));assert.equal((await p).stdout.length,4096);
  const empty=fixture(),ep=empty.execute(spec(empty.signal.signal));for(let i=0;i<5000;i++)empty.children[0].stdout.emit('data',Buffer.alloc(0));success(empty.children[0]);assert.equal((await ep).stdout,'synthetic\n');
});
test('abort after launch and concurrent invocation deny both without a second child',async()=>{
  for(const mode of ['abort','concurrent']){const f=fixture(),p=f.execute(spec(f.signal.signal));
    if(mode==='abort')f.signal.abort();else await denied(f.execute(spec(f.signal.signal,C.project)));
    success(f.children[0]);await denied(p);assert.equal(f.calls.length,1);
  }
});
test('spawn and registration failure stay fixed and never claim child closure',async()=>{
  for(const spawn of [()=>{throw Error('PRIVATE');},()=>({on(){throw Error('PRIVATE');}})]){
    const execute=create({spawn}),signal=new AbortController().signal;await denied(execute(spec(signal)));await denied(execute(spec(signal)));
  }
  assert.throws(()=>create({spawn:()=>{},extra:true}),/^Error: P6_METADATA_EXECUTOR_INPUT$/);
});
test('late owned error or duplicate exit poisons pending success and all later dispatch',async()=>{
  for(const kind of ['child','stdout','stderr','exit']){
    const f=fixture(),p=f.execute(spec(f.signal.signal)),child=f.children[0];success(child);
    if(kind==='exit')child.emit('exit',0,null);
    else (kind==='child'?child:child[kind]).emit('error',Error('PRIVATE'));
    await denied(p);await denied(f.execute(spec(f.signal.signal,C.project)));assert.equal(f.calls.length,1);
  }
  const f=fixture(),p=f.execute(spec(f.signal.signal));success(f.children[0]);await p;
  f.children[0].emit('error',Error('PRIVATE'));await denied(f.execute(spec(f.signal.signal,C.project)));assert.equal(f.calls.length,1);
});
test('synchronous close callback followed by registration throw cannot escape as success',async()=>{
  const signal=new AbortController().signal;
  const child=new EventEmitter();child.stdout=new EventEmitter();child.stderr=new EventEmitter();
  const normal=child.on.bind(child);
  child.on=(name,fn)=>{normal(name,fn);if(name==='close'){success(child);throw Error('PRIVATE');}return child;};
  const execute=create({spawn:()=>child});await denied(execute(spec(signal)));
});
