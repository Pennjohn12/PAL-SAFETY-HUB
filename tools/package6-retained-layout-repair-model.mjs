// Injected model only. Importing this file never reads, creates or restores files.
import path from 'node:path';
import {createHash} from 'node:crypto';
export const digest=b=>createHash('sha256').update(b).digest('hex');
const stop=code=>{throw Object.assign(Error('P6_LAYOUT_REPAIR_DENIED'),{code});};
const canon=p=>path.resolve(p).toLowerCase();
export function repairPath(root,name){
  if(typeof name!=='string'||!name||/[\\:\x00-\x1f]/.test(name)||name.split('/').some(s=>!s||s==='.'||s==='..'))stop('PATH');
  const p=path.resolve(root,name);if(!canon(p).startsWith(canon(root)+path.sep))stop('PATH');return p;
}
export function validateRepairManifest(manifest,policy){
  const {manifestSha256,...body}=manifest;
  if(manifestSha256!==policy.pin||digest(JSON.stringify(body))!==policy.pin||manifest.root!==policy.root||
    manifest.files.length!==policy.files||manifest.links.length!==policy.links)stop('MANIFEST');
  const names=new Set(),empty=new Set(policy.empty);
  if(empty.size!==policy.empty.length)stop('MANIFEST');
  for(const row of manifest.files){
    const p=repairPath(policy.root,row.path),n=canon(p);if(names.has(n)||!Number.isSafeInteger(row.bytes)||row.bytes<0||row.bytes>4194304||!/^[a-f0-9]{64}$/.test(row.sha256))stop('MANIFEST');names.add(n);
    if(empty.has(row.path)){if(row.bytes!==0||row.sha256!==digest(Buffer.alloc(0)))stop('MANIFEST');empty.delete(row.path);}
  }
  if(empty.size)stop('MANIFEST');
  for(const row of manifest.links){const n=canon(repairPath(policy.root,row.path));repairPath(policy.root,row.target);if(names.has(n))stop('MANIFEST');names.add(n);}
  // Snapshot instead of retaining caller-mutable policy/manifest references.
  return Object.freeze({root:policy.root,pin:policy.pin,empty:Object.freeze([...policy.empty]),
    files:Object.freeze(manifest.files.map(r=>Object.freeze({...r}))),links:Object.freeze(manifest.links.map(r=>Object.freeze({...r})))});
}
export function createLayoutRepairController({plan,io,record,hash=digest,checkBudget=()=>{}}){
  let state='NEW',failed=false;
  const tick=()=>{if(failed)stop('STICKY');checkBudget();};
  const directory=p=>{tick();const s=io.lstatSync(p);if(!s.isDirectory()||s.isSymbolicLink()||canon(io.realpathSync(p))!==canon(p))stop('DIRECTORY');tick();};
  const absent=p=>{tick();try{io.lstatSync(p);}catch(e){if(e?.code==='ENOENT'){tick();return;}stop('ABSENCE');}stop('PRESENT');};
  const file=row=>{tick();const p=repairPath(plan.root,row.path),s=io.lstatSync(p);if(!s.isFile()||s.isSymbolicLink()||s.size!==row.bytes||canon(io.realpathSync(p))!==canon(p))stop('FILE_SHAPE');
    const bytes=io.readFileSync(p),a=io.lstatSync(p);if(!Buffer.isBuffer(bytes)||bytes.length!==row.bytes||hash(bytes)!==row.sha256||s.ino!==a.ino||s.size!==a.size||s.mtimeMs!==a.mtimeMs||s.ctimeMs!==a.ctimeMs)stop('FILE_CONTENT');tick();};
  const run=fn=>{if(failed)stop('STICKY');try{return fn();}catch(e){failed=true;throw e;}};
  return Object.freeze({
    preflight(){return run(()=>{if(state!=='NEW')stop('STATE');state='CHECKING';directory(plan.root);
      for(const row of plan.files){if(plan.empty.includes(row.path)){absent(repairPath(plan.root,row.path));directory(path.dirname(repairPath(plan.root,row.path)));}else file(row);}
      for(const row of plan.links){absent(repairPath(plan.root,row.path));directory(repairPath(plan.root,row.target));directory(path.dirname(repairPath(plan.root,row.path)));}
      tick();state='READY';return Object.freeze({files:plan.files.length-plan.empty.length,empty:plan.empty.length,links:plan.links.length});});},
    restore(){return run(()=>{if(state!=='READY')stop('STATE');state='WRITING';record({kind:'PLAN',files:plan.empty.length,links:plan.links.length});
      for(const [index,name]of plan.empty.entries()){
        record({kind:'INTENT_FILE',index});directory(plan.root);const p=repairPath(plan.root,name);directory(path.dirname(p));absent(p);
        // Exclusive zero-byte creation is the sole file-content write allowed.
        io.createEmptyExclusive(p);file(plan.files.find(r=>r.path===name));record({kind:'OBSERVED_FILE',index});
      }
      for(const [index,row]of plan.links.entries()){
        record({kind:'INTENT_LINK',index});directory(plan.root);const p=repairPath(plan.root,row.path),target=repairPath(plan.root,row.target);
        directory(path.dirname(p));directory(target);absent(p);io.createJunction(target,p);
        const s=io.lstatSync(p);if(!s.isSymbolicLink()||canon(io.realpathSync(p))!==canon(target))stop('LINK_READBACK');record({kind:'OBSERVED_LINK',index});
      }
      tick();state='RESTORED';return Object.freeze({empty:plan.empty.length,links:plan.links.length});});},
    postflight(){return run(()=>{if(state!=='RESTORED')stop('STATE');state='VERIFYING';directory(plan.root);for(const row of plan.files)file(row);
      for(const row of plan.links){tick();const p=repairPath(plan.root,row.path);if(!io.lstatSync(p).isSymbolicLink()||canon(io.realpathSync(p))!==canon(repairPath(plan.root,row.target)))stop('LINK_READBACK');}
      tick();state='VERIFIED';return true;});},
    state:()=>state
  });
}
