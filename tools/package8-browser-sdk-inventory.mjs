// Read source bytes only. Never resolve/import an SDK, run a manager or use network.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
const sha=body=>createHash('sha256').update(body).digest('hex');
export const LOCK_SHA='5466946ebd60ee8966ae6b4c02ef6f053decd53a630eacba8454ed1283f1f8b0';
const repo=fileURLToPath(new URL('../',import.meta.url));
const root=path.join(repo,'tests/security-emulator/node_modules');
const stop=()=>{throw Error('P8_BROWSER_SDK_INVENTORY_DENIED');};
export function containedRelative(base,target){
  const relative=path.relative(base,target);
  if(!relative||path.isAbsolute(relative)||relative==='..'||relative.startsWith('..'+path.sep))stop();
  return relative.split(path.sep).join('/');
}
const native={real:p=>fs.realpathSync(p),stat:p=>fs.lstatSync(p),
  names:p=>fs.readdirSync(p),read:p=>fs.readFileSync(p)};
// Injected filesystem permits dependency-free model faults without creating or
// deleting fixtures. The CLI accepts no caller-controlled filesystem/root.
export function fingerprintTree(base,io=native){
  const rows=[],seen=new Set();let files=0,links=0,bytes=0,nodes=0;
  if(io.stat(base).isSymbolicLink()||!io.stat(base).isDirectory())stop();
  const realBase=io.real(base);
  function visit(entry,depth){
    if(++nodes>30000||depth>64)stop();
    const relative=containedRelative(base,entry),key=relative.toLowerCase();
    if(seen.has(key))stop();seen.add(key);
    const before=io.stat(entry),real=io.real(entry);
    containedRelative(realBase,real);
    if(before.isSymbolicLink()){
      rows.push(['link',relative,containedRelative(realBase,real)]);links++;return;
    }
    if(before.isDirectory()){
      rows.push(['directory',relative]);
      const names=io.names(entry);
      if(!Array.isArray(names)||names.length>30000)stop();
      for(const name of names.sort()){
        if(typeof name!=='string'||!name||name==='.'||name==='..'||/[\\/\0]/.test(name))stop();
        visit(path.join(entry,name),depth+1);
      }
      const after=io.stat(entry);
      if(after.isSymbolicLink()||!after.isDirectory()||after.mtimeMs!==before.mtimeMs||io.real(entry)!==real)stop();
      return;
    }
    if(!before.isFile()||!Number.isSafeInteger(before.size)||before.size<0||before.size>16777216
      ||bytes+before.size>536870912)stop();
    const body=io.read(entry),after=io.stat(entry);
    if(!Buffer.isBuffer(body)||body.length!==before.size||after.isSymbolicLink()||!after.isFile()
      ||after.size!==before.size||after.mtimeMs!==before.mtimeMs||io.real(entry)!==real)stop();
    rows.push(['file',relative,body.length,sha(body)]);files++;bytes+=body.length;
  }
  const before=io.stat(base),names=io.names(base);
  if(!Array.isArray(names)||names.length>30000)stop();
  for(const name of names.sort()){
    if(typeof name!=='string'||!name||name==='.'||name==='..'||/[\\/\0]/.test(name))stop();
    visit(path.join(base,name),0);
  }
  if(io.stat(base).mtimeMs!==before.mtimeMs||io.real(base)!==realBase)stop();
  rows.sort((a,b)=>a[1]<b[1]?-1:a[1]>b[1]?1:0);
  return Object.freeze({files,links,bytes,nodes,sha256:sha(JSON.stringify(rows))});
}
// Full-tree fingerprinting is a source-only API for a future bounded executor.
// Do not run it directly from this CLI: synchronous source reads need an outer
// wall-clock watchdog, especially in a synchronized/placeholder workspace.
export function inspectInstalledBrowserSdk(){
  const tracked=path.join(repo,'tests/security-emulator/pnpm-lock.yaml');
  const installed=path.join(root,'.pnpm/lock.yaml');
  const read=file=>{
    const before=fs.lstatSync(file),real=fs.realpathSync(file);
    containedRelative(fs.realpathSync(repo),real);
    if(!before.isFile()||before.isSymbolicLink()||before.size>262144)stop();
    const body=fs.readFileSync(file),after=fs.lstatSync(file);
    if(body.length!==before.size||after.size!==before.size||after.mtimeMs!==before.mtimeMs||fs.realpathSync(file)!==real)stop();
    return body;
  };
  if(sha(read(tracked))!==LOCK_SHA||sha(read(installed))!==LOCK_SHA)stop();
  for(const [name,version] of [['@firebase/rules-unit-testing','4.0.1'],['firebase','11.10.0']]){
    const file=path.join(root,name,'package.json');containedRelative(fs.realpathSync(root),fs.realpathSync(file));
    const data=JSON.parse(read(file).toString('utf8'));if(data.name!==name||data.version!==version)stop();
  }
  const packages=[];
  for(const name of ['@firebase/rules-unit-testing','firebase']){
    const body=read(path.join(root,name,'package.json'));
    packages.push({name,packageJsonSha256:sha(body)});
  }
  if(sha(read(tracked))!==LOCK_SHA||sha(read(installed))!==LOCK_SHA)stop();
  return {status:'PACKAGE_METADATA_ONLY_NOT_TRUSTED_OR_AUDITED',lockSha256:LOCK_SHA,packages};
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    if(process.argv.length!==3||process.argv[2]!=='--metadata-only')stop();
    console.log(JSON.stringify(inspectInstalledBrowserSdk()));
  }catch{console.log('P8_BROWSER_SDK_INVENTORY_DENIED');process.exitCode=1;}
}
