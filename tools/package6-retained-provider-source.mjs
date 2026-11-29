// Source inventory only: no SDK resolution/evaluation, credentials, network,
// package manager, copies or writes. This is not a fresh dependency audit and
// not proof of the actual loaded/deferred resource graph or filesystem ACLs.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
export const RETAINED_PROVIDER_ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules';
const CAPS=Object.freeze({entries:100000,directories:16000,files:16000,links:16000,fileBytes:4194304,totalBytes:134217728,manifestBytes:4194304});
const EXTENSIONS=Object.freeze(['.js','.cjs','.mjs','.json','.proto']);
const EXCLUDED_DIRECTORIES=Object.freeze(['test','tests','__tests__','fixture','fixtures','__fixtures__','example','examples','docs','.git','.github']);
const FORBIDDEN_DIRECTORIES=new Set(['.cache','.npm','.npm-cache','.pnpm-store']);
const SECRET_JSON=/(?:credential|service[-_.]?account|secret|token|private[-_.]?key)/i;
const fail=()=>{throw Error('P6_RETAINED_PROVIDER_SOURCE_DENIED');};
const hash=value=>createHash('sha256').update(value).digest('hex');
const canon=value=>process.platform==='win32'?value.toLowerCase():value;
const stable=value=>JSON.stringify(value);
function sameStat(a,b){return a.size===b.size&&a.mtimeMs===b.mtimeMs&&a.ctimeMs===b.ctimeMs&&a.dev===b.dev&&a.ino===b.ino;}
export function buildRetainedProviderSourceManifest(io=fs,onProgress){
  if(onProgress!==undefined&&typeof onProgress!=='function')return fail();
  // io injection is for dependency-free in-memory tests, never a path override.
  const root=path.resolve(RETAINED_PROVIDER_ROOT),realRoot=io.realpathSync(root);
  if(canon(root)!==canon(realRoot)||!io.lstatSync(root).isDirectory()||io.lstatSync(root).isSymbolicLink())return fail();
  const files=new Map(),links=[],seenDirectories=new Set();let entries=0,totalBytes=0,skippedFiles=0,skippedDirectories=0;
  const progress=()=>{if(onProgress)onProgress(Object.freeze({entries,directories:seenDirectories.size,files:files.size,links:links.length,sourceBytes:totalBytes}));};
  progress();
  function relative(file){const value=path.relative(realRoot,file);if(!value||value==='..'||value.startsWith('..'+path.sep)||path.isAbsolute(value))return fail();return value.split(path.sep).join('/');}
  function visit(file){
    if(++entries>CAPS.entries)return fail();if(entries%1000===0)progress();
    const before=io.lstatSync(file),real=io.realpathSync(file),name=relative(real),logical=relative(file);
    if(before.isSymbolicLink()){if(links.length>=CAPS.links)return fail();links.push({path:logical,target:name});}
    const stat=io.lstatSync(real);if(stat.isSymbolicLink())return fail();
    if(stat.isDirectory()){
      // An unexpected tool/cache root is not installed provider source. Refuse
      // the snapshot before opening anything beneath it; do not certify it.
      if(FORBIDDEN_DIRECTORIES.has(path.basename(file).toLowerCase())||FORBIDDEN_DIRECTORIES.has(path.basename(real).toLowerCase()))return fail();
      if(EXCLUDED_DIRECTORIES.includes(path.basename(file).toLowerCase())){skippedDirectories++;return;}
      const key=canon(real);if(seenDirectories.has(key))return;seenDirectories.add(key);if(seenDirectories.size>CAPS.directories)return fail();
      const children=io.readdirSync(real).sort();for(const child of children){if(typeof child!=='string'||!child||/[\\/\x00-\x1f]/.test(child)||child==='.'||child==='..')return fail();visit(path.join(real,child));}
    }else if(stat.isFile()){
      const extension=path.extname(real).toLowerCase();if(!EXTENSIONS.includes(extension)||(extension==='.json'&&SECRET_JSON.test(path.basename(real)))){skippedFiles++;return;}
      if(files.has(canon(real)))return;if(files.size>=CAPS.files||!Number.isSafeInteger(stat.size)||stat.size<0||stat.size>CAPS.fileBytes||totalBytes+stat.size>CAPS.totalBytes)return fail();
      const bytes=io.readFileSync(real),after=io.lstatSync(real);
      if(!Buffer.isBuffer(bytes)||bytes.length!==stat.size||!after.isFile()||after.isSymbolicLink()||!sameStat(stat,after)||canon(io.realpathSync(file))!==canon(real)||canon(io.realpathSync(real))!==canon(real))return fail();
      totalBytes+=bytes.length;files.set(canon(real),{path:name,bytes:bytes.length,sha256:hash(bytes)});
    }else return fail();
    if(canon(io.realpathSync(file))!==canon(real)||!sameStat(before,io.lstatSync(file)))return fail();
  }
  for(const name of io.readdirSync(realRoot).sort()){if(typeof name!=='string'||!name||/[\\/\x00-\x1f]/.test(name)||name==='.'||name==='..')return fail();visit(path.join(realRoot,name));}
  if(canon(io.realpathSync(root))!==canon(realRoot))return fail();
  const manifest={format:'PAL_P6_RETAINED_PROVIDER_SOURCE_V1',root:RETAINED_PROVIDER_ROOT,
    coverage:{sourceExtensions:EXTENSIONS,excludedDirectories:EXCLUDED_DIRECTORIES,excludedSecretJsonNames:true,
      loadedGraph:false,deferredResourceGraph:false,freshAudit:false,aclOwnershipVerified:false},caps:CAPS,
    totals:{entries,directories:seenDirectories.size,files:files.size,links:links.length,sourceBytes:totalBytes,skippedFiles,skippedDirectories},
    files:[...files.values()].sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0),links:links.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0)};
  const encoded=stable(manifest);if(Buffer.byteLength(encoded)>CAPS.manifestBytes)return fail();
  progress();return Object.freeze({...manifest,manifestSha256:hash(encoded)});
}
export function verifyRetainedProviderSourceManifest(expected,io=fs){
  const actual=buildRetainedProviderSourceManifest(io);if(stable(expected)!==stable(actual))return fail();return actual;
}
