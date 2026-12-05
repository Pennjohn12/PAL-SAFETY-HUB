import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import {fingerprintTree,containedRelative} from '../tools/package8-browser-sdk-inventory.mjs';
const base=path.resolve('synthetic-browser-tree');
function model(extra={}){
  const rows=new Map([['',{kind:'directory',names:['pkg','alias'],mtimeMs:1}],
    ['pkg',{kind:'directory',names:['package.json'],mtimeMs:1}],
    ['pkg/package.json',{kind:'file',body:Buffer.from('{"synthetic":true}'),mtimeMs:1}],
    ['alias',{kind:'link',target:'pkg',mtimeMs:1}]]);
  for(const [key,value] of Object.entries(extra))rows.set(key,value);
  const key=p=>path.relative(base,p).split(path.sep).join('/');
  const io={
    stat:p=>{const r=rows.get(key(p));if(!r)throw Error('private synthetic path');return {size:r.size??r.body?.length,
      mtimeMs:r.mtimeMs,isSymbolicLink:()=>r.kind==='link',isDirectory:()=>r.kind==='directory',isFile:()=>r.kind==='file'};},
    real:p=>{const r=rows.get(key(p));return r?.target?path.resolve(base,r.target):p;},
    names:p=>[...rows.get(key(p)).names],read:p=>rows.get(key(p)).body
  };return {io,rows};
}
test('read-only tree fingerprint is deterministic, includes contained links and changes with source bytes',()=>{
  const m=model(),first=fingerprintTree(base,m.io);
  assert.deepEqual(first,fingerprintTree(base,m.io));assert.equal(first.files,1);assert.equal(first.links,1);
  m.rows.get('pkg/package.json').body=Buffer.from('{"changed":true}');
  assert.notEqual(first.sha256,fingerprintTree(base,m.io).sha256);
  assert.equal(Object.isFrozen(first),true);
});
test('outside links, traversal names, case collisions, wrong types and oversize bytes deny without source execution',()=>{
  const cases=[{'alias':{kind:'link',target:'../foreign'}},
    {'':{kind:'directory',names:['../foreign'],mtimeMs:1}},
    {'':{kind:'directory',names:['pkg','PKG'],mtimeMs:1}},
    {'pkg/package.json':{kind:'special',mtimeMs:1}},
    {'pkg/package.json':{kind:'file',size:16777217,body:Buffer.alloc(0),mtimeMs:1}}];
  for(const change of cases)assert.throws(()=>fingerprintTree(base,model(change).io));
  for(const target of [base,path.resolve(base,'../outside')])assert.throws(()=>containedRelative(base,target),/INVENTORY_DENIED/);
});
test('file or directory mutation during inspection denies instead of recording a stable snapshot',()=>{
  const m=model(),read=m.io.read;m.io.read=p=>{const body=read(p);m.rows.get('pkg/package.json').mtimeMs++;return body;};
  assert.throws(()=>fingerprintTree(base,m.io),/INVENTORY_DENIED/);
  const d=model(),names=d.io.names;d.io.names=p=>{const values=names(p);d.rows.get('').mtimeMs++;return values;};
  assert.throws(()=>fingerprintTree(base,d.io),/INVENTORY_DENIED/);
});
test('inventory source is builtins-only and has no manager, SDK execution, network or mutation surface',()=>{
  const text=fs.readFileSync(new URL('../tools/package8-browser-sdk-inventory.mjs',import.meta.url),'utf8');
  for(const [,name] of text.matchAll(/from '([^']+)'/g))assert.match(name,/^node:/);
  assert.doesNotMatch(text,/require\(|import\(|fetch\(|https?\.|child_process|writeFile|unlink|rmSync|mkdir|require\.resolve/);
  assert.match(text,/PACKAGE_METADATA_ONLY_NOT_TRUSTED_OR_AUDITED/);
  assert.match(text,/process\.argv\[2\]!=='.*metadata-only'/);
  assert.doesNotMatch(text.slice(text.indexOf('export function inspectInstalledBrowserSdk')),/fingerprintTree\(root/);
  assert.match(text,/before\.size>262144/);
});
