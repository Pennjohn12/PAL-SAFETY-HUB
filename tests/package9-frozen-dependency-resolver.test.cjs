'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {resolveFrozenPackage}=require('../tools/package9-frozen-dependency-resolver.cjs');
function fixture(version='12.7.0'){
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'pal-p9-deps-')),deps=path.join(root,'deps'),pkg=path.join(deps,'node_modules','firebase-admin');
  fs.mkdirSync(pkg,{recursive:true});fs.writeFileSync(path.join(pkg,'package.json'),JSON.stringify({name:'firebase-admin',version,main:'index.cjs'}));fs.writeFileSync(path.join(pkg,'index.cjs'),'module.exports=Object.freeze({fixture:true});\n');
  return {root,deps,entry:path.join(pkg,'index.cjs')};
}
test('resolver returns only the contained exact-version package entry',t=>{const f=fixture();t.after(()=>fs.rmSync(f.root,{recursive:true,force:true}));assert.equal(resolveFrozenPackage(f.deps,'firebase-admin'),fs.realpathSync(f.entry));});
test('resolver denies wrong version unsupported package and malformed roots with one fixed error',t=>{const wrong=fixture('12.7.1');t.after(()=>fs.rmSync(wrong.root,{recursive:true,force:true}));for(const invoke of [()=>resolveFrozenPackage(wrong.deps,'firebase-admin'),()=>resolveFrozenPackage(wrong.deps,'secret-package'),()=>resolveFrozenPackage('relative','firebase-admin'),()=>resolveFrozenPackage(null,'firebase-admin')])assert.throws(invoke,error=>error?.message==='FROZEN_DEPENDENCY_INVALID'&&!/secret|relative/i.test(error.message));});
test('resolver denies a package entry escaping the dependency workspace',t=>{const f=fixture(),outside=fs.mkdtempSync(path.join(os.tmpdir(),'pal-p9-outside-')),outsideEntry=path.join(outside,'entry.cjs'),pkg=path.dirname(f.entry);t.after(()=>{fs.rmSync(f.root,{recursive:true,force:true});fs.rmSync(outside,{recursive:true,force:true});});fs.writeFileSync(outsideEntry,'module.exports={};\n');fs.writeFileSync(path.join(pkg,'package.json'),JSON.stringify({name:'firebase-admin',version:'12.7.0',main:path.relative(pkg,outsideEntry).replaceAll('\\','/')}));assert.throws(()=>resolveFrozenPackage(f.deps,'firebase-admin'),error=>error?.message==='FROZEN_DEPENDENCY_INVALID');});
