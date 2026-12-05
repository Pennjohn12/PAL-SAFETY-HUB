// In-memory local-source closure ONLY. This legacy entry initializes services;
// DO NOT execute/import it or treat this artifact as a disabled SDK profile.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {buildLegacyIncidentCandidates,INPUTS,sha} from './package8-legacy-incident-candidate.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
export const LEGACY_SOURCE_PINS=Object.freeze({...INPUTS,
  'tools/package8-legacy-incident-candidate.mjs':'dfa92a372633b0defda842cb58e4a32ac1881fd2bb3f2763735f16c9dcc9ee4a',
  'functions/package.json':'b53544701108e868a1cee485da79b81991510911d39d4d2aa951ffb4a77b11b8',
  'functions/pnpm-lock.yaml':'8ef3e71b1fbe72e3abb1e6ff464d09541c395e701caa06991dcc5c9fa7eeb142',
  'functions/firebase-admin-compat.js':'9fe697a6df2dcc3c8ea9a197bf28c3d0db3800b734a1b489759cb81eb6d65b3e',
  'functions/approved-safety-guidance.js':'93b55a9ed723aa65a496aba998f603e43203d00565fd64dee1ee3aca63eaa636',
  'functions/sms-send-outcome-policy.js':'ba69c70c092dbbf7d69acb0d78a1d0157368c12a0ec602fcfac015eccffaaead',
  'functions/public-capability-policy.js':'8e880e27a170d9468664312da68e6de37a35e31996b7c3d5ec1ade517ee7035a',
  'functions/sms-trusted-preparation-policy.js':'05b40fc3cae593e663658528293bc4e585da49bccfcc3767ad949656788a9461',
  'functions/sms-delivery-callback-policy.js':'e477d02e476b35ec8f2cf077996e19a5117f4afe3512250c1c881070de5f6b50'
});
const EXTERNAL=new Set(['firebase-admin','firebase-admin/firestore','firebase-admin/auth','firebase-admin/storage',
  'firebase-functions/v2/https','firebase-functions/v2/scheduler','firebase-functions/params','resend','twilio','qrcode','crypto','node:crypto']);
const fail=()=>{throw Error('LEGACY_SOURCE_CLOSURE_DENIED');};
export function inspectLegacyRequires(source){
  // Conservative inventory for this HASH-PINNED corpus, not a general JS parser.
  if(typeof source!=='string'||/\brequire\s*\.|\bimport\s*\(/.test(source))return fail();
  const rows=[...source.matchAll(/\brequire\s*\(\s*(['"])([^'"\r\n]+)\1\s*\)/g)];
  if(rows.length!==[...source.matchAll(/\brequire\s*\(/g)].length)return fail();
  return rows.map(row=>row[2]);
}
function diskRead(name){
  if(!Object.hasOwn(LEGACY_SOURCE_PINS,name))return fail();
  const file=path.join(root,name),stat=fs.lstatSync(file),relative=path.relative(fs.realpathSync(root),fs.realpathSync(file));
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>262144||!relative||relative.startsWith('..')||path.isAbsolute(relative))return fail();
  return fs.readFileSync(file);
}
export function buildLegacyBackendSource(read=diskRead){
  try{
    const snapshots=new Map(),files={},origins={};
    const pinned=name=>{
      if(!Object.hasOwn(LEGACY_SOURCE_PINS,name))return fail();
      if(!snapshots.has(name)){
        const bytes=read(name);if(!Buffer.isBuffer(bytes)||bytes.length>262144||sha(bytes)!==LEGACY_SOURCE_PINS[name])return fail();snapshots.set(name,bytes);
      }return snapshots.get(name);
    };
    pinned('tools/package8-legacy-incident-candidate.mjs');
    const candidate=buildLegacyIncidentCandidates(pinned);
    const add=(name,body,source)=>{files[name]=body;origins[name]=source;};
    add('index.js',candidate.backend,'functions/index.js');
    add('legacy-field-form-boundary.js',candidate.policy,'assets/js/legacy-field-form-boundary.js');
    add('package.json',pinned('functions/package.json').toString('utf8'),'functions/package.json');
    add('pnpm-lock.yaml',pinned('functions/pnpm-lock.yaml').toString('utf8'),'functions/pnpm-lock.yaml');
    const pkg=JSON.parse(files['package.json']);if(pkg.main!=='index.js'||pkg.engines?.node!=='22'||Object.keys(pkg.dependencies).length!==6)return fail();
    const external=new Set(),visited=new Set();
    function visit(name){
      if(visited.has(name))return;visited.add(name);
      if(!/^[A-Za-z0-9_-]+\.js$/.test(name))return fail();
      if(!Object.hasOwn(files,name))add(name,pinned('functions/'+name).toString('utf8'),'functions/'+name);
      for(const spec of inspectLegacyRequires(files[name])){
        if(spec.startsWith('.')){
          // Current default closure has only same-directory CJS modules. No
          // parent traversal, path fallback, dynamic lookup or npm resolution.
          if(!/^\.\/[A-Za-z0-9_-]+(?:\.js)?$/.test(spec))return fail();
          const target=spec.slice(2)+(spec.endsWith('.js')?'':'.js');visit(target);
        }else{
          if(!EXTERNAL.has(spec))return fail();
          if(!['crypto','node:crypto'].includes(spec)&&!Object.hasOwn(pkg.dependencies,spec.split('/')[0]))return fail();
          external.add(spec);
        }
      }
    }visit('index.js');
    const manifest={state:'IN_MEMORY_INACTIVE_ARTIFACT_UNDISABLED_LEGACY_ENTRY_DO_NOT_EXECUTE',main:'index.js',
      files:Object.keys(files).sort().map(name=>({path:name,bytes:Buffer.byteLength(files[name]),sha256:sha(files[name]),
        source:origins[name],sourceSha256:LEGACY_SOURCE_PINS[origins[name]]})),externalRequires:[...external].sort(),
      dependencies:pkg.dependencies,rulesCompanionSha256:candidate.hashes.rules,
      qualification:'SOURCE_CLOSURE_ONLY_NO_DEPENDENCY_AUDIT_INSTALL_SDK_HTTP_RULES_COMPILER_DEPLOYMENT_OR_LEGACY_AUTHORITY_CREDIT'};
    return Object.freeze({files:Object.freeze(files),manifest:Object.freeze(manifest)});
  }catch{return fail();}
}
