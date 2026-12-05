import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {createP6StorageMetadataSessionEnvironment as environment} from '../tools/package6-storage-metadata-session-environment.mjs';
import {P6_METADATA_SESSION_COMMANDS as commands} from '../tools/package6-storage-metadata-worker-contract.mjs';

const sourceURL=new URL('../PAL_CONTROL/PACKAGE_6_OBSERVED_GCLOUD_ENTRY_2026_11_08.txt',import.meta.url);
const sourceHash='03d163265c038e9a67b0760ed98de9b5970c4c9d172dbfec03384939d02d4800';
const expected={HOME:'/home/jvpanettiere',PATH:'/usr/bin:/bin',LANG:'C.UTF-8',
  CLOUDSDK_CONFIG:'/home/jvpanettiere/.config/gcloud',CLOUDSDK_PYTHON:'/usr/bin/python3.12',
  CLOUDSDK_PYTHON_ARGS:'-S',CLOUDSDK_CORE_DISABLE_PROMPTS:'1',
  CLOUDSDK_CORE_DISABLE_USAGE_REPORTING:'1',CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK:'1',
  CLOUDSDK_CORE_DISABLE_FILE_LOGGING:'true',CLOUDSDK_CORE_LOG_HTTP:'false',CLOUDSDK_CORE_VERBOSITY:'none',CLOUDSDK_CORE_MAX_LOG_DAYS:'0',
  PYTHONDONTWRITEBYTECODE:'1',PYTHONNOUSERSITE:'1'};
function pinnedSource(bytes=fs.readFileSync(sourceURL)){
  assert.equal(bytes.byteLength,6494,'Captured source size changed');
  assert.equal(createHash('sha256').update(bytes).digest('hex'),sourceHash,'Captured source pin changed');
  return bytes.toString('utf8');
}

test('returns exactly fifteen fresh frozen scalar settings including earlier reader safeguards, with no inherited keys',()=>{
  const first=environment(),second=environment();
  assert.notEqual(first,second);assert.equal(Object.getPrototypeOf(first),null);
  assert.equal(Object.getPrototypeOf(second),null);assert.ok(Object.isFrozen(first));
  assert.deepEqual({...first},expected);assert.deepEqual(Reflect.ownKeys(first),Object.keys(expected));
  for(const [key,value] of Object.entries(first)){
    assert.equal(typeof value,'string');
    assert.deepEqual(Object.getOwnPropertyDescriptor(first,key),{value,writable:false,enumerable:true,configurable:false});
  }
  assert.throws(()=>{first.HOME='/other';},TypeError);
  assert.throws(()=>{first.CLOUDSDK_USE_GOCLOUD='1';},TypeError);
  assert.throws(()=>Object.setPrototypeOf(first,{TOKEN:'secret'}),TypeError);
  assert.deepEqual({...second},expected);
  const previous=fs.readFileSync(new URL('../tools/package6-staging-readiness-metadata.mjs',import.meta.url),'utf8');
  for(const key of ['CLOUDSDK_CORE_DISABLE_USAGE_REPORTING','CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK',
    'CLOUDSDK_CORE_DISABLE_FILE_LOGGING','CLOUDSDK_CORE_LOG_HTTP','CLOUDSDK_CORE_VERBOSITY','CLOUDSDK_CORE_MAX_LOG_DAYS']){
    assert.ok(previous.includes(key+":'"+expected[key]+"'"),key+' must match earlier source, not invented policy');
  }
});

test('rejects every supplied argument without inspecting it or adopting caller environment',()=>{
  let inspections=0;
  const hostile=new Proxy({},{get(){inspections++;throw Error('synthetic');},ownKeys(){inspections++;throw Error('synthetic');},getPrototypeOf(){inspections++;throw Error('synthetic');}});
  for(const value of [undefined,null,{},expected,hostile,()=>{},'override',true])
    assert.throws(()=>environment(value),/^Error: P6_METADATA_SESSION_ENVIRONMENT_INPUT$/);
  assert.equal(inspections,0);
  assert.deepEqual({...environment()},expected);
});

test('parent token, virtualenv, Python, Go, proxy and loader settings are never inherited',()=>{
  const forbidden=['VIRTUAL_ENV','PYTHONPATH','PYTHONHOME','CLOUDSDK_PYTHON_SITEPACKAGES','CLOUDSDK_USE_GOCLOUD',
    'CLOUDSDK_AUTH_ACCESS_TOKEN','GOOGLE_APPLICATION_CREDENTIALS','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY',
    'LD_PRELOAD','LD_LIBRARY_PATH','NODE_OPTIONS','BASH_ENV','ENV','CLOUDSDK_ROOT_DIR','CLOUDSDK_ACTIVE_CONFIG_NAME'];
  // Evaluate only this pure local factory with a SYNTHETIC process port. Never
  // read/save/overwrite real credential-related environment values to test it.
  const parent=Object.fromEntries([...Object.keys(expected),...forbidden].map(key=>[key,'SYNTHETIC_PARENT_VALUE_NEVER_ADOPTED']));
  let inspected=0;
  const fakeEnvironment=new Proxy(parent,{get(){inspected++;throw Error('ENV_INSPECTION');},ownKeys(){inspected++;throw Error('ENV_INSPECTION');},getOwnPropertyDescriptor(){inspected++;throw Error('ENV_INSPECTION');}});
  const source=fs.readFileSync(new URL('../tools/package6-storage-metadata-session-environment.mjs',import.meta.url),'utf8');
  const declaration='export function createP6StorageMetadataSessionEnvironment';assert.equal(source.split(declaration).length,2);
  const factory=vm.runInNewContext(source.replace(declaration,'function createP6StorageMetadataSessionEnvironment')+'\ncreateP6StorageMetadataSessionEnvironment;',
    {process:{env:fakeEnvironment}},{timeout:1000});
  const result=factory();assert.deepEqual({...result},expected);assert.equal(inspected,0);
  for(const key of forbidden)assert.equal(key in result,false,key);
  assert.ok(!JSON.stringify(result).includes('SYNTHETIC_PARENT_VALUE'));
});

test('pinned source model places search, probes and virtualenv activation behind the unset-interpreter guard',()=>{
  const text=pinnedSource(),bytes=fs.readFileSync(sourceURL),changed=Buffer.from(bytes);changed[0]^=1;
  assert.throws(()=>pinnedSource(changed),/Captured source pin changed/);
  assert.throws(()=>pinnedSource(bytes.subarray(1)),/Captured source size changed/);
  const setup=text.match(/setup_cloudsdk_python\(\) \{\n([\s\S]*?)\n\}\n\nsetup_cloudsdk_python\n/);
  assert.ok(setup,'Exact setup function boundary must remain present');
  const lines=setup[1].split('\n').map(line=>line.trim()).filter(line=>line&&!line.startsWith('#'));
  assert.equal(lines[0],'if [ -z "$CLOUDSDK_PYTHON" ]; then');assert.equal(lines.at(-1),'fi');
  assert.match(setup[1],/ARCH=\$\(uname -m 2>\/dev\/null\)/);
  assert.match(setup[1],/bundledpythonunixmusl\/bin\/python3" --version/);
  assert.match(setup[1],/bundledpythonunix\/bin\/python3" --version/);
  assert.match(setup[1],/\. "\$GLOBAL_CONFIG\/virtenv\/bin\/activate"/);
  assert.match(setup[1],/CLOUDSDK_PYTHON=\$\(order_python "\$primary_python" python3\.13 python3\.12 python3 python3\.11 python3\.10 python\)/);
  // Source-derived branch model only. Never execute/evaluate the shell source.
  const entersSetupBody=env=>!env.CLOUDSDK_PYTHON;
  assert.equal(entersSetupBody(environment()),false);
  assert.equal(entersSetupBody({}),true);
  assert.equal(entersSetupBody({CLOUDSDK_PYTHON:''}),true);
  // Explicit Python does not bypass this earlier native shell/path resolution.
  assert.ok(text.indexOf('CLOUDSDK_ROOT_DIR=$(_cloudsdk_root_dir "$0")')<text.indexOf('setup_cloudsdk_python()'));
});

test('pinned source model preserves -S and selects lib/gcloud.py instead of Go without claiming runtime proof',()=>{
  const text=pinnedSource(),env=environment();
  assert.match(text,/case :\$CLOUDSDK_PYTHON_SITEPACKAGES:\$VIRTUAL_ENV: in\n:::\)/);
  assert.match(text,/case " \$CLOUDSDK_PYTHON_ARGS " in\n      \*" -S "\*\) ;;/);
  assert.match(text,/if \[ -n "\$\{CLOUDSDK_USE_GOCLOUD:-\}" \]; then\n  exec "\$\{CLOUDSDK_ROOT_DIR\}\/bin\/gocloud" "\$@"\nfi/);
  assert.ok(text.endsWith('exec "$CLOUDSDK_PYTHON" $CLOUDSDK_PYTHON_ARGS "${CLOUDSDK_ROOT_DIR}/lib/gcloud.py" "$@"\n'));
  const model={siteBranch:`:${env.CLOUDSDK_PYTHON_SITEPACKAGES??''}:${env.VIRTUAL_ENV??''}:`,
    args:env.CLOUDSDK_PYTHON_ARGS,program:env.CLOUDSDK_USE_GOCLOUD?'bin/gocloud':'lib/gcloud.py'};
  assert.deepEqual(model,{siteBranch:':::',args:'-S',program:'lib/gcloud.py'});
  assert.equal(env.CLOUDSDK_PYTHON,'/usr/bin/python3.12');
});

test('inactive environment module has no IO/native binding and preserves the actual command contract',()=>{
  const module=fs.readFileSync(new URL('../tools/package6-storage-metadata-session-environment.mjs',import.meta.url),'utf8');
  assert.doesNotMatch(module,/^\s*import\b|\bprocess\s*\.|\bglobalThis\s*\.|\bfetch\s*\(|\b(?:exec|spawn|eval|setTimeout|setInterval)\s*\(|\b(?:readFile|writeFile)\w*\s*\(/m);
  assert.deepEqual(commands,{account:['auth','list','--filter=status:ACTIVE','--format=value(account)'],
    project:['config','get-value','project'],token:['auth','print-access-token','--account=jvpanettiere@gmail.com','--configuration=NONE']});
  assert.ok(Object.isFrozen(commands));for(const args of Object.values(commands))assert.ok(Object.isFrozen(args));
  const worker=fs.readFileSync(new URL('../tools/package6-storage-metadata-worker-contract.mjs',import.meta.url));
  assert.equal(createHash('sha256').update(worker).digest('hex'),'b641127e344381a29acb961f2505491e79bd45c7e9d8bab1d6f416064a152146');
});
