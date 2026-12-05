// Executed only inside the future isolated candidate container. Built-ins only.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const http = require('node:http');
const expected = JSON.parse(Buffer.from(process.env.PAL_IMAGE_EXPECTED, 'base64'));
function fail() { throw Error('PAL_IMAGE_QUALIFICATION_DENIED'); }
function read(name) {
  const file = path.join('/workspace', name);
  const info = fs.lstatSync(file);
  if (!info.isFile() || info.isSymbolicLink() || info.size > 131072) fail();
  return fs.readFileSync(file);
}
async function main() {
  if (process.version !== expected.node || process.env.PAL_P6_UPLOAD_ACTIVATION_MODE !== 'disabled') fail();
  for (const row of expected.files) {
    if (!/^[A-Za-z0-9.-]+$/.test(row.path)) fail();
    const bytes = read(row.path);
    if (bytes.length !== row.bytes || crypto.createHash('sha256').update(bytes).digest('hex') !== row.sha256) fail();
  }
  const pkg = JSON.parse(read('package.json'));
  if (pkg.scripts.start !== 'functions-framework --source=. --target=createPublicIntakeUploadV2 --signature-type=http' || pkg.engines.pnpm !== '11.19.0') fail();
  for (const [name, version] of Object.entries(expected.dependencies)) {
    // Read package data only; do not import/evaluate dependency entrypoints here.
    const real = fs.realpathSync(path.join('/workspace/node_modules', name, 'package.json'));
    if (!real.startsWith('/workspace/node_modules/') || fs.statSync(real).size > 65536 || JSON.parse(fs.readFileSync(real)).version !== version) fail();
  }
  // The source gate denies before acquiring a bucket or executing the issuer.
  const body = JSON.stringify({data:{}});
  const result = await new Promise((resolve,reject)=>{
    const req = http.request({hostname:'127.0.0.1',port:8080,path:'/',method:'POST',
      headers:{'content-type':'application/json','content-length':Buffer.byteLength(body)}}, res=>{
      let bytes=0; const chunks=[];
      res.on('data', b=>{bytes+=b.length;if(bytes>4096){res.destroy();reject(Error('RESPONSE_CAP'));}else chunks.push(b);});
      res.on('error',reject);res.on('end',()=>resolve({status:res.statusCode,body:Buffer.concat(chunks).toString()}));
    });
    req.setTimeout(5000,()=>req.destroy(Error('PROBE_TIMEOUT')));
    req.on('error',reject); req.end(body);
  });
  const response = JSON.parse(result.body);
  if (result.status !== 400 || response.error?.status !== 'FAILED_PRECONDITION' || response.error?.message !== 'Secure upload is unavailable.') fail();
  console.log(JSON.stringify({id:'ALIGN-R08',sourceFiles:expected.files.length,node:process.version,
    dependencies:expected.dependencies,disabledUploadDenied:true,cloudAccess:false,liveUploadQualified:false}));
}
main().catch(()=>{ console.error('PAL_IMAGE_QUALIFICATION_DENIED'); process.exitCode=1; });
