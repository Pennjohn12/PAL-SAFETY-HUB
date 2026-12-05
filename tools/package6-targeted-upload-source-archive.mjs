// Prepare the exact current correction as a source archive in memory only.
// No extraction, source transfer, SDK loading, image pull or build is performed.
import {createHash} from 'node:crypto';
import {gzipSync} from 'node:zlib';
import {buildTargetedUploadCorrectionSource} from './package6-targeted-upload-correction-source.mjs';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const deny = () => { throw Error('P6_TARGETED_UPLOAD_ARCHIVE_DENIED'); };
export const PROSPECTIVE_UPLOAD_BUILDER = Object.freeze({
  image: 'us-central1-docker.pkg.dev/serverless-runtimes/google-22-full/builder/nodejs@sha256:2eb018dc5c3c107ee840e305ad03864e8d58e7ece011ffb1072fb4adb04892d5',
  evidence: 'PAL_CONTROL/PACKAGE_6_GAP1_TARGETED_UPLOAD_BUILDER_TAG_2026_11_11_R07.json',
  evidenceSha256: 'b065fdddfd0c9cef02756b76959383cb3da5501aa73503a47468bdf7b1bb1422',
  meaning: 'Current tag association; no historical build equivalence or compatibility credit.'
});
// These are generated output pins, distinct from the generator's fifteen inputs.
// A reviewed source change requires explicit repinning; no changed-byte credit.
const expected = Object.freeze([
  ['index.js',58828,'b97b6d29346658a32723463f47cab2ebe1c87382b21afb40f8daae9225c29d4c'],
  ['initial-scan-policy.js',5076,'ac62e947b07cc79468a5465f94e2ac1a1000ad51ee170fcd9fa1caf6d5fd7acb'],
  ['initial-scan-retry.js',6429,'e4b8c261554b65d86cf3594eab0b9de449c8b638092de7879216af94bd1c2e2b'],
  ['office-actor-policy.js',2206,'f078a6b0ba95341e7cfac347b8a275c53248eb200ccee0002b7adcc879869ac0'],
  ['package.json',456,'9c19369dda7912dc7542a26f55d7d67b1958b3613f767af692b245e3e42751ae'],
  ['pnpm-lock.yaml',81481,'67231f82534ea78d8f6e3d55dfb7ccf29b145f523b354d771b11499a6bfc3f81'],
  ['pnpm-workspace.yaml',83,'5c2190e5681f6c0da708d77cf24e785296e78872554cbdec2986e42b06df18d6'],
  ['public-upload-initiation-candidate.js',10986,'f416f1b16a12777930f97c4a2bc6d421616a9cb09f9373a9561b23158b32d82b'],
  ['sensitive-vault-policy.js',9084,'1bbef2cc6f2b4664182a46bd5521f9d61a695f87bab36f3dd82d8120562d95d6'],
  ['sensitive-vault-retention.js',3401,'45acfa285a2fe88f20cc77ee53b45670d06abc47d4bbc95fddab8f823e073e91'],
  ['upload-cleanup.js',640,'0e6488b0106d568d871507be9f1791d16411327410ecc9d0577c4a03a0083861']
].map(([path,bytes,sha256]) => Object.freeze({path,bytes,sha256})));

function octal(header,offset,width,value) {
  const text=value.toString(8).padStart(width-1,'0')+'\0';
  if(text.length!==width) return deny();
  header.write(text,offset,width,'ascii');
}
function memberHeader(name,size) {
  const header=Buffer.alloc(512);
  header.write(name,0,100,'ascii');
  octal(header,100,8,0o644); octal(header,108,8,0); octal(header,116,8,0);
  octal(header,124,12,size); octal(header,136,12,0);
  header.fill(32,148,156); header[156]=48; // Ordinary file, never link/device.
  header.write('ustar\0',257,6,'ascii'); header.write('00',263,2,'ascii');
  const sum=header.reduce((total,byte)=>total+byte,0);
  header.write(sum.toString(8).padStart(6,'0')+'\0 ',148,8,'ascii');
  return header;
}

export function buildTargetedUploadSourceArchive(files=buildTargetedUploadCorrectionSource().files) {
  if(!files || typeof files!=='object' || ![Object.prototype,null].includes(Object.getPrototypeOf(files))) return deny();
  const descriptors=Object.getOwnPropertyDescriptors(files),keys=Reflect.ownKeys(descriptors);
  if(keys.length!==expected.length || keys.some(key=>typeof key!=='string'||!expected.some(row=>row.path===key))) return deny();
  // Admit the whole manifest before allocating the archive. Never read a caller
  // getter, traverse a supplied path or include an incidental workspace file.
  const bodies=expected.map(row=>{
    const descriptor=descriptors[row.path];
    if(!descriptor || !Object.hasOwn(descriptor,'value') || typeof descriptor.value!=='string') return deny();
    const bytes=Buffer.from(descriptor.value,'utf8');
    if(bytes.length!==row.bytes || hash(bytes)!==row.sha256) return deny();
    return bytes;
  });
  const parts=[];
  expected.forEach((row,index)=>{
    parts.push(memberHeader(row.path,row.bytes),bodies[index],Buffer.alloc((512-row.bytes%512)%512));
  });
  parts.push(Buffer.alloc(1024));
  const tar=Buffer.concat(parts),archive=gzipSync(tar,{level:9});
  if(tar.length>262144 || archive.length>131072) return deny();
  return Object.freeze({archive,manifest:Object.freeze({
    state:'SOURCE_ARCHIVE_PREPARED_IN_MEMORY_EXECUTION_UNQUALIFIED',
    executionReady:false,deploymentReady:false,filename:'pal-p6-targeted-upload-source-r01.tar.gz',
    builder:PROSPECTIVE_UPLOAD_BUILDER,files:expected,
    contentBytes:bodies.reduce((sum,bytes)=>sum+bytes.length,0),
    tar:Object.freeze({bytes:tar.length,sha256:hash(tar)}),
    gzip:Object.freeze({bytes:archive.length,sha256:hash(archive)}),
    controls:Object.freeze({fileMode:'0644',uid:0,gid:0,mtime:0,regularFilesOnly:true,extraFiles:false}),
    exclusions:Object.freeze(['.env','credentials','node_modules','old source archive','build/deploy configuration']),
    remaining:Object.freeze(['pinned builder compatibility and install/lifecycle controls','bounded build executor, authority and destinations','candidate image/startup/SDK/HTTP qualification','approved deployment, activation and real-service acceptance'])
  })});
}
