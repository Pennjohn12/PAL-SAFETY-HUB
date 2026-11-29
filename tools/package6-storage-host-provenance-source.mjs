// SOURCE-ONLY next diagnostic preparation. Import/build invokes no filesystem,
// SDK, process, credential, network or remote runtime. NOT execution approval.
export function inspectStorageHostProvenance(runtime,io,hash){
  let stage='INPUT',node='UNAVAILABLE',fileBytes='UNAVAILABLE';
  const receipt=(status,extra={})=>Object.freeze({version:2,status,stage,node,fileBytes,...extra,toolAdopted:false});
  try{
    const take=(object,key)=>{const d=Object.getOwnPropertyDescriptor(object??{},key);if(!d||!Object.hasOwn(d,'value'))throw 0;return d.value;};
    const platform=take(runtime,'platform'),actualNode=take(runtime,'node'),execPath=take(runtime,'execPath'),pid=take(runtime,'pid');
    if(typeof actualNode==='string'&&/^v[0-9]{1,2}\.[0-9]{1,3}\.[0-9]{1,3}$/.test(actualNode)&&actualNode.length<=16)node=actualNode;
    stage='PLATFORM';if(platform!=='linux')throw 0;
    // Observe the CURRENT version; do not assume the old version is still here.
    // This neither adopts it nor changes any existing SDK/runtime version guard.
    stage='VERSION_SHAPE';if(node==='UNAVAILABLE')throw 0;
    stage='REALPATH';if(typeof execPath!=='string'||typeof hash!=='function')throw 0;
    const p=io.realpathSync(execPath);
    stage='PATH_SHAPE';if(typeof p!=='string'||p.length>160||!p.startsWith('/')||/[^\x20-\x7e]/.test(p))throw 0;
    stage='STAT';const a=io.lstatSync(p,{bigint:true});
    stage='FILE_TYPE';if(!a.isFile()||a.isSymbolicLink())throw 0;
    stage='FILE_SIZE';if(typeof a.size!=='bigint')throw 0;
    if(a.size>=0n&&a.size<=99999999999999999999n)fileBytes=a.size.toString();
    if(a.size<1n||a.size>150319296n)throw 0; // exact executable size observed by approved r02, no larger allowance
    stage='READ';const bytes=io.readFileSync(p);
    stage='READ_SIZE';if(!(bytes instanceof Uint8Array)||BigInt(bytes.byteLength)!==a.size)throw 0;
    stage='RESTAT';const b=io.lstatSync(p,{bigint:true});
    stage='STABLE';if(a.size!==b.size||a.ino!==b.ino||a.dev!==b.dev||a.mtimeNs!==b.mtimeNs||io.realpathSync(execPath)!==p)throw 0;
    stage='HASH';const sha256=hash(bytes);if(typeof sha256!=='string'||!/^[a-f0-9]{64}$/.test(sha256))throw 0;
    stage='PID';if(!Number.isSafeInteger(pid)||pid<1)throw 0;
    stage='COMPLETE';return receipt('OBSERVED',{executable:p,bytes:bytes.byteLength,sha256,pid});
  }catch{return receipt('STOP');}
}
export function formatStorageHostProvenance(receipt){
  const line='P6_STORAGE_HOST_V2|'+JSON.stringify(receipt)+'|DONE';
  if(Buffer.byteLength(line)+1>512)return 'P6_STORAGE_HOST_V2|STOP|OUTPUT_CAP|DONE'; // console.log adds one LF
  return line;
}
export function buildStorageHostProvenanceSource(){
  // Fixed source, no interpolated caller data or remote imports. Future command
  // reads only process.execPath's canonical file. Errors never dump a stack.
  const source=`try{const fs=require('node:fs'),c=require('node:crypto');const inspect=${inspectStorageHostProvenance.toString()};const format=${formatStorageHostProvenance.toString()};const r=inspect({platform:process.platform,node:process.version,execPath:process.execPath,pid:process.pid},fs,b=>c.createHash('sha256').update(b).digest('hex'));const line=format(r);console.log(line);if(r.status!=='OBSERVED'||line==='P6_STORAGE_HOST_V2|STOP|OUTPUT_CAP|DONE')process.exitCode=1;}catch{console.log('P6_STORAGE_HOST_V2|STOP|BUILTINS_OR_FORMAT|DONE');process.exitCode=1;}`;
  return Object.freeze({source,command:"node -e '"+source.replaceAll("'","'\\''")+"'",executed:false,toolAdopted:false});
}
