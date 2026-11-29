// INACTIVE admission under John's November8 vendor-trust decision, NOT an
// execution approval. Google-managed transitive SDK/Python/native dependencies
// are trusted as vendor distribution; no complete source audit is claimed.
import {createHash} from 'node:crypto';
import {observeP6SDKBootstrap,P6_SDK_BOOTSTRAP_PINS} from './package6-sdk-bootstrap-source.mjs';
export const P6_METADATA_ADMITTED_TOOLS=Object.freeze([
  ['/usr/lib/google-cloud-sdk/bin/gcloud',6494,'03d163265c038e9a67b0760ed98de9b5970c4c9d172dbfec03384939d02d4800'],
  ['/usr/bin/python3.12',8020928,'e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f'],
  ['/usr/bin/bash',1446024,'bc5945feb8bd26203ebfafea5ce1878bb2e32cb8fb50ab7ae395cfb1e1aaaef1'],
  ['/usr/bin/readlink',43432,'4c6117ae99adf14e90ee49c860ca6f827db657423d0d0b3e4f6eb29d39daebe0'],
  ['/usr/bin/dirname',35208,'0c6767fd8f78935fef72524709bf57e147498a077eaf47ad29eacf8f8e8d4413'],
  ['/usr/lib/google-cloud-sdk/VERSION',8,'eaafc409c13432793c864589af418b50a78bd3d5570e877ebdcb81f953369309'],
  ['/usr/lib/google-cloud-sdk/lib/gcloud.py',6579,'c8acc602cebef4ca64ecfdb4f531718dd2dce85a86c735a52530f9555eb02962']
].map(([path,bytes,sha256])=>Object.freeze({path,bytes,sha256})));
export function assertP6StorageMetadataToolAdmission(options){
  let stage='INPUT';
  try{
    if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==3)throw 0;
    const [io,hash,uid]=['io','hash','uid'].map(key=>{const d=Object.getOwnPropertyDescriptor(options,key);if(!d||!Object.hasOwn(d,'value'))throw 0;return d.value;});
    if(!Number.isSafeInteger(uid)||uid<=0||typeof hash!=='function')throw 0;
    // Metadata only, not credential/config contents. Never adopt a cache
    // symlink/foreign owner or change ACLs to make the check pass.
    const cachePaths=['/home/jvpanettiere/.config','/home/jvpanettiere/.config/gcloud'];
    let pass='BEFORE';
    const cache=()=>cachePaths.map((path,index)=>{stage='CACHE_'+pass+'_'+index+'_STAT';const s=io.lstatSync(path,{bigint:true});
      stage='CACHE_'+pass+'_'+index+'_KIND';if(!s.isDirectory()||s.isSymbolicLink())throw 0;
      stage='CACHE_'+pass+'_'+index+'_OWNER';if(s.uid!==BigInt(uid))throw 0;
      stage='CACHE_'+pass+'_'+index+'_MODE';if((s.mode&0o022n)!==0n)throw 0;
      stage='CACHE_'+pass+'_'+index+'_CANONICAL';if(io.realpathSync(path)!==path)throw 0;return s;});
    const before=cache();
    // Reuse the reviewed root/file/link/race checks, but discard source DATA:
    // the admission never compresses or publishes SDK source/error contents.
    stage='VENDOR_OBSERVATION';const observed=observeP6SDKBootstrap({io,hash,compress:()=>Buffer.alloc(0)});
    if(observed.status!=='BOOTSTRAP_FILES_ONLY'){
      const allowed=['DIRECTORIES','GCLOUD_PIN','PYTHON_PIN','SHELL_LINK','SHELL','SHELL_STABLE','READLINK','DIRNAME','SDK_VERSION','PY_MAIN','DIR_STABLE'];
      stage=allowed.includes(observed.stage)?'VENDOR_'+observed.stage:'VENDOR_UNKNOWN';throw 0;
    }
    stage='VENDOR_COUNT';if(observed.files.length!==7)throw 0;
    for(let i=0;i<7;i++){
      const row=observed.files[i],pin=P6_METADATA_ADMITTED_TOOLS[i];
      stage='VENDOR_PIN_'+i;if(row.path!==pin.path||row.bytes!==pin.bytes||row.sha256!==pin.sha256)throw 0;
    }
    stage='VENDOR_VERSION';if(observed.files[5].versionFileValue!=='592.0.0')throw 0;
    pass='AFTER';const after=cache();for(let i=0;i<before.length;i++)for(const key of ['ino','dev','uid','mode']){stage='CACHE_STABLE_'+i+'_'+key.toUpperCase();if(before[i][key]!==after[i][key])throw 0;}
    return Object.freeze({status:'PINNED_VENDOR_TOOLS_ADMITTED',
      trust:'GOOGLE_MANAGED_DISTRIBUTION_NOT_TRANSITIVE_SOURCE_AUDIT',
      executionAuthorized:false,runtimeQualified:false,credentialOperations:0});
  }catch{const error=Error('P6_METADATA_TOOL_ADMISSION_DENIED');Object.defineProperty(error,'stage',{value:stage});throw error;}
}
export function buildP6StorageMetadataToolAdmissionSource(){
  // Emit only the reviewed pure observer and admission, not either module's
  // unrelated command builders or their dynamic-import source templates.
  const javascript='const P6_SDK_BOOTSTRAP_PINS='+JSON.stringify(P6_SDK_BOOTSTRAP_PINS)+';\n'+
    'const P6_METADATA_ADMITTED_TOOLS='+JSON.stringify(P6_METADATA_ADMITTED_TOOLS)+';\n'+
    observeP6SDKBootstrap.toString()+'\nexport '+assertP6StorageMetadataToolAdmission.toString()+'\n';
  const bytes=Buffer.from(javascript);
  return Object.freeze({name:'tool-admission.mjs',bytes:bytes.length,
    sha256:createHash('sha256').update(bytes).digest('hex'),base64:bytes.toString('base64')});
}
