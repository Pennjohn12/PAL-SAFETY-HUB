// INACTIVE staging contract. No native imports or default ports; never called
// with real filesystem ports under source-only approval. A future invocation
// needs separate exact file-creation and one-use runtime authorization.
export const P6_PRIVATE_METADATA_RUNTIME=Object.freeze({
  source:'/usr/local/nvm/versions/node/v26.13.0/bin/node',
  root:'/home/jvpanettiere/pal-p6-metadata-private-runtime-r01',
  target:'/home/jvpanettiere/pal-p6-metadata-private-runtime-r01/node',
  bytes:150319296,
  sha256:'0adde40d1b7dfa57c8bc83cbc319758c3ec6ebba21363bb2fa752ea6b267ad1b'
});
const P=P6_PRIVATE_METADATA_RUNTIME;
const fixed=code=>Error(code);
function data(object,keys){
  if(!object||Object.getPrototypeOf(object)!==Object.prototype||Reflect.ownKeys(object).length!==keys.length)throw fixed('INPUT');
  return keys.map(key=>{const d=Object.getOwnPropertyDescriptor(object,key);if(!d||!Object.hasOwn(d,'value'))throw fixed('INPUT');return d.value;});
}
// This verifies a copy of OBSERVED bytes, not provenance of the loaded image,
// supply-chain trust, absence of a hostile same-UID writer, or runtime adoption.
export function stageP6PrivateMetadataRuntime(options){
  let phase='INPUT',primary=null,closure=null,io,hash,uid,fd,ownedRoot=false,bytes,parent;
  const fail=()=>{throw fixed(phase);};
  const close=()=>{if(fd!==undefined){const owned=fd;fd=undefined;try{io.closeSync(owned);}catch{closure='FILE_CLOSE';}}};
  const snapshot=(path,privateFile)=>{
    if(io.realpathSync(path)!==path)fail();
    const a=io.lstatSync(path,{bigint:true});
    if(!a.isFile()||a.isSymbolicLink()||a.size!==BigInt(P.bytes))fail();
    if(privateFile&&(a.uid!==BigInt(uid)||(a.mode&0o7777n)!==0o500n))fail();
    const value=io.readFileSync(path),b=io.lstatSync(path,{bigint:true});
    if(value?.byteLength!==P.bytes||a.ino!==b.ino||a.dev!==b.dev||a.size!==b.size||
      a.mode!==b.mode||a.uid!==b.uid||a.mtimeNs!==b.mtimeNs||a.ctimeNs!==b.ctimeNs||
      io.realpathSync(path)!==path||hash(value)!==P.sha256)fail();
    return {value,stat:b};
  };
  const privateRoot=()=>{
    const s=io.lstatSync(P.root);
    if(!s.isDirectory()||s.isSymbolicLink()||s.uid!==uid||(s.mode&0o7777)!==0o700||io.realpathSync(P.root)!==P.root)fail();
    return s;
  };
  try{
    let runtime;[runtime,io,hash]=data(options,['runtime','io','hash']);
    if(!io||typeof hash!=='function')fail();
    const [platform,version,currentUid]=data(runtime,['platform','version','uid']);uid=currentUid;
    phase='HOST';if(platform!=='linux'||version!=='v26.13.0'||!Number.isSafeInteger(uid)||uid<=0)fail();
    phase='PARENT';
    for(const path of ['/home','/home/jvpanettiere']){
      const s=io.lstatSync(path);
      if(!s.isDirectory()||s.isSymbolicLink()||(s.mode&0o022)!==0||io.realpathSync(path)!==path||
        (path==='/home/jvpanettiere'&&s.uid!==uid))fail();
      if(path==='/home/jvpanettiere')parent=s;
    }
    phase='ROOT_ABSENT';
    try{io.lstatSync(P.root);fail();}catch(error){if(error?.code!=='ENOENT')throw error;}
    phase='SOURCE';const before=snapshot(P.source,false);bytes=before.value;
    phase='ROOT_CREATE';io.mkdirSync(P.root,{mode:0o700});ownedRoot=true;
    const root=privateRoot();
    phase='FILE_CREATE';fd=io.openSync(P.target,'wx',0o500);
    if(!Number.isSafeInteger(fd)||fd<0){fd=undefined;fail();}
    const opened=io.fstatSync(fd,{bigint:true});
    if(!opened.isFile()||opened.uid!==BigInt(uid)||(opened.mode&0o7777n)!==0o500n||opened.size!==0n)fail();
    phase='FILE_WRITE';if(io.writeSync(fd,bytes,0,P.bytes)!==P.bytes)fail();
    phase='FILE_SYNC';io.fsyncSync(fd);phase='FILE_CLOSE';close();if(closure)fail();bytes=undefined;
    phase='TARGET';const target=snapshot(P.target,true);
    if(target.stat.ino!==opened.ino||target.stat.dev!==opened.dev)fail();
    phase='ROOT_STABLE';const after=privateRoot();if(root.ino!==after.ino||root.dev!==after.dev)fail();
    phase='SOURCE_STABLE';const source=snapshot(P.source,false).stat;
    for(const key of ['ino','dev','size','mode','uid','mtimeNs','ctimeNs'])if(before.stat[key]!==source[key])fail();
    phase='DIRECTORY_SYNC';fd=io.openSync(P.root,'r');
    if(!Number.isSafeInteger(fd)||fd<0){fd=undefined;fail();}
    const directory=io.fstatSync(fd);
    if(!directory.isDirectory()||directory.uid!==uid||(directory.mode&0o7777)!==0o700||directory.ino!==root.ino||directory.dev!==root.dev)fail();
    io.fsyncSync(fd);phase='DIRECTORY_CLOSE';close();if(closure)fail();
    // Persist the new root's directory entry too, not only its child file.
    phase='PARENT_SYNC';fd=io.openSync('/home/jvpanettiere','r');
    if(!Number.isSafeInteger(fd)||fd<0){fd=undefined;fail();}
    const parentNow=io.fstatSync(fd);
    if(!parentNow.isDirectory()||parentNow.uid!==uid||(parentNow.mode&0o022)!==0||
      parentNow.ino!==parent.ino||parentNow.dev!==parent.dev||io.realpathSync('/home/jvpanettiere')!=='/home/jvpanettiere')fail();
    io.fsyncSync(fd);phase='PARENT_CLOSE';close();if(closure)fail();
    phase='COMPLETE';
  }catch{primary=phase;}finally{bytes=undefined;close();}
  // Partial roots/files are always preserved. Never chmod, overwrite, retry,
  // delete, launch the copy or claim the supervisor's old failure is resolved.
  return Object.freeze({status:primary===null&&closure===null?'COPY_VERIFIED_ONLY':'FAILED',
    primary,closure,ownedRoot,executionReady:false,runtimeAdopted:false});
}
