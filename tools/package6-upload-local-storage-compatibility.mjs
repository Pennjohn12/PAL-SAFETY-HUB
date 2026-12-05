// Read-only SOURCE feasibility check, NOT tool adoption or emulator invocation.
// These cached sources have never been imported/evaluated by this inspector.
// Current backend cannot qualify the strict fixture; do not patch dependencies,
// serialize a proxy around missing server semantics, or relax fixture checks.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const ROOT='C:/Users/JVPAN/.cache/firebase/tools/lib/node_modules/firebase-tools/';
const PINS=Object.freeze([
  Object.freeze({path:'package.json',bytes:3551,sha256:'da90039874c74228b540709c3f68369ff69eefa05b37d4b0491341b7039f59ce'}),
  Object.freeze({path:'lib/emulator/storage/apis/gcloud.js',bytes:16258,sha256:'3313ce3e2dda54388bbd2c885e0b5cfadd580b9dacf5bc63c8c0ed8a5281957f'}),
  Object.freeze({path:'lib/emulator/storage/files.js',bytes:19083,sha256:'3a48812ee2614f0eb83b021a63da47de86288c1b6f25aaddfdad9fa344848424'}),
  Object.freeze({path:'lib/emulator/storage/metadata.js',bytes:14331,sha256:'a232b99a3bcb001c2a42170a21d90cc9b17cea0cd69241effc2ed5335c8de093'})
]);
const deny=()=>{throw Error('P6_LOCAL_STORAGE_SOURCE_UNQUALIFIED');};
function readSource(relative){
  const file=ROOT+relative,stat=fs.lstatSync(file);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>32768)return deny();
  return fs.readFileSync(file);
}
export function inspectLocalUploadStorageCompatibility(read=readSource){
  try{
    const texts=PINS.map(row=>{const bytes=read(row.path);
      if(!Buffer.isBuffer(bytes)||bytes.length!==row.bytes||createHash('sha256').update(bytes).digest('hex')!==row.sha256)return deny();
      return bytes.toString('utf8');});
    const [pkg,api,files,metadata]=texts,identity=JSON.parse(pkg);
    if(identity.name!=='firebase-tools'||identity.version!=='14.11.0')return deny();
    // This is a fixed, HASH-CHECKED source observation, not a general parser or
    // proof that an arbitrary future emulator supports/doesn't support GCS.
    const calls={};
    for(const name of ['getObject','updateObjectMetadata','deleteObject','copyObject']){
      const marker='adminStorageLayer.'+name+'({',start=api.indexOf(marker),end=api.indexOf('});',start);
      if(start<0||end<start)return deny();const text=api.slice(start,end);
      if(/req\.query|[Gg]eneration|precondition/.test(text))return deny();
      calls[name]=Object.freeze({line:api.slice(0,start).split('\n').length,versionFieldsForwarded:false});
    }
    if(!files.includes('this.deleteFile(request.bucketId, request.decodedObjectId);')
      ||!files.includes('storedMetadata.update(request.metadata);')
      ||!files.includes('this._persistence.deleteFile(destinationFilePath, true);')
      ||!files.includes('this._persistence.deleteFile(filePath, true);')
      ||!metadata.includes('this.generation = opts.generation || Date.now();'))return deny();
    return Object.freeze({
      observedSourceVersion:'14.11.0',sourcePins:PINS,calls:Object.freeze(calls),
      usableForStrictUploadFixture:false,executionReady:false,toolAdopted:false,
      emulatorStarted:false,sourceEvaluated:false,nativeQualified:false,
      incompatibleRequirements:Object.freeze([
        'VERSION_SPECIFIC_READBACK_NOT_FORWARDED',
        'GENERATION_METAGENERATION_UPDATE_CONDITIONS_NOT_FORWARDED',
        'GENERATION_METAGENERATION_DELETE_CONDITIONS_NOT_FORWARDED',
        'SOURCE_VERSION_AND_DESTINATION_CREATE_ONLY_COPY_CONDITIONS_NOT_FORWARDED',
        'UPLOAD_CREATE_ONLY_CONDITIONS_NOT_FORWARDED',
        'CURRENT_PATH_STORAGE_NOT_INDEPENDENT_VERSION_HISTORY'
      ]),
      nextBoundary:'REVIEW_COMPATIBLE_BACKEND_SOURCE_OR_EXPLICIT_ISOLATED_STAGING_TEST_SCOPE',
      limits:'Exact cached source only. Not runtime reproduction, current upstream assessment, dependency adoption, rules enforcement or cloud permission.'
    });
  }catch{return deny();}
}
export function requireCompatibleLocalUploadStorage(read){
  inspectLocalUploadStorageCompatibility(read);
  // Never convert source availability into permission or ignore missing backend
  // conditions. This exact known local candidate is incompatible, not UNRUN.
  throw Error('P6_LOCAL_STORAGE_VERSION_PRECONDITIONS_UNSUPPORTED');
}
