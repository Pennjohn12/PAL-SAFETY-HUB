// Source-only command preparation; never resolve/run gcloud or create resources.
// R09 documents the CLI flags. R10 establishes why this generic-package launch
// must not opt into function-specific transformations or user-code cache builds.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {buildTargetedUploadSourceArchive,PROSPECTIVE_UPLOAD_BUILDER} from './package6-targeted-upload-source-archive.mjs';

const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const deny=()=>{throw Error('P6_TARGETED_UPLOAD_BUILD_RECIPE_DENIED');};
const sourceDigest='37976d7478c829adbe8c2bcef3edf8003d02ede5a3c5c77f6f77583c862d35b9';
const project='pal-safety-hub-staging';
const sourcePath='/home/jvpanettiere/.pal-p6-targeted-upload-build-r01/pal-p6-targeted-upload-source-r01.tar.gz';
const configPath='/home/jvpanettiere/.pal-p6-targeted-upload-build-r01/build.json';
// ALIGN-R04: exact index->linux/amd64 manifest association, metadata only.
export const TARGETED_UPLOAD_LIFECYCLE=Object.freeze({
  reference:'docker.io/buildpacksio/lifecycle@sha256:ab9758c4ed750f3549fe6ad98152aeaeda51879a5ddd0b3231baea439fb88926',
  indexSha256:'cbb03f9ef71e9b80416445cfee8b6869805e98924090c49ee03404daa73bab3a',
  indexBytes:1392,manifestBytes:2522,version:'0.21.14',os:'linux',architecture:'amd64',
  imageExecuted:false
});

// ALIGN-R03 created the dedicated account and retained-image repository and
// verified the three scoped grants. Source-object ownership and actual build
// behavior remain unqualified. These constants do not execute a build.
export const PROPOSED_TARGETED_UPLOAD_BUILD_RESOURCES=Object.freeze({
  buildAccount:`projects/${project}/serviceAccounts/pal-staging-p6-build@${project}.iam.gserviceaccount.com`,
  sourceStaging:'gs://gcf-v2-sources-353920863212-us-central1/pal-p6-targeted-upload-build-r01/source',
  logging:'CLOUD_LOGGING_ONLY',
  image:`us-central1-docker.pkg.dev/${project}/pal-reviewed-releases/pal-p6-targeted-upload:source-${sourceDigest.slice(0,16)}`
});
const environment=Object.freeze({GOOGLE_NODE_RUN_SCRIPTS:''});
const defaults=Object.freeze({resources:PROPOSED_TARGETED_UPLOAD_BUILD_RESOURCES,environment});

function currentBuilderConfiguration(){
  // R18 obtained this exact public config through the approved relative handoff.
  // Read data only: never resolve images, run a buildpack or use its commands.
  const path='PAL_CONTROL/PACKAGE_6_GAP1_BUILDER_REDIRECT_2026_11_12_R18_BODY.json';
  const bytes=readFileSync(new URL('../'+path,import.meta.url));
  const sha256='d60c8d0bd9547937b8004d76a0b3bef825f1de859b5a7ec044ca20c6cd227f61';
  if(bytes.length!==17443||hash(bytes)!==sha256)return deny();
  const config=JSON.parse(bytes.toString('utf8'));
  const labels=config.config.Labels;
  const metadata=JSON.parse(labels['io.buildpacks.builder.metadata']);
  const order=JSON.parse(labels['io.buildpacks.buildpack.order']);
  const genericPnpm=order.findIndex(({group})=>group.some(pack=>pack.id==='google.nodejs.pnpm')&&
    group.some(pack=>pack.id==='google.nodejs.functions-framework'));
  if(genericPnpm<0)return deny();
  const declaredGroup=Object.freeze(order[genericPnpm].group.map(pack=>Object.freeze({
    id:pack.id,optional:pack.optional===true,
    buildpackVersion:metadata.buildpacks.find(item=>item.id===pack.id).version
  })));
  return Object.freeze({
    evidence:Object.freeze({path,bytes:bytes.length,sha256}),
    architecture:config.architecture,os:config.os,user:config.config.User,
    stackId:labels['io.buildpacks.stack.id'],lifecycleVersion:metadata.lifecycle.version,
    builderCreatedBy:Object.freeze({...metadata.createdBy}),
    defaultRunImage:Object.freeze({reference:metadata.stack.runImage.image,digestPinned:false}),
    declaredBuildpacks:metadata.buildpacks.length,detectorGroups:order.length,
    genericPnpmGroup:Object.freeze({index:genericPnpm,buildpacks:declaredGroup}),
    actualDetectionQualified:false,runtimeAndDependenciesQualified:false,
    meaning:'Exact builder config evidence only. Buildpack versions are not Node/pnpm binary versions; createdBy is not the build executor helper. Detection and image/layer execution have not run.'
  });
}

function currentHelperImages(builder){
  // R19's six retained JSON documents are data, not executed image contents.
  // Bind each exact manifest to its config instead of trusting a moving tag.
  const pins=[
    ['pack','gcr.io/k8s-skaffold/pack',947,'221c0c0d9a90f46f108bb888a1da9e99c82ff631e8b1c63b0223ea951752bd53',2648,'24cd5754bdd1b8627deaf85db725bf0deca3d984c26de745ca1a0bd3bd7e069c'],
    ['docker','gcr.io/cloud-builders/docker',1084,'dccbdf9b7877dc1b66427d769a55fe9d82c21655a88301e5eba3d0754c76d146',3712,'d84a90f93ffaae2cb51be381cf5b42a458dcdb65f667df805a0f86bc700ad32b'],
    ['run','gcr.io/gae-runtimes/buildpacks/stacks/google-gae-22/run',2209,'e3c7be0ed4e74c65f839a62ca4e047ff015515bc1d52b323a22cba798cb3b2ad',10438,'50b14ee30728f98a37b54a6d310160022c270b9265fc1e21d7c2b4cfad2d6bf2']
  ];
  const images=Object.create(null);
  for(const [id,repository,manifestSize,manifestHash,configSize,configHash] of pins){
    const evidence=[];
    const read=(stage,size,sha256)=>{
      const path=`PAL_CONTROL/PACKAGE_6_GAP1_IMAGE_METADATA_2026_11_12_R19_${id}_${stage}.json`;
      const bytes=readFileSync(new URL('../'+path,import.meta.url));
      if(bytes.length!==size||hash(bytes)!==sha256)return deny();
      evidence.push(Object.freeze({path,bytes:size,sha256}));
      return JSON.parse(bytes.toString('utf8'));
    };
    const manifest=read('tag',manifestSize,manifestHash),config=read('config',configSize,configHash);
    if(manifest.schemaVersion!==2||manifest.config.digest!==`sha256:${configHash}`||
      manifest.config.size!==configSize||config.os!=='linux'||config.architecture!=='amd64')return deny();
    images[id]=Object.freeze({reference:`${repository}@sha256:${manifestHash}`,
      manifestDigest:`sha256:${manifestHash}`,configDigest:`sha256:${configHash}`,
      os:config.os,architecture:config.architecture,
      entrypoint:Object.freeze([...(config.config.Entrypoint??[])]),
      user:config.config.User??'',stackId:config.config.Labels?.['io.buildpacks.stack.id']??null,
      evidence:Object.freeze(evidence),imageExecuted:false,launchQualified:false});
  }
  if(!images.run.reference.startsWith(builder.defaultRunImage.reference+'@')||images.run.stackId!==builder.stackId)return deny();
  return Object.freeze(images);
}

function currentPackEntrypoint(){
  const path='PAL_CONTROL/PACKAGE_6_GAP1_PACK_SOURCE_2026_11_12_R20_ENTRYPOINT.txt';
  const bytes=readFileSync(new URL('../'+path,import.meta.url));
  const sha256='599915aa7eb39b2b9408a2329cdbf94dc9618df145029cacff666f14b2e6bdf7';
  if(bytes.length!==1837||hash(bytes)!==sha256)return deny();
  return Object.freeze({evidence:Object.freeze({path,bytes:bytes.length,sha256}),
    sourceReviewed:true,scriptExecuted:false,
    behavior:'If the first argument is an option or not found as a command, prepend pack; otherwise exec the supplied command. No download/install in this script.',
    qualification:'Script source only; no binary version/CLI option/lifecycle/runtime execution acceptance.'});
}

function explicitConfiguration(resources,images){
  // R08 supplies Build fields; R12 supplies pack build/network/publish and
  // Docker pull composition; R20 establishes the wrapper command handoff.
  // --run-image is a proposed explicit override. This helper does not prove
  // that option's acceptance by the retained pack binary or lifecycle.
  const packArgs=Object.freeze(['pack','build',resources.image,
    '--builder',PROSPECTIVE_UPLOAD_BUILDER.image,'--run-image',images.run.reference,
    '--lifecycle-image',TARGETED_UPLOAD_LIFECYCLE.reference,
    '--network','cloudbuild','--publish','--env','GOOGLE_NODE_RUN_SCRIPTS=']);
  const value=Object.freeze({
    steps:Object.freeze([
      Object.freeze({id:'build-targeted-upload',name:images.pack.reference,args:packArgs}),
      Object.freeze({id:'record-targeted-upload-image',name:images.docker.reference,
        args:Object.freeze(['pull',resources.image])})
    ]),
    // ALIGN-R06 identified the R05 failure: pack --publish had already created
    // the immutable tag before Cloud Build's images[] attempted a second push.
    // Keep pack as the only publisher and Docker pull as readback. A future
    // supervisor must obtain and associate the output digest separately.
    serviceAccount:resources.buildAccount,
    timeout:'900s',queueTtl:'300s',options:Object.freeze({logging:resources.logging,
      sourceProvenanceHash:Object.freeze(['SHA256'])})
  });
  const text=JSON.stringify(value,null,2)+'\n',bytes=Buffer.from(text);
  return Object.freeze({path:configPath,value,text,bytes:bytes.length,sha256:hash(bytes),
    publication:Object.freeze({publisher:'pack --publish',automaticCloudBuildPush:false,
      outputDigestFromBuildResults:false,registryDigestAssociationRequired:true,
      correctedConfigurationExecuted:false}),
    helperAndBuilderReferencesPinned:true,runImageOverridePinned:true,
    packOptionContractQualified:false,executorQualified:false,
    sourceGenerationQualified:false,loggingAuthorityQualified:false});
}

function snapshot(value,keys){
  if(value===null||typeof value!=='object'||![Object.prototype,null].includes(Object.getPrototypeOf(value)))return deny();
  const descriptors=Object.getOwnPropertyDescriptors(value),actual=Reflect.ownKeys(descriptors);
  if(actual.length!==keys.length||actual.some(key=>typeof key!=='string'||!keys.includes(key)))return deny();
  const result=Object.create(null);
  for(const key of keys){
    const d=descriptors[key];
    if(!d||!Object.hasOwn(d,'value')||!d.enumerable)return deny();
    result[key]=d.value;
  }
  return result;
}

export function buildTargetedUploadBuildRecipe(input=defaults){
  try{
    const options=snapshot(input,['resources','environment']);
    const resources=snapshot(options.resources,Object.keys(PROPOSED_TARGETED_UPLOAD_BUILD_RESOURCES));
    for(const [key,expected] of Object.entries(PROPOSED_TARGETED_UPLOAD_BUILD_RESOURCES)){
      if(resources[key]!==expected)return deny();
    }
    const env=snapshot(options.environment,['GOOGLE_NODE_RUN_SCRIPTS']);
    if(env.GOOGLE_NODE_RUN_SCRIPTS!=='')return deny();

    // Use the actual current correction and archive, never a caller's manifest.
    const {archive,manifest}=buildTargetedUploadSourceArchive();
    if(archive.length!==54751||manifest.gzip.sha256!==sourceDigest||hash(archive)!==sourceDigest)return deny();
    const packagePin=manifest.files.find(row=>row.path==='package.json');
    if(packagePin?.sha256!=='9c19369dda7912dc7542a26f55d7d67b1958b3613f767af692b245e3e42751ae')return deny();

    const builderConfiguration=currentBuilderConfiguration();
    const helperImages=currentHelperImages(builderConfiguration);
    const packEntrypoint=currentPackEntrypoint();
    const configuration=explicitConfiguration(resources,helperImages);
    // Future explicit config replaces --pack, which generated floating helpers.
    // Neither the local archive nor JSON is written or submitted by this module.
    const args=Object.freeze([
      'builds','submit',sourcePath,
      `--project=${project}`,'--region=us-central1','--account=jvpanettiere@gmail.com',
      `--service-account=${resources.buildAccount}`,
      `--gcs-source-staging-dir=${resources.sourceStaging}`,`--config=${configuration.path}`,
      '--timeout=900s','--async','--suppress-logs'
    ]);
    return Object.freeze({
      state:'SOURCE_ONLY_PROPOSED_BUILD_COMMAND_NOT_EXECUTABLE_OR_AUTHORIZED',
      executionReady:false,deploymentReady:false,resourcesObserved:false,authorityVerified:false,
      program:'gcloud',host:'FUTURE_QUALIFIED_LINUX_HOST_ONLY',args,
      resources:Object.freeze({...resources}),environment:Object.freeze({...env}),
      source:Object.freeze({path:sourcePath,bytes:54751,sha256:sourceDigest,files:manifest.files}),
      builder:PROSPECTIVE_UPLOAD_BUILDER,builderConfiguration,
      helperImages,lifecycleImage:TARGETED_UPLOAD_LIFECYCLE,packEntrypoint,configuration,commandFullyPinned:false,
      legacySubmissionPermitted:false,
      submissionMeaning:'The gcloud argument vector is historical preparation only. ALIGN-R04 established its missing create-only source precondition. Use the separately prepared REST supervisor after its own approval.',
      launch:Object.freeze({mode:'generic-package-start',target:'createPublicIntakeUploadV2',
        command:'functions-framework --source=. --target=createPublicIntakeUploadV2 --signature-type=http',
        functionBuildTransformRequested:false,applicationBuildScriptsRequested:false,runtimeQualified:false}),
      limits:Object.freeze({proposedBuildSeconds:900,proposedQueueSeconds:300,invocations:1,automaticResubmission:false}),
      missing:Object.freeze([
        'native pack --run-image/--lifecycle-image acceptance and helper/lifecycle compatibility; retained source alone is insufficient',
        'selected image compatibility and frozen dependency/lifecycle qualification',
        'source/destination absence, ownership, output preservation and explicit effective build/logging authority',
        'native create-only REST source-upload generation/receipt association',
        'bounded output, queue supervision, lost-create response handling and owned cancellation',
        'separate execution approval; no deployment or traffic authority'
      ])
    });
  }catch{return deny();}
}
