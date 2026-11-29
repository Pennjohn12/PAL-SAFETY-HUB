import test from 'node:test';
import assert from 'node:assert/strict';
import {buildTargetedUploadBuildRecipe,PROPOSED_TARGETED_UPLOAD_BUILD_RESOURCES as resources} from '../tools/package6-targeted-upload-build-recipe.mjs';

const valid=()=>({resources:{...resources},environment:{GOOGLE_NODE_RUN_SCRIPTS:''}});
const rejected=input=>assert.throws(()=>buildTargetedUploadBuildRecipe(input),/^Error: P6_TARGETED_UPLOAD_BUILD_RECIPE_DENIED$/);

test('actual archive composes with one explicit build-only argument vector and retains unqualified state',()=>{
  const plan=buildTargetedUploadBuildRecipe();
  assert.deepEqual(plan.args.slice(0,2),['builds','submit']);
  assert.equal(plan.source.files.length,11);
  assert.equal(plan.source.sha256,'37976d7478c829adbe8c2bcef3edf8003d02ede5a3c5c77f6f77583c862d35b9');
  assert.equal(plan.source.bytes,54751);
  assert.equal(plan.args[2],plan.source.path);
  const flags=new Map(plan.args.slice(3).map(arg=>{const at=arg.indexOf('=');return at<0?[arg,true]:[arg.slice(0,at),arg.slice(at+1)];}));
  assert.equal(flags.size,plan.args.length-3);
  assert.equal(flags.get('--project'),'pal-safety-hub-staging');
  assert.equal(flags.get('--region'),'us-central1');
  assert.equal(flags.get('--timeout'),'900s');
  for(const flag of ['--async','--suppress-logs'])assert.equal(flags.get(flag),true);
  assert.equal(flags.get('--gcs-source-staging-dir'),resources.sourceStaging);
  assert.equal(flags.has('--gcs-log-dir'),false);
  assert.equal(flags.get('--service-account'),resources.buildAccount);
  assert.equal(flags.has('--pack'),false);assert.equal(flags.has('--no-cache'),false);
  assert.equal(flags.get('--config'),plan.configuration.path);
  const build=JSON.parse(plan.configuration.text);
  assert.deepEqual(build,plan.configuration.value);
  assert.equal(build.serviceAccount,resources.buildAccount);
  assert.equal(build.timeout,'900s');assert.equal(build.queueTtl,'300s');
  assert.deepEqual(build.options,{logging:'CLOUD_LOGGING_ONLY',sourceProvenanceHash:['SHA256']});
  assert.equal(Object.hasOwn(build,'logsBucket'),false);
  assert.equal(Object.hasOwn(build,'images'),false);
  assert.deepEqual(plan.configuration.publication,{publisher:'pack --publish',automaticCloudBuildPush:false,
    outputDigestFromBuildResults:false,registryDigestAssociationRequired:true,correctedConfigurationExecuted:false});
  assert.equal(resources.image,'us-central1-docker.pkg.dev/pal-safety-hub-staging/pal-reviewed-releases/pal-p6-targeted-upload:source-37976d7478c829ad');
  assert.equal(build.steps.length,2);
  const [packStep,dockerStep]=build.steps;
  assert.equal(packStep.name,plan.helperImages.pack.reference);
  assert.deepEqual(packStep.args,['pack','build',resources.image,'--builder',plan.builder.image,
    '--run-image',plan.helperImages.run.reference,'--lifecycle-image',plan.lifecycleImage.reference,
    '--network','cloudbuild','--publish','--env','GOOGLE_NODE_RUN_SCRIPTS=']);
  assert.equal(dockerStep.name,plan.helperImages.docker.reference);
  assert.deepEqual(dockerStep.args,['pull',resources.image]);
  for(const step of build.steps){
    assert.match(step.name,/@sha256:[a-f0-9]{64}$/);
    for(const field of ['script','entrypoint','allowFailure','allowExitCodes','secretEnv','volumes'])assert.equal(Object.hasOwn(step,field),false);
  }
  assert.equal(plan.configuration.packOptionContractQualified,false);
  assert.equal(plan.configuration.executorQualified,false);
  assert.equal(plan.configuration.sourceGenerationQualified,false);
  assert.equal(plan.configuration.loggingAuthorityQualified,false);
  assert.equal(plan.packEntrypoint.sourceReviewed,true);assert.equal(plan.packEntrypoint.scriptExecuted,false);
  for(const key of ['executionReady','deploymentReady','resourcesObserved','authorityVerified'])assert.equal(plan[key],false);
  assert.equal(plan.launch.runtimeQualified,false);assert.equal(plan.launch.functionBuildTransformRequested,false);
  assert.equal(plan.launch.target,'createPublicIntakeUploadV2');
  assert.ok(plan.missing.some(value=>value.includes('queue supervision')));
  const config=plan.builderConfiguration;
  assert.equal(config.evidence.sha256,'d60c8d0bd9547937b8004d76a0b3bef825f1de859b5a7ec044ca20c6cd227f61');
  assert.equal(config.evidence.bytes,17443);
  assert.equal(config.architecture,'amd64');assert.equal(config.os,'linux');
  assert.equal(config.stackId,'google.gae.22');assert.equal(config.user,'33:33');
  assert.equal(config.lifecycleVersion,'0.21.14');
  assert.equal(config.defaultRunImage.reference,'gcr.io/gae-runtimes/buildpacks/stacks/google-gae-22/run');
  assert.equal(config.defaultRunImage.digestPinned,false);
  assert.equal(config.actualDetectionQualified,false);assert.equal(config.runtimeAndDependenciesQualified,false);
  assert.equal(config.declaredBuildpacks,19);assert.equal(config.detectorGroups,32);
  assert.equal(config.genericPnpmGroup.index,27);
  assert.deepEqual(config.genericPnpmGroup.buildpacks.map(pack=>[pack.id,pack.optional]),[
    ['google.nodejs.runtime',false],['google.utils.archive-source',true],['google.nodejs.pnpm',false],
    ['google.nodejs.functions-framework',true],['google.config.entrypoint',true],['google.utils.label-image',false]
  ]);
  assert.equal(config.genericPnpmGroup.buildpacks.find(pack=>pack.id==='google.nodejs.pnpm').buildpackVersion,'0.1.1');
  const images=plan.helperImages;
  assert.equal(images.pack.reference,'gcr.io/k8s-skaffold/pack@sha256:221c0c0d9a90f46f108bb888a1da9e99c82ff631e8b1c63b0223ea951752bd53');
  assert.equal(images.docker.reference,'gcr.io/cloud-builders/docker@sha256:dccbdf9b7877dc1b66427d769a55fe9d82c21655a88301e5eba3d0754c76d146');
  assert.equal(images.run.reference,config.defaultRunImage.reference+'@sha256:e3c7be0ed4e74c65f839a62ca4e047ff015515bc1d52b323a22cba798cb3b2ad');
  assert.equal(images.run.stackId,config.stackId);
  assert.deepEqual(images.pack.entrypoint,['/bin/sh','/entrypoint.sh']);
  for(const image of Object.values(images)){
    assert.equal(image.imageExecuted,false);assert.equal(image.launchQualified,false);
    assert.equal(image.evidence.length,2);
    assert.equal(image.configDigest,'sha256:'+image.evidence[1].sha256);
  }
  // Exact references in a proposed Build body are not CLI/runtime acceptance.
  assert.equal(plan.commandFullyPinned,false);
  assert.ok(plan.missing.some(value=>value.includes('--run-image/--lifecycle-image')));
  assert.equal(plan.legacySubmissionPermitted,false);
  assert.equal(plan.lifecycleImage.imageExecuted,false);
  assert.equal(plan.lifecycleImage.reference,'docker.io/buildpacksio/lifecycle@sha256:ab9758c4ed750f3549fe6ad98152aeaeda51879a5ddd0b3231baea439fb88926');
});

test('function transforms, app scripts, activation, secrets and arbitrary extra flags cannot enter the build',()=>{
  for(const name of ['GOOGLE_FUNCTION_TARGET','GOOGLE_FUNCTION_SOURCE','GOOGLE_ENTRYPOINT','NODE_OPTIONS',
    'PAL_P6_UPLOAD_ACTIVATION_MODE','GOOGLE_APPLICATION_CREDENTIALS','CI','UNKNOWN_CACHE_FLAG']){
    // The upstream detector treats an empty function-target value as present.
    for(const value of ['', 'unapproved']){const input=valid();input.environment[name]=value;rejected(input);}
  }
  for(const value of ['build','start','true',null,{},undefined]){
    const input=valid();input.environment.GOOGLE_NODE_RUN_SCRIPTS=value;rejected(input);
  }
  for(const name of ['extraArgs','config','source','executor','builds','cleanup'])rejected({...valid(),[name]:'unapproved'});
});

test('wrong project, runtime/default identity, changed image, source or logging policy deny',()=>{
  const previousDestination=valid();
  previousDestination.resources.image=resources.image.replace('/pal-reviewed-releases/','/gcf-artifacts/');
  rejected(previousDestination);
  for(const name of Object.keys(resources)){
    const differentDestination=resources[name].includes('staging')?resources[name].replace('staging','production'):resources[name]+'-other';
    for(const value of ['',null,resources[name]+'\n--config=other',differentDestination]){
      const input=valid();input.resources[name]=value;rejected(input);
    }
  }
  for(const account of ['projects/pal-safety-hub-staging/serviceAccounts/353920863212-compute@developer.gserviceaccount.com',
    'projects/pal-safety-hub-staging/serviceAccounts/pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com']){
    const input=valid();input.resources.buildAccount=account;rejected(input);
  }
});

test('caller accessors and hidden options deny; prepared values are immutable independent copies',()=>{
  let reads=0;const input=valid();
  Object.defineProperty(input.environment,'GOOGLE_NODE_RUN_SCRIPTS',{enumerable:true,get(){reads++;throw Error('PRIVATE');}});
  rejected(input);assert.equal(reads,0);
  const hidden=valid();Object.defineProperty(hidden,'extraArgs',{value:[],enumerable:false});rejected(hidden);
  rejected({...valid(),[Symbol('extra')]:true});
  rejected(new Proxy({}, {getPrototypeOf(){throw Error('PRIVATE');}}));
  const proposed=valid(),plan=buildTargetedUploadBuildRecipe(proposed);
  proposed.resources.image='changed';proposed.environment.GOOGLE_NODE_RUN_SCRIPTS='start';
  assert.equal(plan.resources.image,resources.image);assert.equal(plan.environment.GOOGLE_NODE_RUN_SCRIPTS,'');
  assert.throws(()=>plan.args.push('deploy'),TypeError);
  assert.throws(()=>{plan.resources.image='changed';},TypeError);
  assert.throws(()=>{plan.builderConfiguration.defaultRunImage.digestPinned=true;},TypeError);
  assert.throws(()=>{plan.builderConfiguration.genericPnpmGroup.buildpacks[0].optional=true;},TypeError);
  assert.throws(()=>{plan.helperImages.pack.reference='gcr.io/k8s-skaffold/pack:latest';},TypeError);
  assert.throws(()=>plan.helperImages.pack.entrypoint.push('unapproved'),TypeError);
  assert.throws(()=>{plan.helperImages.run.evidence[0].sha256='changed';},TypeError);
  assert.throws(()=>plan.configuration.value.steps[0].args.push('--trust-builder'),TypeError);
  assert.throws(()=>{plan.configuration.value.options.logging='NONE';},TypeError);
});
