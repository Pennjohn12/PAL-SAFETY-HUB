'use strict';
const fs=require('node:fs');
const path=require('node:path');
const allowed=Object.freeze({'firebase-admin':'12.7.0','@google-cloud/firestore':'7.7.0'});
function contained(candidate,workspace){
  const real=fs.realpathSync(candidate),relative=path.relative(workspace,real);
  if(relative===''||relative.startsWith(`..${path.sep}`)||path.isAbsolute(relative))throw Error('FROZEN_DEPENDENCY_INVALID');
  return real;
}
function resolveFrozenPackage(depsRoot,packageName){
  try{
    if(typeof depsRoot!=='string'||!path.isAbsolute(depsRoot)||!Object.hasOwn(allowed,packageName))throw Error('FROZEN_DEPENDENCY_INVALID');
    const workspace=fs.realpathSync(path.dirname(depsRoot));
    const packageRoot=path.join(depsRoot,'node_modules',packageName);
    const manifest=contained(path.join(packageRoot,'package.json'),workspace);
    const value=JSON.parse(fs.readFileSync(manifest,'utf8'));
    if(!value||value.version!==allowed[packageName])throw Error('FROZEN_DEPENDENCY_INVALID');
    return contained(require.resolve(packageRoot),workspace);
  }catch{throw Error('FROZEN_DEPENDENCY_INVALID');}
}
module.exports=Object.freeze({resolveFrozenPackage});
