// Source-only successor: retain every reference pre/post and await check.
import {createHash} from 'node:crypto';
import {buildDocumentJourneyR02OwnedSource} from './package6-document-journey-r02-owned-source.mjs';
const hash=value=>createHash('sha256').update(value).digest('hex');
const pin='00d2ac9165bbde1bd376460f9bcbbe8949b48e45d59156525e2f8319959c120b';
export function buildDocumentJourneyAdjacentOwnedSource(read=()=>buildDocumentJourneyR02OwnedSource().source){
 const input=read();if(typeof input!=='string'||Buffer.byteLength(input)!==8686||hash(input)!==pin)throw Error('P6_ADJACENT_OWNED_PIN');
 let source=input;
 for(const [before,after] of [
  ['scope();const ref=reference(path),snap=await','const ref=reference(path),snap=await'],
  ['for(const row of actor.rows){scope();if(Reflect.apply(create,write,[reference(row.path),row.data])','for(const row of actor.rows){if(Reflect.apply(create,write,[reference(row.path),row.data])']
 ]){if(source.split(before).length!==2)throw Error('P6_ADJACENT_OWNED_SHAPE');source=source.replace(before,after);}
 return Object.freeze({source,manifest:Object.freeze({inputSha256:pin,inputBytes:8686,sourceSha256:hash(source),sourceBytes:Buffer.byteLength(source),removedCallSites:2,savedWalksPerThreeRowRead:3,savedWalksPerThreeActorCreate:3,savedWalksCompleteJourney:12,cacheVerdictsAcrossAwait:false,deadlineChanged:false,nativeQualified:false,executionReady:false})});
}
