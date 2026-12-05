// Pure fixture helpers only. No SDK/network/environment/filesystem access.
// Choose representable persisted precision; never round a production timestamp
// or loosen the application's exact timestamp/receipt/ownership comparisons.
export const catalogFixtureLinkProvenance=Object.freeze({creatorUid:'p8-catalog-office',approvingUid:'p8-catalog-approver'});
export function catalogFixtureTimestamp(Timestamp,seconds,nanoseconds){
  if(typeof Timestamp!=='function'||!Number.isSafeInteger(seconds)||seconds<0||seconds>253402300799||
    !Number.isInteger(nanoseconds)||nanoseconds<0||nanoseconds>999999999||nanoseconds%1000!==0)throw Error('CATALOG_FIXTURE_TIMESTAMP_DENIED');
  return new Timestamp(seconds,nanoseconds);
}
export function classifyCatalogPrimaryFailure(error){
  try{
    const d=error&&typeof error==='object'?Object.getOwnPropertyDescriptor(error,'code'):null;
    const code=d&&Object.hasOwn(d,'value')?d.value:null;
    if(code==='unauthenticated')return 'UNAUTHENTICATED';
    if(code==='failed-precondition')return 'FAILED_PRECONDITION';
    if(code==='permission-denied')return 'PERMISSION_DENIED';
    if(code==='ERR_ASSERTION')return 'ASSERTION';
  }catch{}
  return 'OTHER';
}
