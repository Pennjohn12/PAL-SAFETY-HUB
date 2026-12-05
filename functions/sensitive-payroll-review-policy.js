'use strict';

const fail=()=>{throw Error('SENSITIVE_PAYROLL_RECORD_DENIED');};
function fields(value,allowed,required=allowed){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value)))return fail();
  const keys=Reflect.ownKeys(value);
  if(keys.some(k=>typeof k!=='string'||!allowed.includes(k))||required.some(k=>!keys.includes(k)))return fail();
  return Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(value,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,d.value];}));
}
function text(v,max){if(typeof v!=='string'||v.length>max)return fail();return v;}
function copyPayrollReviewRecord(id,row){
  // Read only the new private daily-payroll schema. Never surface unknown file
  // metadata, legacy W-4s, banking payloads or caller-selected collections.
  if(typeof id!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(id)||/[\r\n]/.test(id)||!row||row.formKey!=='daily-payroll'
    ||typeof row.projectId!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(row.projectId)
    ||/[\r\n]/.test(row.projectId)||typeof row.workDate!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(row.workDate)
    ||new Date(row.workDate+'T00:00:00.000Z').toISOString().slice(0,10)!==row.workDate)return fail();
  const names=['date','jobNumber','foreman','weekOf','address','printedName','dateSigned','signature','rows','totals','dailyAccessMaster','notes'];
  const d=fields(row.documentData,names),out={};
  for(const name of names.filter(k=>!['rows','totals','dailyAccessMaster'].includes(k)))out[name]=text(d[name],name==='signature'?200000:2000);
  if(d.dailyAccessMaster!==true||!Array.isArray(d.rows)||Object.getPrototypeOf(d.rows)!==Array.prototype||d.rows.length>150||Reflect.ownKeys(d.rows).length!==d.rows.length+1)return fail();
  out.dailyAccessMaster=true;
  out.rows=Array.from({length:d.rows.length},(_,i)=>{
    const descriptor=Object.getOwnPropertyDescriptor(d.rows,String(i));if(!descriptor?.enumerable||!Object.hasOwn(descriptor,'value'))return fail();
    const r=fields(descriptor.value,['row','workerName','luNumber','ssnLast4','role','timeIn','timeOut','regularHours','overtimeHours','totalHours','signature','source','dailyAccessSubmissionId']);
    if(r.row!==i+1||!/^\d{4}$/.test(text(r.ssnLast4,4))||r.source!=='daily-access'||!/^[a-f0-9]{64}$/.test(text(r.dailyAccessSubmissionId,64)))return fail();
    for(const k of ['workerName','luNumber','role','timeIn','timeOut','regularHours','overtimeHours','totalHours','signature'])text(r[k],k==='signature'?120:160);
    return Object.freeze({...r});
  });
  out.totals=fields(d.totals,['regularHours','overtimeHours','totalHours']);
  for(const value of Object.values(out.totals))if(typeof value!=='number'||!Number.isFinite(value)||value<0||value>2700)return fail();
  if(Buffer.byteLength(JSON.stringify(out))>400000)return fail();
  Object.freeze(out.rows);Object.freeze(out.totals);
  return Object.freeze({id,projectId:row.projectId,workDate:row.workDate,documentData:Object.freeze(out)});
}
module.exports={copyPayrollReviewRecord};
