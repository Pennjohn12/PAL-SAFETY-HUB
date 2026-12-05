// Generated from the pure privacy classifier in functions/sensitive-ordinary-projection.js.
// Source parity is tested. This is a client privacy guard, never authorization.
'use strict';

const SENSITIVE_KEYS = new Set(['ssn','ssn4','last4ssn','ssnlast4','socialsecuritynumber',
  'w4form','payrollidfiles','payrollidnotes','bankaccount','bankaccountnumber','bankaccountno',
  'routingnumber','routingno','bankroutingnumber','accountnumber','directdeposit','iban','swiftcode',
  'salary','hourlyrate','payrate','grosspay','netpay']);
const SENSITIVE_FORMS = new Set(['dailypayroll','weeklypayroll','payroll','payrollid','w4',
  'w4payrollform','socialsecuritycard','driverlicensephotoid','additionalpayrolliddocument']);
const normalize = key => key.toLowerCase().replace(/[^a-z0-9]/g, '');
function structuredSensitive(value,depth=0,budget={nodes:0},seen=new Set()) {
  if(++budget.nodes>10000||depth>12) return true;
  if(value===null||['string','boolean','number'].includes(typeof value)) return false;
  if(typeof value!=='object'||seen.has(value)) return true;
  seen.add(value);
  if(![Object.prototype,null,Array.prototype].includes(Object.getPrototypeOf(value))) return true;
  for(const key of Reflect.ownKeys(value)) {
    if(Array.isArray(value)&&key==='length')continue;
    if(typeof key!=='string'||SENSITIVE_KEYS.has(normalize(key))) return true;
    const descriptor=Object.getOwnPropertyDescriptor(value,key);
    if(!descriptor?.enumerable||!Object.hasOwn(descriptor,'value')||structuredSensitive(descriptor.value,depth+1,budget,seen))return true;
  }
  seen.delete(value);return false;
}
function isSensitiveOrdinaryRecord(row) {
  try {
    if(!row||![Object.prototype,null].includes(Object.getPrototypeOf(row)))return true;
    for(const key of Reflect.ownKeys(row))if(typeof key!=='string'||SENSITIVE_KEYS.has(normalize(key)))return true;
    for(const key of ['formKey','sourcePageId','formTitle'])if(Object.hasOwn(row,key)) {
      const d=Object.getOwnPropertyDescriptor(row,key);
      if(!d?.enumerable||!Object.hasOwn(d,'value')||typeof d.value!=='string'||SENSITIVE_FORMS.has(normalize(d.value)))return true;
    }
    for(const key of ['documentData','boundedFormPayload'])if(Object.hasOwn(row,key)) {
      const d=Object.getOwnPropertyDescriptor(row,key);
      if(!d?.enumerable||!Object.hasOwn(d,'value')||structuredSensitive(d.value))return true;
    }
    return false;
  }catch{return true;}
}

export {isSensitiveOrdinaryRecord};
