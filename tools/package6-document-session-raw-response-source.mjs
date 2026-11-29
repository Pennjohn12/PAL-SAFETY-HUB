// Inert codec for the EXISTING session contract's {status, locationHeaders}.
// No SDK/HTTP construction, getters, proxy methods, dispatch or journal writes.
// Retained node-fetch consumes IncomingMessage.rawHeaders BEFORE constructing
// its proxied Headers. A future attested transport must capture that original
// array and associate it with the exact request and returned Response. Passing
// caller-supplied data here is not native provenance or execution authority.
import {types} from 'node:util';

export const DOCUMENT_SESSION_RAW_RESPONSE_SOURCE = Object.freeze({
  nodeFetchIndexSha256: 'e0a76062a308610126191bb288925470a2fb84fbbe5c913b444165d64fd9c4b5',
  nodeFetchHeadersSha256: 'eeed838f73cfb5915df245da11c9450134d14529acab3ffa5307c48ca2f9f39e',
  maxHeaderPairs: 32,
  maxHeaderBytes: 16384,
  maxValueBytes: 8192,
  status: 200, // Existing bounded fixture expectation, not general HTTP acceptance.
  nativeQualified: false,
  executionReady: false,
  ownershipCredit: false,
  cleanupReady: false
});
const limits = DOCUMENT_SESSION_RAW_RESPONSE_SOURCE;
const deny = () => {throw Error('P6_DOCUMENT_SESSION_RAW_RESPONSE_DENIED');};
function ordinary(value) {
  if (!value || typeof value !== 'object' || types.isProxy(value)) deny();
}
function own(value, key) {
  const d = Object.getOwnPropertyDescriptor(value, key);
  if (!d?.enumerable || !Object.hasOwn(d, 'value')) deny();
  return d.value;
}

export function projectDocumentSessionRawResponse(input) {
  ordinary(input);
  if (![Object.prototype, null].includes(Object.getPrototypeOf(input))) deny();
  const keys = Reflect.ownKeys(input);
  if (keys.length !== 2 || !keys.includes('status') || !keys.includes('rawHeaders')) deny();
  const status = own(input, 'status'), raw = own(input, 'rawHeaders');
  if (status !== limits.status) deny();
  ordinary(raw);
  if (!Array.isArray(raw) || Object.getPrototypeOf(raw) !== Array.prototype) deny();
  const count = Object.getOwnPropertyDescriptor(raw, 'length')?.value;
  if (!Number.isInteger(count) || count < 2 || count % 2 || count > limits.maxHeaderPairs * 2) deny();
  if (Reflect.ownKeys(raw).length !== count + 1) deny();
  let bytes = 0, location = null;
  for (let i = 0; i < count; i += 2) {
    const name = own(raw, String(i)), value = own(raw, String(i + 1));
    // Validate ALL pairs before selecting Location. Unlike fromRawHeaders,
    // never silently discard malformed fields or coerce attacker objects.
    if (typeof name !== 'string' || !name.length || name.length > 256
      || !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)
      || typeof value !== 'string' || value.length > limits.maxValueBytes
      || /[^\t\x20-\x7e\x80-\xff]/.test(value)) deny();
    // Conservative UTF-8 size plus separator/CRLF; raw Node fields are Latin-1.
    bytes += Buffer.byteLength(name) + Buffer.byteLength(value) + 4;
    if (bytes > limits.maxHeaderBytes || Buffer.byteLength(value) > limits.maxValueBytes) deny();
    if (name.toLowerCase() === 'location') {
      if (location !== null) deny(); // Includes identical/case-varied duplicates.
      location = Object.freeze({name, value});
    }
  }
  if (location === null) deny();
  // Session URI validity and exact returned-URI association remain the existing
  // contract's job. No response/body/header data is returned in diagnostics.
  return Object.freeze({status, locationHeaders: Object.freeze([location])});
}
