import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import path from 'node:path';

const repo=path.resolve(import.meta.dirname,'..');
const read=name=>readFileSync(path.join(repo,name));
const text=name=>read(name).toString('utf8');
const sha=name=>createHash('sha256').update(read(name)).digest('hex');

test('v2 durable inventory artifacts are exact and v1 provenance is preserved',()=>{
  const expected={
    'tools/package8-staging-readonly-inventory-v2.sh':'b9c3bd537e4e0f91e67e0d9ee7e111205a08f5b6a7718e0bc3680999b908de47',
    'tools/package8-inventory-diagnostic-protocol.sh':'3bdf076bd828f9c9c313f470a8725e89e4fe90ed918f9a601bcf73618d0f07b0',
    'tools/package8-inventory-durable-v2-wrapper.sh':'e85619c7346ffaebcecd94aa7a1cae986f3c852d08da8e7bb980b0351faa851d',
    'tools/package8-inventory-durable-v2-readback.sh':'3db93bd6f7cdd826fdd0ebea890f5f55db983064d25411809cb6731be1403bb0',
    'tools/package8-inventory-durable-v2-diagnostic-readback.sh':'a58d035c40b683560cd3007f74f2f41ff78da7d6c0aef4722990eef62a0465c7',
    'tools/package8-staging-readonly-inventory.sh':'9cc5aeb9042166284f722032339d46014e66c9047ae618a680607f8e6ffe43e9',
    'tools/package8-inventory-durable-wrapper.sh':'b68d8a6d2bcba44a431bf52f2fbb46ae7e2667c14de95ffa1ebb7c49a21c5a76',
    'tools/package8-inventory-durable-readback.sh':'edaa138d2cd883cae34e4e9fc28cb150b19f76d6d124418e261bb190049ba22f',
  };
  for(const [name,digest] of Object.entries(expected)) assert.equal(sha(name),digest,name);
});

test('v2 boundary is one-shot read-only and cannot mutate cloud or v1 evidence',()=>{
  const wrapper=text('tools/package8-inventory-durable-v2-wrapper.sh');
  const source=text('tools/package8-staging-readonly-inventory-v2.sh');
  const readbacks=[text('tools/package8-inventory-durable-v2-readback.sh'),text('tools/package8-inventory-durable-v2-diagnostic-readback.sh')];
  assert.match(wrapper,/\.pal-p8-inventory-evidence-v2-6893b6a/);
  assert.doesNotMatch(wrapper,/evidence-f940ae9/);
  assert.match(wrapper,/\[\[ ! -e "\$EVIDENCE" && ! -L "\$EVIDENCE" \]\]/);
  assert.match(wrapper,/PAL_P8_DIAGNOSTIC_MODE=fixed-fd3/);
  assert.match(source,/readonly STAGING_PROJECT='pal-safety-hub-staging'/);
  assert.match(source,/readonly PRODUCTION_PROJECT='pal-safety-hub'/);
  const all=[wrapper,source,...readbacks].join('\n');
  assert.doesNotMatch(all,/add-iam-policy-binding|remove-iam-policy-binding|\bdeploy\b|set-traffic|services enable|service-accounts keys create|auth users|firestore (documents|databases).*?(delete|update|create)|storage (objects|rm|cp)/i);
  for(const rb of readbacks) assert.doesNotMatch(rb,/\bgcloud\b|\bfirebase\b|\bcurl\b|\bwget\b/);
});

test('diagnostic success is conjunctive with parser success and empty stderr',()=>{
  const wrapper=text('tools/package8-inventory-durable-v2-wrapper.sh');
  for(const marker of ['child -eq 0','capture -eq 0','! -s "$EVIDENCE/stderr"','DIAGNOSTIC_COMPLETE_SUCCESS','P8_INVENTORY_PARSE_PASS']) assert.ok(wrapper.includes(marker),marker);
  assert.match(wrapper,/head -c \$\(\(DIAGNOSTIC_LIMIT\+1\)\)/);
  assert.match(wrapper,/for pair in stdout:\$OUTPUT_LIMIT stderr:\$OUTPUT_LIMIT diagnostic\.raw:\$DIAGNOSTIC_LIMIT/);
});
