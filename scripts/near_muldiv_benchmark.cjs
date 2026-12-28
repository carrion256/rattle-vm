'use strict';

// Local Sandbox, docs/design/syscalls-v1.md §4.11. Measure transaction + receipts.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { Worker } = require('near-workspaces');
const dir = process.argv[2];
const read = file => fs.readFileSync(path.join(dir, file));
const gas = 300_000_000_000_000n;
const word = n => Buffer.from(n.toString(16).padStart(64, '0'), 'hex');
const max = (1n << 256n) - 1n;
const cases = [
  ['floor', 'floor', max, 2n, 7n],
  ['ceil', 'ceil', max, 2n, 7n],
  ['divZero', 'floor', max, 2n, 0n],
  ['overflow', 'floor', max, 2n, 1n],
];

function output(tx) {
  const status = tx.result.status;
  assert.equal(typeof status.SuccessValue, 'string', JSON.stringify(status));
  return Buffer.from(status.SuccessValue, 'base64');
}

function vector(mode, a, y, d) {
  const input = Buffer.concat([word(a), word(y), word(d)]);
  const args = Buffer.concat([read(mode + '.header'), Buffer.from([96, 0, 0, 0]), input]);
  const q = d && (a * y + (mode === 'ceil' ? d - 1n : 0n)) / d;
  const status = !d ? 1 : q > max ? 2 : 0;
  const expected = status ? input.subarray(0, 32 + status) : word(q);
  return { args, status, expected };
}

async function measure(root, name) {
  const wasm = read(name + '/rattle_near.wasm');
  assert(wasm.length > 0 && wasm.length <= 4_000_000, name + ': invalid Wasm size');
  const contract = await root.devDeploy(wasm);
  const id = contract.accountId;
  for (const mode of ['floor', 'ceil']) {
    const tx = await contract.callRaw(id, '__vm_install', read(mode + '.install'), { gas });
    assert.equal(output(tx).length, 0);
  }
  const result = { bytes: wasm.length };
  for (const [key, mode, a, y, d] of cases) {
    const { args, status, expected } = vector(mode, a, y, d);
    const samples = [];
    for (let i = 0; i < 5; i++) {
      const tx = await root.callRaw(id, 'call', args, { gas });
      assert.deepEqual(output(tx), expected, name + ': ' + key);
      const burnt = Number(tx.gas_burnt);
      assert(Number.isSafeInteger(burnt) && burnt > 0);
      samples.push(burnt);
    }
    result[key] = { status, samples, median: [...samples].sort((a, b) => a - b)[2] };
  }
  return result;
}

(async () => {
  const worker = await Worker.init({ network: 'sandbox' });
  try {
    const baseline = await measure(worker.rootAccount, 'baseline');
    const candidate = await measure(worker.rootAccount, 'candidate');
    console.log(JSON.stringify({ run: path.basename(dir), baseline, candidate }, null, 2));
    for (const [key] of cases) {
      assert(candidate[key].median < baseline[key].median, key + ': no strict median gain');
    }
  } finally {
    await worker.tearDown();
  }
})().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
