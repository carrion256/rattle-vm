'use strict';

// Local Sandbox only. Charge the transaction and all receipts, not installation.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { Worker } = require('near-workspaces');
const dir = process.argv[2];
const read = name => fs.readFileSync(path.join(dir, name));
const gas = 300_000_000_000_000n;
const vectors = {
  empty: 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
  abc: '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45',
  max: '1d48ffeb4fbf7d6c3aa978e9b339c77c7dd1d314bfb419c6cb1df8a6fc0c0f3e',
};

function output(tx) {
  const status = tx.result.status;
  assert.equal(typeof status.SuccessValue, 'string', JSON.stringify(status));
  return Buffer.from(status.SuccessValue, 'base64').toString('hex');
}

async function measure(root, name) {
  const wasm = read(name + '/rattle_near.wasm');
  assert(wasm.length <= 4_000_000, name + ' exceeds 4 MB');
  const contract = await root.devDeploy(wasm);
  const id = contract.accountId;
  for (const file of ['install.bin', 'control-install.bin']) {
    assert.equal(output(await contract.callRaw(id, '__vm_install', read(file), { gas })), '');
  }
  const result = { bytes: wasm.length };
  for (const [key, answer] of Object.entries({ return42: '2a00000000000000', ...vectors, padded: vectors.empty })) {
    const control = key === 'return42';
    const args = control ? {} : read(key + '.bin');
    const samples = [];
    for (let i = 0; i < 5; i++) {
      const tx = await root.callRaw(id, control ? 'rattle_run' : 'call', args, { gas });
      assert.equal(output(tx), answer, name + ': ' + key);
      const burnt = Number(tx.gas_burnt);
      assert(Number.isSafeInteger(burnt) && burnt > 0);
      samples.push(burnt);
    }
    const median = [...samples].sort((a, b) => a - b)[2];
    result[key] = { samples, median };
    if (!control) result[key].aboveControl = median - result.return42.median;
  }
  return result;
}

(async () => {
  // Check the actual ABI payload, including the length word (CallRequestV1 §4).
  const max = Buffer.alloc(16384, 0x42);
  for (const [key, payload] of Object.entries({ empty: Buffer.alloc(0), abc: Buffer.from('abc'), max, padded: max })) {
    const call = read(key + '.bin');
    assert.equal(call.readUInt32LE(38), payload.length);
    assert.deepEqual(call.subarray(42), payload);
  }
  const worker = await Worker.init({ network: 'sandbox' });
  try {
    const baseline = await measure(worker.rootAccount, 'baseline');
    const candidate = await measure(worker.rootAccount, 'candidate');
    console.log(JSON.stringify({ vectors, baseline, candidate }, null, 2));
    for (const key of Object.keys(vectors)) {
      assert(candidate[key].median < baseline[key].median, key + ': no strict median gain');
    }
  } finally {
    await worker.tearDown();
  }
})().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
