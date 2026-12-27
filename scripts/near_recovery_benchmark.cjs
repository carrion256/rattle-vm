'use strict';

// Local NEAR sandbox only. Measure complete state-mode calls, not VM cycles.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { Worker } = require('near-workspaces');

const [size, speed, dir] = process.argv.slice(2);
const reps = Number(process.env.RATTLE_BENCH_REPS ?? 5);
assert(Number.isSafeInteger(reps) && reps >= 3 && reps % 2 === 1, 'need odd reps >= 3');
const install = fs.readFileSync(path.join(dir, 'install.bin'));
const call = fs.readFileSync(path.join(dir, 'call.bin'));
const expected = '0000000000000000000000002c7536e3605d9c16a7a3d7b1898e529396a65c23';
const gas = 300_000_000_000_000n;

function output(tx) {
  const status = tx.result.status;
  assert.equal(typeof status.SuccessValue, 'string', JSON.stringify(status));
  return Buffer.from(status.SuccessValue, 'base64').toString('hex');
}

async function measure(root, wasm) {
  const bytes = fs.statSync(wasm).size;
  assert(bytes <= 4_000_000, `over 4 MB: ${wasm}`);
  const contract = await root.devDeploy(wasm);
  const id = contract.accountId;
  assert.equal(output(await contract.callRaw(id, '__vm_install', install, { gas })), '');
  const recovery = await sample(root, id, 'call', call, expected);
  const control = await sample(root, id, 'rattle_run', {}, '2a00000000000000');
  return { bytes, recovery, control };
}

async function sample(root, id, method, args, answer) {
  const samples = [];
  for (let i = 0; i < reps; i++) {
    const tx = await root.callRaw(id, method, args, { gas });
    assert.equal(output(tx), answer, `${id}: ${method} #${i + 1}`);
    const burnt = Number(tx.gas_burnt); // transaction + all receipts
    assert(Number.isSafeInteger(burnt) && burnt > 0);
    samples.push(burnt);
  }
  const medianGas = [...samples].sort((a, b) => a - b)[Math.floor(reps / 2)];
  return { samples, medianGas };
}

(async () => {
  const worker = await Worker.init({ network: 'sandbox' });
  try {
    const baseline = await measure(worker.rootAccount, size);
    const candidate = await measure(worker.rootAccount, speed);
    const winner = candidate.recovery.medianGas < baseline.recovery.medianGas ? 'speed' : 'size';
    console.log(JSON.stringify({ expected, size: baseline, speed: candidate, winner }, null, 2));
  } finally {
    await worker.tearDown();
  }
})().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
