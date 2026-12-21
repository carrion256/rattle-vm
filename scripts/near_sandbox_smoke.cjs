const fs = require('fs');
const { Worker } = require('near-workspaces');

const wasmPath = process.env.RATTLE_NEAR_WASM;
if (!wasmPath) {
  throw new Error('RATTLE_NEAR_WASM is required');
}
const expectedOutput = Buffer.from([42, 0, 0, 0, 0, 0, 0, 0]); // return42 word, little-endian

(async () => {
  const worker = await Worker.init();
  try {
    const contract = await worker.rootAccount.devDeploy(wasmPath);

    const view = await contract.viewRaw('view', {});
    const viewOutput = Buffer.from(view.result);
    if (!viewOutput.equals(expectedOutput)) {
      throw new Error(`view output mismatch: got ${viewOutput.toString('hex')}`);
    }

    const call = await worker.rootAccount.callRaw(contract.accountId, 'rattle_run', {});
    const status = call.result && call.result.status;
    if (!status || !Object.prototype.hasOwnProperty.call(status, 'SuccessValue')) {
      throw new Error(`call failed: ${JSON.stringify(status)}`);
    }
    const callOutput = Buffer.from(status.SuccessValue, 'base64');
    if (!callOutput.equals(expectedOutput)) {
      throw new Error(`call output mismatch: got ${callOutput.toString('hex')}`);
    }

    const gasBurnt = BigInt(call.gas_burnt || 0);
    const tgas = (Number(gasBurnt) / 1e12).toFixed(6);
    console.log(`contract_id: ${contract.accountId}`);
    console.log(`expected_output_le_hex: ${expectedOutput.toString('hex')}`);
    console.log(`view_output_le_hex: ${viewOutput.toString('hex')}`);
    console.log(`call_output_le_hex: ${callOutput.toString('hex')}`);
    console.log(`call_gas_burnt: ${gasBurnt.toString()}`);
    console.log(`call_gas_burnt_tgas: ${tgas}`);
  } finally {
    await worker.tearDown();
  }
})().catch((err) => {
  console.error(err && err.stack ? err.stack : err);
  process.exit(1);
});
