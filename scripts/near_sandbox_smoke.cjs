const fs = require('fs');
const { Worker } = require('near-workspaces');

const wasmPath = process.env.RATTLE_NEAR_WASM;
if (!wasmPath) {
  throw new Error('RATTLE_NEAR_WASM is required');
}
const fixtureDir = require('path').join(__dirname, '..', 'crates', 'rattle-near', 'tests', 'fixtures');
const bytecode = fs.readFileSync(require('path').join(fixtureDir, 'return42.rvm'));
const manifest = fs.readFileSync(require('path').join(fixtureDir, 'return42.manifest'));

function u16(n) { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; }
function u32(n) { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; }
function manifestHash(m) {
  let o = 12;
  for (let i = 0; i < 3; i++) {
    const len = m.readUInt16LE(o);
    o += 2 + len;
  }
  if (o + 32 > m.length) throw new Error('bad manifest');
  return m.subarray(o, o + 32);
}
const programId = manifestHash(manifest);
const abi = u16(1);
const install = Buffer.concat([abi, u32(bytecode.length), bytecode, u32(manifest.length), manifest]);
const info = Buffer.concat([abi, programId]);
const callRequest = Buffer.concat([abi, programId, u32(0), u32(0)]);

function successValue(res, label) {
  const status = res && res.result && res.result.status;
  if (!status || !Object.prototype.hasOwnProperty.call(status, 'SuccessValue')) {
    throw new Error(label + ' failed: ' + JSON.stringify(status));
  }
  return Buffer.from(status.SuccessValue, 'base64');
}
const expectedOutput = Buffer.from([42, 0, 0, 0, 0, 0, 0, 0]); // return42 word, little-endian

(async () => {
  const worker = await Worker.init();
  try {
    const contract = await worker.rootAccount.devDeploy(wasmPath);

    const view = await contract.viewRaw('smoke_view', {});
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

    const residual = await worker.rootAccount.callRaw(contract.accountId, '__vm_validate', install);
    successValue(residual, '__vm_validate');
    let unauthRejected = false;
    try {
      const bad = await worker.rootAccount.callRaw(contract.accountId, '__vm_install', install);
      unauthRejected = JSON.stringify(bad && bad.result && bad.result.status || '').includes('RVM-HOST-ERR 705');
    } catch (err) {
      unauthRejected = String(err && err.message ? err.message : err).includes('RVM-HOST-ERR 705');
    }
    if (!unauthRejected) {
      throw new Error('non-owner __vm_install was not rejected with RVM-HOST-ERR 705');
    }
    successValue(await contract.callRaw(contract.accountId, '__vm_install', install), '__vm_install');
    const infoOut = successValue(await worker.rootAccount.callRaw(contract.accountId, '__vm_program_info', info), '__vm_program_info');
    if (!infoOut.equals(manifest)) {
      throw new Error('__vm_program_info manifest mismatch');
    }
    const lifecycleCall = await worker.rootAccount.callRaw(contract.accountId, 'call', callRequest);
    const lifecycleOut = successValue(lifecycleCall, 'call');
    if (lifecycleOut.length !== 0) {
      throw new Error('call lifecycle output mismatch: ' + lifecycleOut.toString('hex'));
    }
    let viewRejected = false;
    try {
      await contract.viewRaw('view', callRequest);
    } catch (err) {
      viewRejected = String(err && err.message ? err.message : err).includes('RVM-HOST-ERR 702');
    }
    if (!viewRejected) {
      throw new Error('non-view export was not rejected by view lifecycle');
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
