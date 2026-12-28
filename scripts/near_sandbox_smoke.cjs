const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { Worker } = require('near-workspaces');

const wasmPath = process.env.RATTLE_NEAR_WASM;
const remove = process.argv[2] === 'storage-remove';
const mutation = remove || process.argv[2] === 'storage-write';
const emitLog = process.argv[2] === 'emit-log';
const kernel = process.argv[2] === 'kernel-call';
const benchDir = kernel || emitLog || mutation || process.argv[2] === 'storage-read' ? process.argv[3] : undefined;
if (!benchDir && !wasmPath) {
  throw new Error('RATTLE_NEAR_WASM is required');
}
const fixtureDir = path.join(__dirname, '..', 'crates', 'rattle-near', 'tests', 'fixtures');
const bytecode = fs.readFileSync(path.join(fixtureDir, 'lifecycle_lowered.rvm'));
const manifest = fs.readFileSync(path.join(fixtureDir, 'lifecycle_lowered.manifest'));

const STORAGE_BYTE_COST = 10_000_000_000_000_000_000n; // 10^19 yoctoNEAR / byte

function u16(n) { const b = Buffer.alloc(2); b.writeUInt16LE(n, 0); return b; }
function u32(n) { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0, 0); return b; }
function u128(n) {
  const b = Buffer.alloc(16);
  let v = BigInt(n);
  for (let i = 0; i < 16; i++) {
    b[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return b;
}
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
const openPolicy = Buffer.concat([Buffer.from([1]), u128(STORAGE_BYTE_COST), u128(0n)]);

function encodeCall(selector, args = Buffer.alloc(0)) {
  return Buffer.concat([abi, programId, u32(selector), u32(args.length), args]);
}

function successValue(res, label) {
  const status = res && res.result && res.result.status;
  if (!status || !Object.prototype.hasOwnProperty.call(status, 'SuccessValue')) {
    throw new Error(label + ' failed: ' + JSON.stringify(status));
  }
  return Buffer.from(status.SuccessValue, 'base64');
}

async function expectError(fn, expectedSubstring, label) {
  let matched = false;
  let detail = '';
  try {
    const res = await fn();
    detail = JSON.stringify(res && res.result && res.result.status || res);
    matched = detail.includes(expectedSubstring);
  } catch (err) {
    detail = String(err && err.message ? err.message : err);
    matched = detail.includes(expectedSubstring);
  }
  if (!matched) {
    throw new Error(`${label}: expected "${expectedSubstring}", got: ${detail}`);
  }
}

const expectedOutput = Buffer.from([42, 0, 0, 0, 0, 0, 0, 0]); // return42 word, little-endian

const mutationCases = remove ? ['missing', 'present', 'empty'] : ['fresh', 'overwrite', 'empty'];

async function storageMutation(root, contract, opts, kind) {
  const id = contract.accountId;
  const samples = [];
  for (let i = 0; i < 5; i++) {
    const guest = Buffer.from(kind[0] + '00' + i);
    const key = Buffer.concat([Buffer.from([1]), programId, guest]);
    const value = Buffer.from(kind === 'empty' ? '' : 'abcdefgh');
    const before = [];
    if (remove && kind !== 'missing') before.push({ key, value });
    if (kind === 'overwrite') before.push({ key, value: Buffer.from('12345678') });
    if (before.length) await contract.updateData(key, before[0].value);
    assert.deepStrictEqual(await contract.provider.viewState(id, key), before);
    const args = remove
      ? encodeCall(0x778899aa, guest)
      : encodeCall(0x66778899, Buffer.concat([guest, value]));
    const call = await root.callRaw(id, 'call', args, opts);
    assert.strictEqual(successValue(call, kind).length, 0);
    assert.deepStrictEqual(await contract.provider.viewState(id, key), remove ? [] : [{ key, value }]);
    const gas = Number(call.gas_burnt);
    assert(Number.isSafeInteger(gas) && gas > 0);
    samples.push(gas);
  }
  return { samples, median: [...samples].sort((a, b) => a - b)[2] };
}

const logCases = ['data', 'empty'];

async function logSamples(root, id, opts, kind) {
  const header = fs.readFileSync(path.join(benchDir, 'log.header'));
  const topics = Buffer.concat([u32(2), u32(32), Buffer.alloc(32, 0xaa), u32(32), Buffer.alloc(32, 0xbb)]);
  const samples = [];
  for (let i = 0; i < 5; i++) {
    const data = Buffer.alloc(kind === 'data' ? 33 : 0, 0xc0 + i);
    const args = Buffer.concat([header, u32(topics.length + data.length), topics, data]);
    const call = await root.callRaw(id, 'call', args, opts);
    assert.strictEqual(successValue(call, kind).length, 0);
    const frame = 'RVM-LOG ' + topics.toString('hex') + ':' + data.toString('hex');
    assert.deepStrictEqual(call.logs, Array(4).fill(frame));
    const gas = Number(call.gas_burnt);
    assert(Number.isSafeInteger(gas) && gas > 0);
    samples.push(gas);
  }
  return { samples, median: [...samples].sort((a, b) => a - b)[2] };
}

async function kernelSamples(root, id, opts, bytes, build) {
  const plainBytes = fs.statSync(path.join(benchDir, build, 'plain', 'rattle_near.wasm')).size;
  assert(plainBytes > 0 && plainBytes <= 4_000_000, 'invalid ordinary Wasm size');
  const samples = [];
  const cycles = [];
  for (let i = 0; i < 5; i++) {
    const input = Buffer.alloc(33, 0xa0 + i);
    const request = Buffer.concat([programId, u32(0x11223344), u32(0), u32(input.length), input]);
    const call = await root.callRaw(id, 'bench_kernel_call', request, opts);
    const report = successValue(call, 'kernel call');
    assert.strictEqual(report.readBigUInt64LE(8), 500n);
    assert.deepStrictEqual(report.subarray(16), Buffer.concat(Array(8).fill(input)));
    const inner = Number(report.readBigUInt64LE());
    assert(Number.isSafeInteger(inner) && inner > 0);
    cycles.push(inner);
    const gas = Number(call.gas_burnt);
    assert(Number.isSafeInteger(gas) && gas > 0);
    samples.push(gas);
  }
  return { bytes, plainBytes, cycles, kernel: { samples, median: [...samples].sort((a, b) => a - b)[2] } };
}

async function hostBenchmark(root, build) {
  const wasm = fs.readFileSync(path.join(benchDir, build, 'rattle_near.wasm'));
  assert(wasm.length > 0 && wasm.length <= 4_000_000, 'invalid Wasm size');
  // Match the account path and initial trie: random accounts skew write gas.
  const contract = await root.createSubAccount('storage');
  successValue(await contract.deploy(wasm), 'deploy');
  const id = contract.accountId;
  const opts = { gas: 300_000_000_000_000n };
  if (kernel) return kernelSamples(root, id, opts, wasm.length, build);
  const request = emitLog ? fs.readFileSync(path.join(benchDir, 'log.install')) : install;
  const tx = await contract.callRaw(id, '__vm_install', request, opts);
  assert.strictEqual(successValue(tx, 'install').length, 0);
  if (emitLog) {
    const result = { bytes: wasm.length };
    for (const kind of logCases) result[kind] = await logSamples(root, id, opts, kind);
    return result;
  }
  if (mutation) {
    const result = { bytes: wasm.length };
    for (const kind of mutationCases) result[kind] = await storageMutation(root, contract, opts, kind);
    return result;
  }
  return storageReads(root, contract, opts, wasm.length);
}

async function storageReads(root, contract, opts, bytes) {
  const id = contract.accountId;
  // Selector 0x8899aabb reads args[0..4] args.length times with zero output capacity.
  const key = Buffer.concat([Buffer.from([1]), programId, Buffer.from('aaaa')]);
  const value = Buffer.from('abcdefgh');
  const args = encodeCall(0x8899aabb, Buffer.alloc(8, 0x61));
  const result = { bytes };
  for (const kind of ['miss', 'hit']) {
    if (kind === 'hit') await contract.updateData(key, value);
    const expected = kind === 'hit' ? [{ key, value }] : [];
    assert.deepStrictEqual(await contract.provider.viewState(id, key), expected);
    const samples = [];
    for (let i = 0; i < 5; i++) {
      const call = await root.callRaw(id, 'call', args, opts);
      assert.strictEqual(successValue(call, kind).length, 0);
      const gas = Number(call.gas_burnt);
      assert(Number.isSafeInteger(gas) && gas > 0);
      samples.push(gas);
    }
    assert.deepStrictEqual(await contract.provider.viewState(id, key), expected);
    result[kind] = { samples, median: [...samples].sort((a, b) => a - b)[2] };
  }
  return result;
}

async function measureHost(build) {
  const worker = await Worker.init({ network: 'sandbox' });
  try {
    return await hostBenchmark(worker.rootAccount, build);
  } finally {
    await worker.tearDown();
  }
}

(async () => {
  if (benchDir) {
    const baseline = await measureHost('baseline');
    const candidate = await measureHost('candidate');
    // The SDK also prints receipts to stdout, so write the JSON separately.
    const report = JSON.stringify({ run: path.basename(benchDir), baseline, candidate }, null, 2);
    fs.writeFileSync(path.join(benchDir, 'results.json'), report + '\n');
    console.log(report);
    if (kernel) assert.deepStrictEqual(candidate.cycles, baseline.cycles);
    const cases = kernel ? ['kernel'] : emitLog ? logCases : mutation ? mutationCases : ['miss', 'hit'];
    for (const kind of cases) {
      assert(candidate[kind].median < baseline[kind].median, kind + ': no strict improvement');
      if (kernel || emitLog || mutation) {
        assert(candidate[kind].samples.every((gas, i) => gas < baseline[kind].samples[i]),
          kind + ': a matched call did not improve');
      }
    }
    return;
  }
  const worker = await Worker.init({ network: 'sandbox' });
  try {
    const contract = await worker.rootAccount.devDeploy(wasmPath);

    // 1. Smoke exports: smoke_view and rattle_run.
    const view = await contract.viewRaw('smoke_view', {});
    const viewOutput = Buffer.from(view.result);
    if (!viewOutput.equals(expectedOutput)) {
      throw new Error(`view output mismatch: got ${viewOutput.toString('hex')}`);
    }

    const call = await worker.rootAccount.callRaw(contract.accountId, 'rattle_run', {});
    const callOutput = successValue(call, 'rattle_run');
    if (!callOutput.equals(expectedOutput)) {
      throw new Error(`call output mismatch: got ${callOutput.toString('hex')}`);
    }

    // 2. __vm_validate succeeds without mutating durable storage.
    const usageBeforeValidate = (await contract.accountView()).storage_usage;
    successValue(await worker.rootAccount.callRaw(contract.accountId, '__vm_validate', install), '__vm_validate');
    assert.strictEqual((await contract.accountView()).storage_usage, usageBeforeValidate, '__vm_validate must not write storage');

    // 3. Owner-only default: non-owner __vm_install rejected with RVM-HOST-ERR 705.
    await expectError(
      () => worker.rootAccount.callRaw(contract.accountId, '__vm_install', install),
      'RVM-HOST-ERR 705',
      'non-owner __vm_install',
    );
    assert.strictEqual((await contract.accountView()).storage_usage, usageBeforeValidate, 'rejected __vm_install must not write storage');

    // 4. Switch to OpenDeposit policy and install lifecycle_lowered with +120 B surplus stake.
    successValue(
      await contract.callRaw(contract.accountId, '__vm_set_install_policy', openPolicy),
      '__vm_set_install_policy',
    );
    const installBytes = BigInt(34 + bytecode.length + 40 + 34 + manifest.length + 40 + 34 + 16 + 40);
    const minRent = installBytes * STORAGE_BYTE_COST;
    const fundedDeposit = (minRent + 120n * STORAGE_BYTE_COST).toString();
    successValue(
      await worker.rootAccount.callRaw(contract.accountId, '__vm_install', install, {
        attachedDeposit: fundedDeposit,
      }),
      '__vm_install',
    );

    // 5. __vm_program_info returns the exact installed manifest (via view).
    const infoView = await contract.viewRaw('__vm_program_info', info);
    const infoOut = Buffer.from(infoView.result);
    if (!infoOut.equals(manifest)) {
      throw new Error('__vm_program_info manifest mismatch');
    }

    // 6. State-mode call: raw-bytes echo + EMIT_LOG (selector 0x11223344).
    const echoPayload = Buffer.from('near-sandbox-smoke-ok');
    const echoCall = await worker.rootAccount.callRaw(
      contract.accountId,
      'call',
      encodeCall(0x1122_3344, echoPayload),
    );
    const echoOut = successValue(echoCall, 'call echo');
    if (!echoOut.equals(echoPayload)) {
      throw new Error(`call echo mismatch: got ${echoOut.toString('hex')}`);
    }

    // 7. State-mode view: READ_CONTEXT succeeds; view mutation and call-only export rejected.
    const viewCtx = await contract.viewRaw('view', encodeCall(0x4455_6677, Buffer.alloc(128)));
    const viewCtxOut = Buffer.from(viewCtx.result);
    assert.strictEqual(viewCtxOut[0], 1, 'view READ_CONTEXT version byte must be 1');

    await expectError(
      () => contract.viewRaw('view', encodeCall(0x5566_7788, Buffer.from('k123'))),
      'RVM-ERR 503',
      'view mutation',
    );
    await expectError(
      () => contract.viewRaw('view', encodeCall(0x1122_3344)),
      'RVM-HOST-ERR 702',
      'non-view export in view',
    );

    // 8. Revert-on-trap storage rollback: first write persists, over-stake write traps (601)
    //    and leaves storage_usage unchanged, remove frees stake, second write then succeeds.
    const usageBeforeWrite = (await contract.accountView()).storage_usage;
    successValue(
      await worker.rootAccount.callRaw(contract.accountId, 'call', encodeCall(0x6677_8899, Buffer.from('k001abcdefgh'))),
      'storage write k001',
    );
    const usageAfterW1 = (await contract.accountView()).storage_usage;
    assert(usageAfterW1 > usageBeforeWrite, 'storage write k001 must increase storage_usage');

    await expectError(
      () => worker.rootAccount.callRaw(contract.accountId, 'call', encodeCall(0x6677_8899, Buffer.from('k00212345678'))),
      'RVM-ERR 601',
      'over-stake storage write k002',
    );
    assert.strictEqual(
      (await contract.accountView()).storage_usage,
      usageAfterW1,
      'trapped storage write must roll back storage_usage',
    );

    successValue(
      await worker.rootAccount.callRaw(contract.accountId, 'call', encodeCall(0x7788_99AA, Buffer.from('k001'))),
      'storage remove k001',
    );
    successValue(
      await worker.rootAccount.callRaw(contract.accountId, 'call', encodeCall(0x6677_8899, Buffer.from('k00212345678'))),
      'storage write k002 after remove',
    );

    const gasBurnt = BigInt(call.gas_burnt || 0);
    const tgas = (Number(gasBurnt) / 1e12).toFixed(6);
    console.log(`contract_id: ${contract.accountId}`);
    console.log(`expected_output_le_hex: ${expectedOutput.toString('hex')}`);
    console.log(`view_output_le_hex: ${viewOutput.toString('hex')}`);
    console.log(`call_output_le_hex: ${callOutput.toString('hex')}`);
    console.log(`call_gas_burnt: ${gasBurnt.toString()}`);
    console.log(`call_gas_burnt_tgas: ${tgas}`);
    console.log('lifecycle_smoke: PASS');
  } finally {
    await worker.tearDown();
  }
})().catch((err) => {
  console.error(err && err.stack ? err.stack : err);
  process.exit(1);
});
