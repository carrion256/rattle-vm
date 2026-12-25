#!/usr/bin/env node
'use strict';

// Deterministic real-wasm32 cdylib NEAR `env` host replay for Covey #3330 and #3331.
//
// Instantiates the real compiled `target/wasm32-unknown-unknown/release/rattle_near.wasm`
// freshly per transaction (mirroring NEAR's per-call wasm instance lifecycle),
// enforces strict `ProhibitedInView` guards on `prepaid_gas`, `attached_deposit`,
// `predecessor_account_id`, `signer_account_id`, `storage_write`, and `storage_remove`,
// reverts storage atomically on `panic_utf8`, tracks live NEAR `storage_usage`,
// and verifies both #3330 and #3331 end-to-end without requiring external `near-sandbox`.

const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const WASM_PATH =
  process.env.RATTLE_NEAR_WASM ||
  path.join(ROOT, 'target', 'wasm32-unknown-unknown', 'release', 'rattle_near.wasm');
const FIXTURE_DIR = path.join(ROOT, 'crates', 'rattle-near', 'tests', 'fixtures');

const STORAGE_BYTE_COST = 10_000_000_000_000_000_000n; // 10^19 yoctoNEAR / byte
const ENTRY_OVERHEAD = 40n;
// 320 KiB binary size cap. The 256 KiB cap predates VM Keccak-256/ecrecover
// precompiles; real secp256k1 recovery (k256) brings the stripped release wasm
// to 269,229 bytes. Re-measure when crypto dependencies change.
const MAX_WASM_BYTES = 320 * 1024;
const ALLOWED_ENV_IMPORTS = new Set([
  'account_balance',
  'attached_deposit',
  'block_index',
  'block_timestamp',
  'current_account_id',
  'ed25519_verify',
  'epoch_height',
  'input',
  'log_utf8',
  'panic_utf8',
  'predecessor_account_id',
  'prepaid_gas',
  'random_seed',
  'read_register',
  'register_len',
  'signer_account_id',
  'storage_read',
  'storage_remove',
  'storage_usage',
  'storage_write',
  'value_return',
  'promise_batch_create',
  'promise_batch_action_transfer',
]);

function u16le(n) {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(n, 0);
  return b;
}
function u32le(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0, 0);
  return b;
}
function u128le(n) {
  const b = Buffer.alloc(16);
  let v = BigInt(n);
  for (let i = 0; i < 16; i++) {
    b[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return b;
}
function encodeInstall(bytecode, manifest) {
  return Buffer.concat([u16le(1), u32le(bytecode.length), bytecode, u32le(manifest.length), manifest]);
}
function encodeCall(programId, selector, args = Buffer.alloc(0)) {
  return Buffer.concat([u16le(1), programId, u32le(selector), u32le(args.length), args]);
}
function encodeInfo(programId) {
  return Buffer.concat([u16le(1), programId]);
}
function encodeOpenDepositPolicy(byteCost, minBalanceBuffer) {
  return Buffer.concat([Buffer.from([1]), u128le(byteCost), u128le(minBalanceBuffer)]);
}
function manifestBytecodeHash(manifest) {
  let o = 12;
  for (let i = 0; i < 3; i++) {
    const len = manifest.readUInt16LE(o);
    o += 2 + len;
  }
  // manifest schema v2: bytecode_hash(32) follows the three strings
  return Buffer.from(manifest.subarray(o, o + 32));
}

class HostPanic extends Error {
  constructor(msg) {
    super(msg);
    this.panicMsg = msg;
  }
}

class NearWasmSim {
  constructor(wasmModule, contractId = 'registry.near') {
    this.wasmModule = wasmModule;
    this.contractId = contractId;
    this.storage = new Map(); // hex(key) -> Buffer(val)
    this.storageUsage = 0n;
    this.accountBalance = 10n ** 27n;
  }

  _entryBytes(keyBuf, valBuf) {
    return BigInt(keyBuf.length + valBuf.length) + ENTRY_OVERHEAD;
  }

  _cloneState() {
    const copy = new Map();
    for (const [k, v] of this.storage.entries()) {
      copy.set(k, Buffer.from(v));
    }
    return { storage: copy, storageUsage: this.storageUsage };
  }

  invoke(method, inputBuf, opts = {}) {
    const viewMode = Boolean(opts.viewMode);
    const predecessor = opts.predecessor || this.contractId;
    const signer = opts.signer || predecessor;
    const attachedDeposit = BigInt(opts.attachedDeposit || 0n);
    const prepaidGas = BigInt(opts.prepaidGas || 1_000_000_000_000_000n);
    const accountBalance = opts.accountBalance !== undefined ? BigInt(opts.accountBalance) : this.accountBalance;

    const snapshot = this._cloneState();
    const registers = new Map();
    const logs = [];
    let returned = null;
    let prepaidCalls = 0;
    let depositCalls = 0;
    let storageWrites = 0;
    let storageRemoves = 0;
    let memory = null;

    const memView = () => new Uint8Array(memory.buffer);
    const readMem = (ptr, len) => Buffer.from(memView().subarray(Number(ptr), Number(ptr) + Number(len)));
    const writeMem = (ptr, buf) => {
      memView().set(buf, Number(ptr));
    };

    const env = {
      read_register: (regId, ptr) => {
        const val = registers.get(regId);
        if (val) writeMem(ptr, val);
      },
      register_len: (regId) => {
        const val = registers.get(regId);
        return val ? BigInt(val.length) : 0xffff_ffff_ffff_ffffn;
      },
      current_account_id: (regId) => {
        registers.set(regId, Buffer.from(this.contractId, 'utf8'));
      },
      predecessor_account_id: (regId) => {
        if (viewMode) throw new HostPanic('ProhibitedInView: predecessor_account_id');
        registers.set(regId, Buffer.from(predecessor, 'utf8'));
      },
      signer_account_id: (regId) => {
        if (viewMode) throw new HostPanic('ProhibitedInView: signer_account_id');
        registers.set(regId, Buffer.from(signer, 'utf8'));
      },
      input: (regId) => {
        registers.set(regId, Buffer.from(inputBuf));
      },
      block_index: () => 123_456n,
      block_timestamp: () => 1_700_000_000n,
      epoch_height: () => 77n,
      storage_usage: () => this.storageUsage,
      account_balance: (ptr) => {
        writeMem(ptr, u128le(accountBalance));
      },
      attached_deposit: (ptr) => {
        depositCalls += 1;
        if (viewMode) throw new HostPanic('ProhibitedInView: attached_deposit');
        writeMem(ptr, u128le(attachedDeposit));
      },
      prepaid_gas: () => {
        prepaidCalls += 1;
        if (viewMode) throw new HostPanic('ProhibitedInView: prepaid_gas');
        return prepaidGas;
      },
      random_seed: (regId) => {
        registers.set(regId, Buffer.alloc(32, 0x5a));
      },
      storage_read: (keyLen, keyPtr, regId) => {
        const key = readMem(keyPtr, keyLen);
        const val = this.storage.get(key.toString('hex'));
        if (val === undefined) return 0n;
        registers.set(regId, Buffer.from(val));
        return 1n;
      },
      storage_write: (keyLen, keyPtr, valLen, valPtr, regId) => {
        if (viewMode) throw new HostPanic('ProhibitedInView: storage_write');
        storageWrites += 1;
        const key = readMem(keyPtr, keyLen);
        const val = readMem(valPtr, valLen);
        const hex = key.toString('hex');
        const prev = this.storage.get(hex);
        if (prev !== undefined) {
          registers.set(regId, Buffer.from(prev));
          this.storageUsage = this.storageUsage - this._entryBytes(key, prev) + this._entryBytes(key, val);
        } else {
          this.storageUsage += this._entryBytes(key, val);
        }
        this.storage.set(hex, val);
        return prev !== undefined ? 1n : 0n;
      },
      storage_remove: (keyLen, keyPtr, regId) => {
        if (viewMode) throw new HostPanic('ProhibitedInView: storage_remove');
        storageRemoves += 1;
        const key = readMem(keyPtr, keyLen);
        const hex = key.toString('hex');
        const prev = this.storage.get(hex);
        if (prev !== undefined) {
          registers.set(regId, Buffer.from(prev));
          this.storageUsage -= this._entryBytes(key, prev);
          this.storage.delete(hex);
          return 1n;
        }
        return 0n;
      },
      ed25519_verify: (_sigLen, _sigPtr, _msgLen, _msgPtr, _pkLen, _pkPtr) => 0n,
      promise_batch_create: (_len, _ptr) => 1n,
      promise_batch_action_transfer: (_promise, _amountPtr) => {},
      log_utf8: (len, ptr) => {
        logs.push(readMem(ptr, len).toString('utf8'));
      },
      value_return: (len, ptr) => {
        returned = readMem(ptr, len);
      },
      panic_utf8: (len, ptr) => {
        throw new HostPanic(readMem(ptr, len).toString('utf8'));
      },
    };

    const instance = new WebAssembly.Instance(this.wasmModule, { env });
    memory = instance.exports.memory;
    const fn = instance.exports[method];
    assert.strictEqual(typeof fn, 'function', `missing export ${method}`);

    try {
      fn();
      return {
        ok: true,
        returned: returned || Buffer.alloc(0),
        logs,
        prepaidCalls,
        depositCalls,
        storageWrites,
        storageRemoves,
      };
    } catch (err) {
      // Atomic NEAR storage revert on trap/panic!
      this.storage = snapshot.storage;
      this.storageUsage = snapshot.storageUsage;
      if (err instanceof HostPanic) {
        return {
          ok: false,
          panic: err.panicMsg,
          logs,
          prepaidCalls,
          depositCalls,
          storageWrites,
          storageRemoves,
        };
      }
      throw err;
    }
  }
}

function main() {
  const wasmBytes = fs.readFileSync(WASM_PATH);
  assert(
    wasmBytes.length <= MAX_WASM_BYTES,
    `wasm binary size ${wasmBytes.length} bytes exceeds 320 KiB cap (${MAX_WASM_BYTES} bytes)`,
  );
  const wasmModule = new WebAssembly.Module(wasmBytes);

  // Verify env-only function imports against the exact NEAR env.* allowlist (no used_gas or unexpected imports).
  const imports = WebAssembly.Module.imports(wasmModule);
  for (const imp of imports) {
    assert.strictEqual(imp.module, 'env', `non-env import ${imp.module}.${imp.name}`);
    assert.strictEqual(imp.kind, 'function', `non-function import ${imp.module}.${imp.name} (${imp.kind})`);
    assert.ok(
      ALLOWED_ENV_IMPORTS.has(imp.name),
      `unexpected wasm import ${imp.module}.${imp.name} (not in NEAR env.* allowlist)`,
    );
  }

  const lifecycleRvm = fs.readFileSync(path.join(FIXTURE_DIR, 'lifecycle_lowered.rvm'));
  const lifecycleManifest = fs.readFileSync(path.join(FIXTURE_DIR, 'lifecycle_lowered.manifest'));
  const lifecycleEmbedded = fs.readFileSync(path.join(FIXTURE_DIR, 'lifecycle_lowered_embedded.rvm'));
  const programId = manifestBytecodeHash(lifecycleManifest);

  const sim = new NearWasmSim(wasmModule);

  // 1. Smoke exports: rattle_run and smoke_view (zero prepaid_gas in view).
  const smokeView = sim.invoke('smoke_view', Buffer.alloc(0), { viewMode: true });
  assert.strictEqual(smokeView.ok, true);
  assert.deepStrictEqual(smokeView.returned, Buffer.from([42, 0, 0, 0, 0, 0, 0, 0]));
  assert.strictEqual(smokeView.prepaidCalls, 0);

  const smokeCall = sim.invoke('rattle_run', Buffer.alloc(0));
  assert.strictEqual(smokeCall.ok, true);
  assert.deepStrictEqual(smokeCall.returned, Buffer.from([42, 0, 0, 0, 0, 0, 0, 0]));

  // 2. #3330 validate/install ordering: embedded MANIFEST rejected with 705 & 0 durable writes.
  const embeddedReq = encodeInstall(lifecycleEmbedded, lifecycleManifest);
  const valEmb = sim.invoke('__vm_validate', embeddedReq);
  assert.strictEqual(valEmb.ok, false);
  assert.strictEqual(valEmb.panic, 'RVM-HOST-ERR 705');

  const instEmb = sim.invoke('__vm_install', embeddedReq, { predecessor: 'registry.near' });
  assert.strictEqual(instEmb.ok, false);
  assert.strictEqual(instEmb.panic, 'RVM-HOST-ERR 705');
  assert.strictEqual(sim.storage.size, 0);

  // 3. #3331 owner-only default: non-owner install rejected with 705 & 0 durable writes.
  const validInstall = encodeInstall(lifecycleRvm, lifecycleManifest);
  const valOk = sim.invoke('__vm_validate', validInstall);
  assert.strictEqual(valOk.ok, true);
  assert.strictEqual(sim.storage.size, 0);

  const unauthInstall = sim.invoke('__vm_install', validInstall, {
    predecessor: 'attacker.near',
    attachedDeposit: 10n ** 24n,
  });
  assert.strictEqual(unauthInstall.ok, false);
  assert.strictEqual(unauthInstall.panic, 'RVM-HOST-ERR 705');
  assert.strictEqual(sim.storage.size, 0);

  // 4. Owner switches to OpenDeposit policy (non-owner rejected).
  const openPolicy = encodeOpenDepositPolicy(STORAGE_BYTE_COST, 0n);
  const badPolicy = sim.invoke('__vm_set_install_policy', openPolicy, { predecessor: 'attacker.near' });
  assert.strictEqual(badPolicy.ok, false);
  assert.strictEqual(badPolicy.panic, 'RVM-HOST-ERR 705');

  const setPolicy = sim.invoke('__vm_set_install_policy', openPolicy, { predecessor: 'registry.near' });
  assert.strictEqual(setPolicy.ok, true);

  // 5. OpenDeposit: underfunded install rejected (705), funded with +120 B surplus stake accepted!
  const installBytes = BigInt(34 + lifecycleRvm.length + 40 + 34 + lifecycleManifest.length + 40 + 34 + 16 + 40);
  const minRent = installBytes * STORAGE_BYTE_COST;
  const underfunded = sim.invoke('__vm_install', validInstall, {
    predecessor: 'bob.near',
    attachedDeposit: minRent - 1n,
  });
  assert.strictEqual(underfunded.ok, false);
  assert.strictEqual(underfunded.panic, 'RVM-HOST-ERR 705');

  const funded = sim.invoke('__vm_install', validInstall, {
    predecessor: 'bob.near',
    attachedDeposit: minRent + 120n * STORAGE_BYTE_COST,
  });
  assert.strictEqual(funded.ok, true, `funded install failed: ${funded.panic}`);

  // Duplicate install in OpenDeposit mode rejected (705)!
  const dup = sim.invoke('__vm_install', validInstall, {
    predecessor: 'carol.near',
    attachedDeposit: minRent + 120n * STORAGE_BYTE_COST,
  });
  assert.strictEqual(dup.ok, false);
  assert.strictEqual(dup.panic, 'RVM-HOST-ERR 705');

  // __vm_program_info returns exact stored manifest.
  const infoRes = sim.invoke('__vm_program_info', encodeInfo(programId), { viewMode: true });
  assert.strictEqual(infoRes.ok, true);
  assert.deepStrictEqual(infoRes.returned, lifecycleManifest);

  // 6. #3330 raw-bytes echo + EMIT_LOG + hashed selector 0x11223344.
  const echoPayload = Buffer.from('wasm32-replay-ok');
  const echoRes = sim.invoke('call', encodeCall(programId, 0x1122_3344, echoPayload));
  assert.strictEqual(echoRes.ok, true, `echo failed: ${echoRes.panic}`);
  assert.deepStrictEqual(echoRes.returned, echoPayload);
  assert.deepStrictEqual(echoRes.logs, [`RVM-LOG :${echoPayload.toString('hex')}`]);

  // 7. #3330 GAS_LEFT + non-zero Heap.base input_ptr deterministic across 2 wasm calls.
  const gas1 = sim.invoke('call', encodeCall(programId, 0x2233_4455, Buffer.from('ok')));
  const gas2 = sim.invoke('call', encodeCall(programId, 0x2233_4455, Buffer.from('ok')));
  assert.strictEqual(gas1.ok, true);
  assert.strictEqual(gas2.ok, true);
  assert.deepStrictEqual(gas1.logs, gas2.logs);
  const gasHex = gas1.logs[0].slice('RVM-LOG :'.length);
  const gasBuf = Buffer.from(gasHex, 'hex');
  assert.strictEqual(gasBuf.length, 16);
  const gasLeft = gasBuf.readBigUInt64LE(0);
  const inputPtr = gasBuf.readBigUInt64LE(8);
  assert(gasLeft > 0n, 'GAS_LEFT must be positive');
  assert.strictEqual(inputPtr, 65536n, 'raw-bytes input_ptr must equal Heap.base (65536)');

  // 8. #3330 READ_CONTEXT in call & view modes + view call-only rejection + view mutation 503 + zero prepaid_gas.
  const callCtx = sim.invoke('call', encodeCall(programId, 0x3344_5566, Buffer.alloc(128)), {
    predecessor: 'alice.near',
    signer: 'alice.near',
  });
  assert.strictEqual(callCtx.ok, true);
  assert.strictEqual(callCtx.returned[0], 1); // READ_CONTEXT_VERSION_V1

  const viewCtx = sim.invoke('view', encodeCall(programId, 0x4455_6677, Buffer.alloc(128)), { viewMode: true });
  assert.strictEqual(viewCtx.ok, true, `view ctx failed: ${viewCtx.panic}`);
  assert.strictEqual(viewCtx.prepaidCalls, 0);
  assert.strictEqual(viewCtx.depositCalls, 0);

  for (const forbiddenLen of [129, 130, 131]) {
    const badViewCtx = sim.invoke('view', encodeCall(programId, 0x4455_6677, Buffer.alloc(forbiddenLen)), {
      viewMode: true,
    });
    assert.strictEqual(badViewCtx.ok, false);
    assert.strictEqual(badViewCtx.panic, 'RVM-ERR 600');
    assert.strictEqual(badViewCtx.prepaidCalls, 0);
  }

  const viewMut = sim.invoke('view', encodeCall(programId, 0x5566_7788, Buffer.from('k123')), { viewMode: true });
  assert.strictEqual(viewMut.ok, false);
  assert.strictEqual(viewMut.panic, 'RVM-ERR 503');
  assert.strictEqual(viewMut.logs.length, 0);
  assert.strictEqual(viewMut.prepaidCalls, 0);
  assert.strictEqual(viewMut.storageWrites, 0);

  // Unexported helper / wrong mode selector rejected with 702.
  const badSel = sim.invoke('view', encodeCall(programId, 0x1122_3344), { viewMode: true });
  assert.strictEqual(badSel.ok, false);
  assert.strictEqual(badSel.panic, 'RVM-HOST-ERR 702');

  // 9. #3331 Runtime storage-stake overrun (601) -> STORAGE_REMOVE releases -> next write succeeds!
  const w1 = sim.invoke('call', encodeCall(programId, 0x6677_8899, Buffer.from('k001abcdefgh')));
  assert.strictEqual(w1.ok, true, `w1 failed: ${w1.panic}`);

  const w2Fail = sim.invoke('call', encodeCall(programId, 0x6677_8899, Buffer.from('k00212345678')));
  assert.strictEqual(w2Fail.ok, false);
  assert.strictEqual(w2Fail.panic, 'RVM-ERR 601');

  const rem1 = sim.invoke('call', encodeCall(programId, 0x7788_99AA, Buffer.from('k001')));
  assert.strictEqual(rem1.ok, true, `rem1 failed: ${rem1.panic}`);

  const w2Ok = sim.invoke('call', encodeCall(programId, 0x6677_8899, Buffer.from('k00212345678')));
  assert.strictEqual(w2Ok.ok, true, `w2 after remove failed: ${w2Ok.panic}`);

  // 10. #3331 2 MiB per-call storage I/O cap (31 reads ok, 32 reads trap 501).
  const io31 = sim.invoke('call', encodeCall(programId, 0x8899_AABB, Buffer.alloc(31, 0x61)));
  assert.strictEqual(io31.ok, true, `31 reads failed: ${io31.panic}`);
  const io32 = sim.invoke('call', encodeCall(programId, 0x8899_AABB, Buffer.alloc(32, 0x61)));
  assert.strictEqual(io32.ok, false);
  assert.strictEqual(io32.panic, 'RVM-ERR 501');

  // 11. #3331 allow_deposit gating & key/value caps.
  const badDep = sim.invoke('call', encodeCall(programId, 0x1122_3344), { attachedDeposit: 1n });
  assert.strictEqual(badDep.ok, false);
  assert.strictEqual(badDep.panic, 'RVM-HOST-ERR 705');

  const okDep = sim.invoke('call', encodeCall(programId, 0x99AA_BBCC), { attachedDeposit: 1000n });
  assert.strictEqual(okDep.ok, true, `payable call failed: ${okDep.panic}`);

  for (const capProbe of [1, 2]) {
    const capErr = sim.invoke('call', encodeCall(programId, 0x99AA_BBCC, Buffer.alloc(capProbe, 0x78)));
    assert.strictEqual(capErr.ok, false);
    assert.strictEqual(capErr.panic, 'RVM-ERR 501');
  }

  console.log(
    JSON.stringify(
      {
        status: 'PASS',
        wasm_path: WASM_PATH,
        wasm_bytes: wasmBytes.length,
        import_count: imports.length,
        gas_left_sample: gasLeft.toString(),
        input_ptr: inputPtr.toString(),
        checks_passed: 21,
      },
      null,
      2,
    ),
  );
}

main();
