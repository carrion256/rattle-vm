#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { Worker } = require('near-workspaces');

const WASM = process.env.RATTLE_NEAR_WASM;
if (!WASM) throw new Error('RATTLE_NEAR_WASM is required');
const REPS = Number(process.env.RATTLE_BENCH_REPS || 5);
const OUT = process.env.RATTLE_BENCH_RESULTS ||
  path.join(__dirname, '..', 'target', 'near-sandbox-tools', 'gas_benchmark_results.json');
const REPORT_LEN = 41;

function decodeReport(buf) {
  if (buf.length !== REPORT_LEN) {
    throw new Error(`expected ${REPORT_LEN}-byte report, got ${buf.length}: ${buf.toString('hex')}`);
  }
  return {
    status: buf[0],
    valueOrCode: buf.readBigUInt64LE(1),
    innerTotalGas: buf.readBigUInt64LE(9),
    innerExecGas: buf.readBigUInt64LE(17),
    steps: buf.readBigUInt64LE(25),
    loadGas: buf.readBigUInt64LE(33),
  };
}

function assertReport(name, report, expected) {
  if (expected.status !== undefined && report.status !== expected.status) {
    throw new Error(`${name}: status=${report.status}, expected ${expected.status}`);
  }
  if (expected.word !== undefined && report.valueOrCode !== BigInt(expected.word)) {
    throw new Error(`${name}: word=${report.valueOrCode}, expected ${expected.word}`);
  }
  if (expected.code !== undefined && report.valueOrCode !== BigInt(expected.code)) {
    throw new Error(`${name}: code=${report.valueOrCode}, expected ${expected.code}`);
  }
  if (expected.execGas !== undefined && report.innerExecGas !== BigInt(expected.execGas)) {
    throw new Error(`${name}: innerExecGas=${report.innerExecGas}, expected ${expected.execGas}`);
  }
  if (expected.steps !== undefined && report.steps !== BigInt(expected.steps)) {
    throw new Error(`${name}: steps=${report.steps}, expected ${expected.steps}`);
  }
  if (expected.minSteps !== undefined && report.steps < BigInt(expected.minSteps)) {
    throw new Error(`${name}: steps=${report.steps}, expected >= ${expected.minSteps}`);
  }
  if (report.innerTotalGas !== report.loadGas + report.innerExecGas) {
    throw new Error(`${name}: innerTotalGas != loadGas + innerExecGas`);
  }
}

function medianBigInt(values) {
  const sorted = [...values].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid];
  return (sorted[mid - 1] + sorted[mid]) / 2n;
}

function tgas(gas) {
  return (Number(gas) / 1e12).toFixed(6);
}

function gasStats(values) {
  const sorted = [...values].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const min = sorted[0];
  const max = sorted[sorted.length - 1];
  const med = medianBigInt(values);
  return { min, med, max, minTgas: tgas(min), medTgas: tgas(med), maxTgas: tgas(max) };
}

// Pinned near-sandbox@0.3.6 (protocol 88) still enforces the 300 Tgas CSV
// TotalPrepaidGas ceiling. Newer networks allow 1000 Tgas; override with env.
const MAX_CALL_GAS = BigInt(process.env.RATTLE_BENCH_MAX_CALL_GAS || "300000000000000");

async function callRaw(worker, contractId, method) {
  const tx = await worker.rootAccount.callRaw(contractId, method, {}, { gas: MAX_CALL_GAS });
  const status = tx.result && tx.result.status;
  if (!status || !('SuccessValue' in status)) {
    throw new Error(`${method}: transaction failed: ${JSON.stringify(tx.result)}`);
  }
  const bytes = Buffer.from(status.SuccessValue, 'base64');
  const gas = BigInt(tx.gas_burnt);
  return { bytes, gas };
}

const FIXTURES = [
  { name: 'baseline_return42', method: 'rattle_run', baseline: true,
    expectedBytes: Buffer.from('2a00000000000000', 'hex') },
  { name: 'empty_loop', method: 'bench_empty_loop', expected: { status: 0, word: 0, minSteps: 1000 } },
  { name: 'arith_loop', method: 'bench_arith_loop', expected: { status: 0, word: 0, minSteps: 1000 } },
  { name: 'call_loop', method: 'bench_call_loop', expected: { status: 0, word: 0, minSteps: 1000 } },
  { name: 'memory_loop', method: 'bench_memory_loop', expected: { status: 0, word: 0, minSteps: 1000 } },
  { name: 'storage_read_loop', method: 'bench_storage_read_loop', expected: { status: 0, word: 0, minSteps: 100 } },
  { name: 'terminal_bad_container', method: 'bench_terminal_bad_container', expected: { status: 2, steps: 0, execGas: 0 } },
  { name: 'terminal_bad_opcode', method: 'bench_terminal_bad_opcode', expected: { status: 2, steps: 0, execGas: 0 } },
  { name: 'terminal_first_opcode_oog', method: 'bench_terminal_first_opcode_oog', expected: { status: 1, code: 400, execGas: 0, steps: 1 } },
  { name: 'terminal_memory_charge_oog', method: 'bench_terminal_memory_charge_oog', expected: { status: 1, code: 400, execGas: 22, steps: 2 } },
  { name: 'terminal_syscall_charge_oog', method: 'bench_terminal_syscall_charge_oog', expected: { status: 1, code: 400, execGas: 33, steps: 5 } },
];

(async () => {
  const worker = await Worker.init();
  try {
    const contract = await worker.rootAccount.devDeploy(WASM);
    const results = [];
    for (const fixture of FIXTURES) {
      const gases = [];
      let report = null;
      for (let i = 0; i < REPS; i++) {
        const { bytes, gas } = await callRaw(worker, contract.accountId, fixture.method);
        gases.push(gas);
        if (fixture.baseline) {
          if (!bytes.equals(fixture.expectedBytes)) {
            throw new Error(`${fixture.name}: output ${bytes.toString('hex')} != ${fixture.expectedBytes.toString('hex')}`);
          }
        } else {
          const current = decodeReport(bytes);
          assertReport(fixture.name, current, fixture.expected || {});
          if (report) {
            const fields = ['status', 'valueOrCode', 'innerTotalGas', 'innerExecGas', 'steps', 'loadGas'];
            for (const field of fields) {
              if (report[field] !== current[field]) {
                throw new Error(`${fixture.name}: ${field} changed between runs`);
              }
            }
          }
          report = current;
        }
      }
      const stats = gasStats(gases);
      const result = {
        name: fixture.name,
        method: fixture.method,
        repeats: REPS,
        outerGasMin: stats.min.toString(),
        outerGasMedian: stats.med.toString(),
        outerGasMax: stats.max.toString(),
        outerTgasMin: stats.minTgas,
        outerTgasMedian: stats.medTgas,
        outerTgasMax: stats.maxTgas,
      };
      if (report) {
        result.report = {
          status: report.status,
          valueOrCode: report.valueOrCode.toString(),
          innerTotalGas: report.innerTotalGas.toString(),
          innerExecGas: report.innerExecGas.toString(),
          steps: report.steps.toString(),
          loadGas: report.loadGas.toString(),
        };
        const steps = Number(report.steps);
        if (steps > 0) {
          const perStep = gases.map((g) => Number(g) / steps);
          const sorted = [...perStep].sort((a, b) => a - b);
          const med = sorted.length % 2 === 1
            ? sorted[Math.floor(sorted.length / 2)]
            : (sorted[sorted.length / 2 - 1] + sorted[sorted.length / 2]) / 2;
          result.outerGasPerVmStep = {
            min: sorted[0].toFixed(2),
            median: med.toFixed(2),
            max: sorted[sorted.length - 1].toFixed(2),
          };
        }
        if (report.innerExecGas > 0n) {
          result.outerPerInnerExecRatio = (Number(stats.med) / Number(report.innerExecGas)).toFixed(3);
        }
      }
      results.push(result);
      const summary = report ? `innerExec=${report.innerExecGas} steps=${report.steps}` : 'baseline';
      const perStep = result.outerGasPerVmStep ? ` outer/step=${result.outerGasPerVmStep.median}` : '';
      console.log(`${fixture.name}: median=${stats.medTgas} Tgas (min ${stats.minTgas}, max ${stats.maxTgas}) ${summary}${perStep}`);
    }
    fs.mkdirSync(path.dirname(OUT), { recursive: true });
    fs.writeFileSync(OUT, JSON.stringify({ wasm: path.basename(WASM), repeats: REPS, results }, null, 2) + '\n');
    console.log(`results_json: ${OUT}`);
  } finally {
    await worker.tearDown();
  }
})().catch((err) => {
  console.error(err && err.stack ? err.stack : err);
  process.exit(1);
});
