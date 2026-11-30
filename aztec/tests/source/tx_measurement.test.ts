import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const nodeClient = vi.hoisted(() => ({
    getNodeInfo: vi.fn(async () => ({ l1ChainId: 31337n, rollupVersion: 5n })),
}));
vi.mock('@aztec-labs/aztec.js/node', () => ({
    createAztecNodeClient: () => nodeClient,
}));

import {
    TX_ATTEMPT_SCHEMA,
    measurementDirectory,
    sendWithTxMeasurement,
    txMeasurementFromEnv,
    type TransactionMeasurementConfig,
} from '../../scripts/lib/tx_measurement.js';
import { receiptMetric } from '../../scripts/lib/utils.js';

const gasUsed = {
    totalGas: { daGas: 11, l2Gas: 22 },
    billedGas: { daGas: 7, l2Gas: 13 },
    publicGas: { daGas: 3, l2Gas: 5 },
    teardownGas: { daGas: 1, l2Gas: 2 },
};

const ENV_NAMES = [
    'TX_MEASUREMENT', 'TX_MEASUREMENT_OUT', 'TX_MEASUREMENT_SCENARIO_ID', 'TX_MEASUREMENT_ATTEMPT_ID',
    'TX_MEASUREMENT_LEASE_ID', 'TX_MEASUREMENT_PXE_HOST', 'TX_MEASUREMENT_GAS_SIM',
    'TX_MEASUREMENT_SIM_TIMEOUT_MS', 'RUN_ID', 'RUN_DIR', 'JETSON_RUN_DIR', 'CLIENT_RUN_DIR',
];
let savedEnv: Record<string, string | undefined> = {};

beforeEach(() => {
    savedEnv = Object.fromEntries(ENV_NAMES.map(name => [name, process.env[name]]));
    for (const name of ENV_NAMES) delete process.env[name];
    nodeClient.getNodeInfo.mockReset();
    nodeClient.getNodeInfo.mockImplementation(async () => ({ l1ChainId: 31337n, rollupVersion: 5n }));
});

afterEach(() => {
    for (const [name, value] of Object.entries(savedEnv)) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
    }
    vi.restoreAllMocks();
});

function freshDir(): string {
    return join(mkdtempSync(join(tmpdir(), 'tx-measure-')), 'tx_measurements.d');
}

function config(outputDir: string, overrides: Partial<TransactionMeasurementConfig> = {}): TransactionMeasurementConfig {
    return {
        outputDir,
        scenarioId: 'ordinary',
        attemptLabel: 'success-01',
        leaseIdValue: 'lease-1',
        actorRole: 'client',
        action: 'accepted_work_close',
        contractClass: 'ManufacturingChannel',
        statusTransition: 'OPEN->CLOSE_PENDING',
        proofProducingPlatform: 'client',
        pxeHost: 'workstation',
        privateAuthorityRecords: ['SettlementRoutingNote', 'SettlementTicket'],
        ...overrides,
    };
}

function fixture(outputDir: string, options: {
    fail?: boolean;
    sendTxCalls?: number;
    noHook?: boolean;
    measurement?: Partial<TransactionMeasurementConfig>;
} = {}) {
    const caller = { toString: () => '0xactor' };
    const txHash = { toString: () => '0xtx' };
    const originalSendTx = async () => {
        if (options.fail) throw new Error('submission rejected');
    };
    const wallet: any = options.noHook ? {} : { aztecNode: { sendTx: originalSendTx } };
    const sends = { count: 0 };
    const interaction = {
        simulate: vi.fn(async () => ({ gasUsed })),
        send: vi.fn(async () => {
            sends.count += 1;
            for (let i = 0; i < (options.sendTxCalls ?? 1); i++) {
                await wallet.aztecNode?.sendTx?.({ getTxHash: () => txHash });
            }
            return {
                receipt: {
                    txHash,
                    status: 'proposed',
                    executionResult: 'success',
                    transactionFee: 99n,
                    blockNumber: 12n,
                },
            };
        }),
    };
    return {
        params: {
            interaction,
            wallet,
            nodeUrl: 'http://unused.invalid',
            sendOpts: { from: caller },
            nodeInfo: { l1ChainId: 31337n, rollupVersion: 5n },
            measurement: config(outputDir, options.measurement),
        },
        originalSendTx,
        sends,
    };
}

function records(dir: string): any[] {
    return readdirSync(dir).filter(name => name.endsWith('.json')).sort()
        .map(name => JSON.parse(readFileSync(join(dir, name), 'utf8')));
}

function captureStderr() {
    const lines: string[] = [];
    vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: any) => {
        lines.push(String(chunk));
        return true;
    }) as any);
    return lines;
}

describe('Transaction measurement records', () => {
    it('writes one complete owner-only record with billed mana, payment, receipt and split timing', async () => {
        const dir = freshDir();
        process.env.TX_MEASUREMENT_GAS_SIM = '1';
        const { params } = fixture(dir);
        const result = await sendWithTxMeasurement(params);
        const names = readdirSync(dir);
        expect(names).toHaveLength(1);
        expect(names[0]).toMatch(/^ordinary\.accepted_work_close\.[0-9a-f-]{36}\.json$/);
        expect(statSync(join(dir, names[0])).mode & 0o777).toBe(0o600);
        expect(statSync(dir).mode & 0o777).toBe(0o700);
        const [record] = records(dir);
        expect(record.schema_version).toBe(TX_ATTEMPT_SCHEMA);
        expect(record.outcome).toBe('SUCCESS');
        expect(record.invocation_id).toMatch(/^[0-9a-f-]{36}$/);
        expect(record.attempt_label).toBe('success-01');
        expect(record.lease_id).toBe('lease-1');
        expect(record.tx_hash).toBe('0xtx');
        expect(record.payment_method).toBe('PREEXISTING_FEE_JUICE');
        expect(record.fee_payer).toBe('0xactor');
        expect(record.hook_status).toBe('observed');
        expect(record.hook_observed_calls).toBe(1);
        expect(record.private_authority_records_used).toEqual(['SettlementRoutingNote', 'SettlementTicket']);
        expect(record.gas_simulation.gasUsed.billedGas).toEqual({ daGas: 7, l2Gas: 13 });
        expect(record.gas_simulation.state).toBe('pre_send');
        expect(record.transaction.transaction_fee).toBe('99');
        const t = record.timing;
        expect(BigInt(t.pxe_preparation_ns)).toBeGreaterThanOrEqual(0n);
        expect(BigInt(t.rpc_send_ns)).toBeGreaterThanOrEqual(0n);
        expect(BigInt(t.inclusion_ns)).toBeGreaterThanOrEqual(0n);
        expect(BigInt(t.rpc_send_ns)).toBe(BigInt(t.submission_rpc_returned_ns) - BigInt(t.submission_started_ns));
        expect(BigInt(t.inclusion_ns)).toBe(BigInt(t.confirmed_inclusion_received_ns) - BigInt(t.submission_rpc_returned_ns));
        expect(BigInt(t.submission_to_confirmed_ns)).toBe(BigInt(t.rpc_send_ns) + BigInt(t.inclusion_ns));
        expect(BigInt(t.start_to_confirmed_ns)).toBe(BigInt(t.pxe_preparation_ns) + BigInt(t.submission_to_confirmed_ns));
        // The record decorates the receipt in memory only; public metrics never carry it (N2).
        expect(result.receipt.txMeasurement).toEqual(record);
        expect(receiptMetric('close', result.receipt)).not.toHaveProperty('tx_measurement');
        expect(JSON.stringify(receiptMetric('close', result.receipt))).not.toContain(record.invocation_id);
    });

    it('preserves a failed submitted attempt with its transaction hash and rethrows the original error', async () => {
        const dir = freshDir();
        const { params } = fixture(dir, { fail: true });
        await expect(sendWithTxMeasurement(params)).rejects.toThrow('submission rejected');
        const [record] = records(dir);
        expect(record.outcome).toBe('FAILED');
        expect(record.tx_hash).toBe('0xtx');
        expect(record.transaction.tx_hash).toBe('0xtx');
        expect(record.transaction.transaction_fee).toBeNull();
        expect(record.timing.confirmed_inclusion_received_ns).toBeNull();
        expect(record.timing.inclusion_ns).toBeNull();
        expect(BigInt(record.timing.submission_to_attempt_end_ns)).toBeGreaterThanOrEqual(0n);
        expect(record.error.message).toBe('submission rejected');
    });

    it('neither simulates nor writes when measurement is disabled', async () => {
        const simulate = vi.fn(async () => ({ gasUsed }));
        const result = await sendWithTxMeasurement({
            interaction: { simulate, send: async () => ({ receipt: { status: 'proposed' } }) },
            wallet: {},
            nodeUrl: 'http://unused.invalid',
            sendOpts: {},
        });
        expect(simulate).not.toHaveBeenCalled();
        expect(result.receipt.status).toBe('proposed');
    });

    it('gives concurrent writers with the same scenario, action and RUN_ID separate files and invocations', async () => {
        const dir = freshDir();
        const shared = config(dir, { attemptLabel: null, leaseIdValue: 'run-7' });
        const first = fixture(dir);
        const second = fixture(dir);
        await Promise.all([
            sendWithTxMeasurement({ ...first.params, measurement: shared }),
            sendWithTxMeasurement({ ...second.params, measurement: shared }),
        ]);
        const found = records(dir);
        expect(found).toHaveLength(2);
        expect(new Set(found.map(r => r.invocation_id)).size).toBe(2);
        expect(found.map(r => r.lease_id)).toEqual(['run-7', 'run-7']);
        expect(readdirSync(dir).some(name => name.includes('.tmp'))).toBe(false);
    });

    it('attributes concurrent sends on one node to their own async invocation', async () => {
        const dir = freshDir();
        process.env.TX_MEASUREMENT_GAS_SIM = '0';
        const original = vi.fn(async (_tx: unknown) => undefined);
        const aztecNode = { sendTx: original };
        let release!: () => void;
        const bothActive = new Promise<void>(resolve => { release = resolve; });
        const send = (label: string) => {
            const { params } = fixture(dir, { measurement: { attemptLabel: label } });
            const txHash = { toString: () => label };
            return sendWithTxMeasurement({
                ...params, wallet: { aztecNode },
                interaction: {
                    ...params.interaction,
                    send: async () => {
                        await bothActive;
                        await aztecNode.sendTx({ getTxHash: () => txHash });
                        return { txHash };
                    },
                },
            });
        };
        const pending = [send('first'), send('second')];
        release();
        await Promise.all(pending);

        expect(original).toHaveBeenCalledTimes(2);
        expect(aztecNode.sendTx).toBe(original);
        expect(records(dir).map(r => [r.attempt_label, r.tx_hash, r.hook_status, r.hook_observed_calls]).sort())
            .toEqual([['first', 'first', 'observed', 1], ['second', 'second', 'observed', 1]]);
    });

    it('marks all active observations ambiguous after an unscoped submission', async () => {
        const dir = freshDir();
        process.env.TX_MEASUREMENT_GAS_SIM = '0';
        const original = vi.fn(async (_tx: unknown) => undefined);
        const aztecNode = { sendTx: original };
        let release!: () => void;
        const wait = new Promise<void>(resolve => { release = resolve; });
        const { params } = fixture(dir);
        let entered = 0;
        let bothEntered!: () => void;
        const ready = new Promise<void>(resolve => { bothEntered = resolve; });
        const send = () => sendWithTxMeasurement({
            ...params, wallet: { aztecNode },
            interaction: {
                ...params.interaction,
                send: async () => { if (++entered === 2) bothEntered(); await wait; return {}; },
            },
        });
        const pending = [send(), send()];
        await ready;
        await aztecNode.sendTx({});
        release();
        await Promise.all(pending);
        expect(aztecNode.sendTx).toBe(original);
        expect(records(dir).map(r => [r.hook_status, r.hook_observed_calls, r.timing.rpc_send_ns]))
            .toEqual([['ambiguous', 0, null], ['ambiguous', 0, null]]);
    });

    // A sole active observer must not be credited with a send made outside its
    // async invocation context (Finding 5).
    async function soleObserverWithUnscopedSend(dir: string, unscopedHash: string | undefined, resultHash?: string) {
        process.env.TX_MEASUREMENT_GAS_SIM = '0';
        const original = vi.fn(async (_tx: unknown) => undefined);
        const aztecNode = { sendTx: original };
        let release!: () => void;
        const wait = new Promise<void>(resolve => { release = resolve; });
        let entered!: () => void;
        const ready = new Promise<void>(resolve => { entered = resolve; });
        const { params } = fixture(dir);
        const result = resultHash === undefined ? {} : { txHash: resultHash };
        const pending = sendWithTxMeasurement({
            ...params, wallet: { aztecNode },
            interaction: { ...params.interaction, send: async () => { entered(); await wait; return result; } },
        });
        await ready;
        // Outside the measured invocation's AsyncLocalStorage context.
        await aztecNode.sendTx(unscopedHash === undefined ? {} : { getTxHash: () => unscopedHash });
        release();
        await expect(pending).resolves.toBe(result);
        expect(original).toHaveBeenCalledTimes(1);
        expect(aztecNode.sendTx).toBe(original);
        return records(dir)[0];
    }

    it('does not credit an out-of-context send to the sole observer', async () => {
        const record = await soleObserverWithUnscopedSend(freshDir(), undefined);
        expect(record.hook_status).toBe('ambiguous');
        expect(record.hook_observed_calls).toBe(0);
        expect(record.tx_hash).toBeNull();
        expect(record.timing.submission_started_ns).toBeNull();
        expect(record.timing.rpc_send_ns).toBeNull();
    });

    it('keeps an out-of-context send ambiguous when its hash differs from the result', async () => {
        const record = await soleObserverWithUnscopedSend(freshDir(), 'other-hash', 'result-hash');
        expect(record.hook_status).toBe('ambiguous');
        expect(record.tx_hash).toBe('result-hash');
        expect(record.timing.rpc_send_ns).toBeNull();
    });

    it('credits an out-of-context send only when the result tx hash correlates it', async () => {
        const record = await soleObserverWithUnscopedSend(freshDir(), 'same-hash', 'same-hash');
        expect(record.hook_status).toBe('observed');
        expect(record.hook_observed_calls).toBe(1);
        expect(record.tx_hash).toBe('same-hash');
        expect(BigInt(record.timing.rpc_send_ns)).toBeGreaterThanOrEqual(0n);
    });

    it('discards timing deltas when the observed hash differs from the send result', async () => {
        const dir = freshDir();
        process.env.TX_MEASUREMENT_GAS_SIM = '0';
        const { params } = fixture(dir);
        const result = { txHash: 'actual-result-hash' };
        await expect(sendWithTxMeasurement({
            ...params,
            interaction: {
                ...params.interaction,
                send: async () => {
                    await params.wallet.aztecNode.sendTx({ getTxHash: () => 'different-hash' });
                    return result;
                },
            },
        })).resolves.toBe(result);
        const [record] = records(dir);
        expect(record.tx_hash).toBe(result.txHash);
        expect(record.hook_status).toBe('ambiguous');
        expect(record.timing.submission_started_ns).toBeNull();
        expect(record.timing.rpc_send_ns).toBeNull();
        expect(record.timing.start_to_confirmed_ns).toBeNull();
    });

    it('records a retry of the same lease action as a second attempt', async () => {
        const dir = freshDir();
        await sendWithTxMeasurement(fixture(dir).params);
        await sendWithTxMeasurement(fixture(dir).params);
        const found = records(dir);
        expect(found).toHaveLength(2);
        expect(found[0].lease_id).toBe(found[1].lease_id);
        expect(found[0].invocation_id).not.toBe(found[1].invocation_id);
    });
});

describe('Measurement never changes the send (B4)', () => {
    it('sends once when the node-info lookup rejects', async () => {
        const dir = freshDir();
        process.env.TX_MEASUREMENT_GAS_SIM = '1';
        nodeClient.getNodeInfo.mockRejectedValue(new Error('node info down'));
        const { params, sends } = fixture(dir);
        const result = await sendWithTxMeasurement({ ...params, nodeInfo: undefined });
        expect(sends.count).toBe(1);
        expect(result.receipt.status).toBe('proposed');
        const [record] = records(dir);
        expect(record.gas_simulation.error.message).toBe('node info down');
        expect(record.gas_simulation.timed_out).toBe(false);
    });

    it('never simulates by default and records the gas sample as unavailable', async () => {
        const dir = freshDir();
        const { params, sends } = fixture(dir);
        await sendWithTxMeasurement(params);
        expect(sends.count).toBe(1);
        expect(params.interaction.simulate).not.toHaveBeenCalled();
        expect(nodeClient.getNodeInfo).not.toHaveBeenCalled();
        expect(records(dir)[0].gas_simulation).toEqual({
            unavailable: true, reason: 'pre_send_simulation_not_enabled',
        });
    });

    it('runs the opt-in gas simulation against pre-send state only, bounded, and leaves no timer behind', async () => {
        const dir = freshDir();
        process.env.TX_MEASUREMENT_GAS_SIM = '1';
        process.env.TX_MEASUREMENT_SIM_TIMEOUT_MS = '50';
        const { params, sends } = fixture(dir);
        const sendCountsAtSimulation: number[] = [];
        params.interaction.simulate.mockImplementation(() => {
            sendCountsAtSimulation.push(sends.count);
            return new Promise(() => undefined);
        });
        const timersBefore = process.getActiveResourcesInfo().filter(r => r === 'Timeout').length;
        const started = Date.now();
        const result = await sendWithTxMeasurement(params);
        expect(Date.now() - started).toBeLessThan(5_000);
        expect(sends.count).toBe(1);
        expect(result.receipt.status).toBe('proposed');
        expect(process.getActiveResourcesInfo().filter(r => r === 'Timeout').length).toBeLessThanOrEqual(timersBefore);
        // Simulated once, before the send; never after it.
        expect(sendCountsAtSimulation).toEqual([0]);
        const [record] = records(dir);
        expect(record.gas_simulation.state).toBe('pre_send');
        expect(record.gas_simulation.timed_out).toBe(true);
        expect(record.gas_simulation.timeout_ms).toBe(50);
    });

    it('never starts the simulation when a timed-out node-info lookup resolves after the send', async () => {
        const dir = freshDir();
        process.env.TX_MEASUREMENT_GAS_SIM = '1';
        process.env.TX_MEASUREMENT_SIM_TIMEOUT_MS = '20';
        let resolveLookup: (info: any) => void = () => undefined;
        nodeClient.getNodeInfo.mockImplementation(() => new Promise(resolve => { resolveLookup = resolve; }));
        const { params, sends } = fixture(dir);
        const result = await sendWithTxMeasurement({ ...params, nodeInfo: undefined });
        expect(sends.count).toBe(1);
        expect(result.receipt.status).toBe('proposed');
        resolveLookup({ l1ChainId: 31337n, rollupVersion: 5n });
        await new Promise(resolve => setTimeout(resolve, 10));
        expect(params.interaction.simulate).not.toHaveBeenCalled();
        expect(records(dir)[0].gas_simulation.timed_out).toBe(true);
    });

    it('returns a committed send without waiting on unsettled payment attribution', async () => {
        const dir = freshDir();
        const { params, sends } = fixture(dir);
        const sendOpts = {
            from: { toString: () => '0xactor' },
            fee: { paymentMethod: { getFeePayer: () => new Promise(() => undefined) } },
        };
        const started = Date.now();
        const result = await sendWithTxMeasurement({ ...params, sendOpts });
        expect(Date.now() - started).toBeLessThan(5_000);
        expect(sends.count).toBe(1);
        expect(result.receipt.status).toBe('proposed');
        const [record] = records(dir);
        expect(record.payment_method).toBeNull();
        expect(record.fee_payer).toBeNull();
        expect(record.outcome).toBe('SUCCESS');
    });

    it('skips the gas sample with TX_MEASUREMENT_GAS_SIM=0', async () => {
        const dir = freshDir();
        process.env.TX_MEASUREMENT_GAS_SIM = '0';
        const { params } = fixture(dir);
        await sendWithTxMeasurement(params);
        expect(params.interaction.simulate).not.toHaveBeenCalled();
        expect(records(dir)[0].gas_simulation).toEqual({ skipped: true });
    });

    it('sends when the wallet has no aztecNode.sendTx hook point', async () => {
        const dir = freshDir();
        const { params, sends } = fixture(dir, { noHook: true });
        const result = await sendWithTxMeasurement(params);
        expect(sends.count).toBe(1);
        expect(result.receipt.status).toBe('proposed');
        const [record] = records(dir);
        expect(record.hook_status).toBe('unavailable');
        expect(record.timing.submission_started_ns).toBeNull();
        expect(record.timing.rpc_send_ns).toBeNull();
    });

    it('records more than one sendTx call without throwing, and restores the hook', async () => {
        const dir = freshDir();
        const { params, originalSendTx } = fixture(dir, { sendTxCalls: 2 });
        const result = await sendWithTxMeasurement(params);
        expect(result.receipt.status).toBe('proposed');
        const [record] = records(dir);
        expect(record.hook_status).toBe('multiple');
        expect(record.hook_observed_calls).toBe(2);
        expect(params.wallet.aztecNode.sendTx).toBe(originalSendTx);
    });

    it('records an unobserved submission without throwing', async () => {
        const dir = freshDir();
        const { params, originalSendTx } = fixture(dir, { sendTxCalls: 0 });
        const result = await sendWithTxMeasurement(params);
        expect(result.receipt.status).toBe('proposed');
        expect(records(dir)[0].hook_status).toBe('not_observed');
        expect(params.wallet.aztecNode.sendTx).toBe(originalSendTx);
    });

    it('restores a prototype sendTx by removing the temporary own property', async () => {
        const dir = freshDir();
        class Node { async sendTx() { return undefined; } }
        const { params } = fixture(dir);
        params.wallet = { aztecNode: new Node() };
        await sendWithTxMeasurement(params);
        expect(Object.prototype.hasOwnProperty.call(params.wallet.aztecNode, 'sendTx')).toBe(false);
    });

    it('returns the mined result when payment attribution throws after the send', async () => {
        const dir = freshDir();
        const stderr = captureStderr();
        const { params, sends } = fixture(dir);
        const sendOpts = {
            from: { toString: () => '0xactor' },
            fee: { paymentMethod: { getFeePayer: async () => { throw new Error('fee payer lookup failed'); } } },
        };
        const result = await sendWithTxMeasurement({ ...params, sendOpts });
        expect(sends.count).toBe(1);
        expect(result.receipt.status).toBe('proposed');
        expect(stderr.join('')).toContain('TX_MEASUREMENT_ERROR Error: fee payer lookup failed');
    });

    it('returns the mined result when the record directory is read-only', async () => {
        if (process.getuid?.() === 0) return; // root ignores the mode
        const dir = freshDir();
        mkdirSync(dir, { recursive: true, mode: 0o700 });
        chmodSync(dir, 0o500);
        const stderr = captureStderr();
        try {
            const result = await sendWithTxMeasurement(fixture(dir).params);
            expect(result.receipt.status).toBe('proposed');
            expect(stderr.join('')).toMatch(/TX_MEASUREMENT_ERROR \w+: .*EACCES/);
            expect(readdirSync(dir)).toEqual([]);
        } finally {
            chmodSync(dir, 0o700);
        }
    });

    it('rethrows the original send error, not the telemetry error, when both fail', async () => {
        if (process.getuid?.() === 0) return;
        const dir = freshDir();
        mkdirSync(dir, { recursive: true, mode: 0o700 });
        chmodSync(dir, 0o500);
        captureStderr();
        const { params } = fixture(dir);
        const original = new Error('original send failure');
        params.interaction.send.mockRejectedValue(original);
        try {
            await expect(sendWithTxMeasurement(params)).rejects.toBe(original);
        } finally {
            chmodSync(dir, 0o700);
        }
    });

    it('records an account deployment sent from NO_FROM with a sponsored payer', async () => {
        const dir = freshDir();
        class SponsoredFeePaymentMethod {
            async getFeePayer() { return { toString: () => '0xsponsoredfpc' }; }
        }
        const { params } = fixture(dir, { measurement: { action: 'client_account_deploy' } });
        await sendWithTxMeasurement({
            ...params,
            sendOpts: { from: 'NO_FROM', fee: { paymentMethod: new SponsoredFeePaymentMethod() } },
        });
        const [record] = records(dir);
        expect(record.caller).toBe('NO_FROM');
        expect(record.payment_method).toBe('SponsoredFPC');
        expect(record.fee_payer).toBe('0xsponsoredfpc');
        expect(record.transaction.fee_payer).toBe('0xsponsoredfpc');
    });
});

describe('Measurement configuration from the environment', () => {
    const identity = {
        actorRole: 'client' as const,
        action: 'funding',
        contractClass: 'ManufacturingChannel',
        statusTransition: 'UNINITIALIZED->FUNDED',
    };

    it('resolves a run-local directory, the attempt label, the lease and an unspecified PXE host', () => {
        const runDir = mkdtempSync(join(tmpdir(), 'tx-measure-run-'));
        process.env.TX_MEASUREMENT = '1';
        process.env.TX_MEASUREMENT_SCENARIO_ID = 'ordinary';
        process.env.TX_MEASUREMENT_ATTEMPT_ID = 'ordinary-01';
        process.env.RUN_ID = 'run-1';
        process.env.RUN_DIR = runDir;
        expect(txMeasurementFromEnv(identity)).toMatchObject({
            scenarioId: 'ordinary',
            attemptLabel: 'ordinary-01',
            leaseIdValue: 'run-1',
            pxeHost: 'unspecified',
            outputDir: join(runDir, 'tx_measurements.d'),
        });
        process.env.TX_MEASUREMENT_LEASE_ID = 'deal-9';
        process.env.TX_MEASUREMENT_PXE_HOST = 'cell';
        expect(txMeasurementFromEnv(identity)).toMatchObject({ leaseIdValue: 'deal-9', pxeHost: 'cell' });
        expect(txMeasurementFromEnv({ ...identity, leaseId: 'from-identity' })?.leaseIdValue).toBe('from-identity');
    });

    it('maps a legacy .json output to the sibling per-attempt directory', () => {
        process.env.TX_MEASUREMENT_OUT = '/runs/x/tx_measurements.json';
        expect(txMeasurementFromEnv(identity)?.outputDir).toBe('/runs/x/tx_measurements.d');
        process.env.TX_MEASUREMENT_OUT = '/runs/x/provider-records';
        expect(txMeasurementFromEnv(identity)?.outputDir).toBe('/runs/x/provider-records');
        expect(measurementDirectory('/a/b/c.json')).toBe('/a/b/tx_measurements.d');
        delete process.env.TX_MEASUREMENT_OUT;
        process.env.TX_MEASUREMENT = '1';
        expect(txMeasurementFromEnv(identity, '/out/dir/tx_measurements.json')?.outputDir)
            .toBe('/out/dir/tx_measurements.d');
    });

    it('turns measurement off for TX_MEASUREMENT=0 and reports a bad configuration instead of throwing', () => {
        process.env.TX_MEASUREMENT = '0';
        process.env.TX_MEASUREMENT_OUT = '/must/not/be/used.json';
        expect(txMeasurementFromEnv(identity)).toBeUndefined();
        const stderr = captureStderr();
        process.env.TX_MEASUREMENT = 'yes';
        expect(txMeasurementFromEnv(identity)).toBeUndefined();
        process.env.TX_MEASUREMENT = '1';
        delete process.env.TX_MEASUREMENT_OUT;
        expect(txMeasurementFromEnv(identity)).toBeUndefined();
        expect(stderr.join('')).toContain('TX_MEASUREMENT_ERROR');
    });
});

describe('Raw measurement records stay out of public manifests (N2)', () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const aztec = join(here, '../..');

    function sources(dir: string): string[] {
        return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
            const path = join(dir, entry.name);
            if (entry.isDirectory()) return sources(path);
            return entry.name.endsWith('.ts') ? [path] : [];
        });
    }

    it('receiptMetric drops a decorated measurement record', () => {
        const receipt: any = { txHash: { toString: () => '0xabc' }, status: 'mined' };
        Object.defineProperty(receipt, 'txMeasurement', { value: { pxe_host: 'h', owning_process_pid: 1 } });
        const metric = receiptMetric('label', receipt, { actor_role: 'client' });
        expect(Object.keys(metric).sort()).toEqual([
            'actor_role', 'block_hash', 'block_number', 'epoch_number', 'execution_result',
            'label', 'status', 'transaction_fee', 'tx_hash',
        ]);
    });

    it('no actor writes a measurement record into its manifests', () => {
        const offenders = sources(join(aztec, 'apps')).filter(path => {
            const text = readFileSync(path, 'utf8');
            return /tx_measurement\s*:|\.txMeasurement\b|txMeasurement\s*:/.test(text);
        }).map(path => relative(aztec, path));
        expect(offenders).toEqual([]);
        const utils = readFileSync(join(aztec, 'scripts/lib/utils.ts'), 'utf8');
        const body = utils.slice(utils.indexOf('export function receiptMetric'),
            utils.indexOf('export type ReceiptMetric'));
        expect(body).not.toMatch(/txMeasurement|tx_measurement/);
    });
});
