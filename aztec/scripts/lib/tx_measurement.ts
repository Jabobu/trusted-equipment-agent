/**
 * Opt-in transaction timing and gas measurement.
 *
 * Normal actor runs are unchanged. A caller opts in by setting
 * TX_MEASUREMENT_OUT (or TX_MEASUREMENT=1) and routing the interaction through
 * `sendWithTxMeasurement`.
 *
 * Measurement never decides whether, or how, a transaction is sent:
 *
 * - `interaction.send(sendOpts)` runs exactly once on the authoritative path,
 *   and its result is returned (or its error rethrown) unchanged.
 * - Gas is only ever estimated against pre-send state, never after the send.
 *   By default no simulation runs and the record says `unavailable`, so
 *   measurement adds nothing to the submission path. TX_MEASUREMENT_GAS_SIM=1
 *   opts in to one bounded pre-send simulation (with its node-info lookup,
 *   TX_MEASUREMENT_SIM_TIMEOUT_MS, default 15000 ms) that runs before the
 *   timed window starts and so delays submission by at most that bound.
 *   TX_MEASUREMENT_GAS_SIM=0 records the sample as skipped.
 * - Nothing optional is awaited after the send: payment attribution starts
 *   before the send and is recorded only if it has already settled, and the
 *   record is written synchronously. A committed send returns without waiting
 *   on telemetry.
 * - A temporary hook on the wallet's Aztec-node `sendTx` only observes the
 *   submission (to separate PXE preparation from submission-to-mined time). A
 *   missing hook point, repeated calls or no observed call are recorded, never
 *   thrown. A submission outside any measured invocation's async context is
 *   never credited to an observer: the observation is `ambiguous` unless the
 *   send result's tx hash independently matches that submission.
 * - Recording (receipt decoration, payment attribution, file write) is
 *   guarded as one block: a failure is reported on stderr as
 *   `TX_MEASUREMENT_ERROR <name>: <message>` and is otherwise ignored.
 *
 * Storage: one owner-only (0600) JSON file per attempt, inside an owner-only
 * (0700) directory, named `<scenario>.<action>.<invocation_id>.json`. The file
 * is published by an exclusive hard link from a fully written and fsynced
 * temporary file, so a reader never sees a partial record and concurrent
 * writers never overwrite each other. Each attempt has a fresh random
 * invocation ID; the lease ID and the caller's attempt label are separate
 * fields and never the uniqueness key.
 */

import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { AsyncLocalStorage } from 'node:async_hooks';
import { randomUUID } from 'node:crypto';
import {
    closeSync,
    fsyncSync,
    linkSync,
    mkdirSync,
    openSync,
    unlinkSync,
    writeSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';

import { simulateWithGasMetadata } from './gas_measurement.js';
import { receiptMetric } from './utils.js';

/** Schema of the legacy shared bundle (`{schema_version, records: [...]}`), still read by the collector. */
export const TX_MEASUREMENT_SCHEMA = 'tx_measurement/v1' as const;
/** Schema of one per-attempt record file. */
export const TX_ATTEMPT_SCHEMA = 'tx_attempt_measurement/v2' as const;
export const TX_MEASUREMENT_DIR_NAME = 'tx_measurements.d';
export const DEFAULT_SIM_TIMEOUT_MS = 15_000;

export interface TransactionIdentity {
    actorRole: 'cell' | 'client' | 'operator' | 'infrastructure';
    action: string;
    contractClass: string;
    statusTransition: string;
    scenarioId?: string;
    /** Caller-supplied label for this attempt (kept as `attempt_label`); not a uniqueness key. */
    attemptId?: string;
    /** The lease (deal) this transaction belongs to, recorded separately from the attempt. */
    leaseId?: string;
    proofProducingPlatform?: 'cell' | 'client' | 'none';
    pxeHost?: string;
    privateAuthorityRecords?: string[];
    operationIdentity?: Record<string, string>;
}

export interface TransactionMeasurementConfig extends TransactionIdentity {
    /** Directory receiving one record file per attempt. */
    outputDir: string;
    scenarioId: string;
    attemptLabel: string | null;
    /** Resolved lease ID: identity, then TX_MEASUREMENT_LEASE_ID, then RUN_ID. */
    leaseIdValue: string | null;
    pxeHost: string;
}

type HookStatus = 'observed' | 'unavailable' | 'multiple' | 'not_observed' | 'ambiguous';

function envValue(name: string, env: NodeJS.ProcessEnv = process.env): string | undefined {
    const value = env[name]?.trim();
    return value ? value : undefined;
}

function reportTelemetryError(error: unknown): void {
    try {
        const { name, message } = errorFields(error);
        process.stderr.write(`TX_MEASUREMENT_ERROR ${name}: ${message}\n`);
    } catch {
        // Reporting is best effort too.
    }
}

/**
 * Resolve the per-attempt record directory. A `.json` path (the legacy bundle
 * location) maps to the sibling `tx_measurements.d`; anything else is the
 * directory itself.
 */
export function measurementDirectory(out: string): string {
    const absolute = resolve(out);
    return absolute.endsWith('.json') ? join(dirname(absolute), TX_MEASUREMENT_DIR_NAME) : absolute;
}

/**
 * Measurement settings from the environment, or `undefined` when measurement
 * is off. A configuration problem is reported on stderr and turns measurement
 * off; it never stops the caller's transaction.
 */
export function txMeasurementFromEnv(
    identity: TransactionIdentity,
    defaultOutputPath?: string,
): TransactionMeasurementConfig | undefined {
    try {
        const control = envValue('TX_MEASUREMENT');
        if (control !== undefined && control !== '0' && control !== '1') {
            throw new Error('TX_MEASUREMENT must be 0 or 1; measurement disabled');
        }
        if (control === '0') return undefined;
        const explicitlyEnabled = control === '1';
        let output = envValue('TX_MEASUREMENT_OUT');
        if (!output && !explicitlyEnabled) return undefined;
        if (!output && defaultOutputPath) output = defaultOutputPath;
        if (!output) {
            const runDir = envValue('JETSON_RUN_DIR') ?? envValue('CLIENT_RUN_DIR') ?? envValue('RUN_DIR');
            if (!runDir) {
                throw new Error(
                    'TX_MEASUREMENT=1 requires JETSON_RUN_DIR, CLIENT_RUN_DIR, RUN_DIR, '
                    + 'or TX_MEASUREMENT_OUT; measurement disabled',
                );
            }
            output = join(runDir, TX_MEASUREMENT_DIR_NAME);
        }
        const runId = envValue('RUN_ID');
        const leaseId = identity.leaseId ?? envValue('TX_MEASUREMENT_LEASE_ID') ?? runId;
        return {
            ...identity,
            outputDir: measurementDirectory(output),
            scenarioId: identity.scenarioId ?? envValue('TX_MEASUREMENT_SCENARIO_ID') ?? runId ?? 'unspecified',
            attemptLabel: identity.attemptId ?? envValue('TX_MEASUREMENT_ATTEMPT_ID') ?? null,
            leaseIdValue: leaseId ?? null,
            // Never the host name: that would leak into records outside the harness (N2).
            pxeHost: identity.pxeHost ?? envValue('TX_MEASUREMENT_PXE_HOST') ?? 'unspecified',
        };
    } catch (error) {
        reportTelemetryError(error);
        return undefined;
    }
}

class MeasurementTimeout extends Error {
    constructor(ms: number) {
        super(`gas simulation exceeded ${ms} ms`);
        this.name = 'MeasurementTimeout';
    }
}

/** Race `work` against a timer; the timer is always cleared so the process can exit. */
async function withTimeout<T>(work: Promise<T>, ms: number): Promise<T> {
    // The losing promise keeps running; never let its later rejection go unhandled.
    work.catch(() => undefined);
    let timer: NodeJS.Timeout | undefined;
    try {
        return await Promise.race([
            work,
            new Promise<never>((_, reject) => {
                timer = setTimeout(() => reject(new MeasurementTimeout(ms)), ms);
            }),
        ]);
    } finally {
        if (timer !== undefined) clearTimeout(timer);
    }
}

export function simulationTimeoutMs(env: NodeJS.ProcessEnv = process.env): number {
    const raw = envValue('TX_MEASUREMENT_SIM_TIMEOUT_MS', env);
    if (raw === undefined || !/^\d+$/.test(raw)) return DEFAULT_SIM_TIMEOUT_MS;
    const value = Number(raw);
    return Number.isSafeInteger(value) && value > 0 ? value : DEFAULT_SIM_TIMEOUT_MS;
}

interface UnscopedSubmission {
    txHash?: string;
    startedNs: bigint;
    rpcReturnedNs?: bigint;
}

interface SendObservation {
    calls: number;
    ambiguous?: boolean;
    /** Submissions seen while this observer was active but outside any invocation context. */
    unscoped?: UnscopedSubmission[];
    submissionStartedNs?: bigint;
    submissionRpcReturnedNs?: bigint;
    txHash?: string;
}

interface NodeHook {
    original: (...args: unknown[]) => unknown;
    ownProperty: boolean;
    observers: Set<SendObservation>;
}

// One patch per node object, shared by concurrent measured sends on the same
// wallet, so the original `sendTx` is always restored exactly once.
const nodeHooks = new WeakMap<object, NodeHook>();
const sendStorage = new AsyncLocalStorage<SendObservation>();

function observeSendTx(wallet: any, observation: SendObservation): (() => void) | undefined {
    const node = wallet?.aztecNode;
    if (node === undefined || node === null || typeof node.sendTx !== 'function') return undefined;
    let hook = nodeHooks.get(node);
    if (hook === undefined) {
        const original = node.sendTx as (...args: unknown[]) => unknown;
        const installed: NodeHook = {
            original,
            ownProperty: Object.prototype.hasOwnProperty.call(node, 'sendTx'),
            observers: new Set(),
        };
        node.sendTx = async function measuredSendTx(...args: unknown[]) {
            const store = sendStorage.getStore();
            let watcher: SendObservation | undefined;
            let unscoped: UnscopedSubmission | undefined;
            const started = process.hrtime.bigint();
            if (store !== undefined) {
                if (installed.observers.has(store)) watcher = store;
            } else {
                // No invocation context: never credit it to an observer. Keep it
                // as a candidate that only an independent hash match can claim.
                unscoped = { startedNs: started, txHash: submittedTxHash(args[0]) };
                for (const active of installed.observers) (active.unscoped ??= []).push(unscoped);
            }
            if (watcher !== undefined && ++watcher.calls === 1) {
                watcher.submissionStartedNs = started;
                watcher.txHash = submittedTxHash(args[0]);
            } else {
                watcher = undefined;
            }
            try {
                return await installed.original.apply(node, args);
            } finally {
                const returned = process.hrtime.bigint();
                if (watcher !== undefined) watcher.submissionRpcReturnedNs = returned;
                if (unscoped !== undefined) unscoped.rpcReturnedNs = returned;
            }
        };
        nodeHooks.set(node, installed);
        hook = installed;
    }
    hook.observers.add(observation);
    const active = hook;
    return () => {
        active.observers.delete(observation);
        if (active.observers.size > 0) return;
        nodeHooks.delete(node);
        if (active.ownProperty) node.sendTx = active.original;
        else delete node.sendTx;
    };
}

function submittedTxHash(tx: unknown): string | undefined {
    try {
        const value = (tx as { getTxHash?: () => { toString(): string } } | undefined)?.getTxHash?.();
        if (typeof value?.toString === 'function' && !(value instanceof Promise)) return value.toString();
    } catch {
        // A hash is optional. Submission still proceeds.
    }
    return undefined;
}

/**
 * Resolve out-of-context submissions against the send result. One unscoped
 * submission whose hash equals the result hash, with no in-context call, is
 * independently correlated and credited; any other unscoped submission makes
 * the observation ambiguous.
 */
function resolveUnscoped(observation: SendObservation, resultHash: string | undefined): void {
    const unscoped = observation.unscoped ?? [];
    if (unscoped.length === 0) return;
    const matching = resultHash === undefined ? [] : unscoped.filter(u => u.txHash === resultHash);
    if (observation.calls === 0 && unscoped.length === 1 && matching.length === 1) {
        const [only] = matching;
        observation.calls = 1;
        observation.txHash = only.txHash;
        observation.submissionStartedNs = only.startedNs;
        observation.submissionRpcReturnedNs = only.rpcReturnedNs;
        return;
    }
    observation.ambiguous = true;
}

function hookStatus(installed: boolean, observation: SendObservation): HookStatus {
    if (!installed) return 'unavailable';
    if (observation.ambiguous) return 'ambiguous';
    if (observation.calls === 0 || observation.submissionStartedNs === undefined) return 'not_observed';
    return observation.calls > 1 ? 'multiple' : 'observed';
}

/**
 * Optional gas estimate against pre-send state. Called only before the send;
 * never after it, because post-send state can take a different path or revert.
 */
async function preSendGasSimulation(
    params: SendParams,
    config: TransactionMeasurementConfig,
): Promise<Record<string, unknown>> {
    const mode = envValue('TX_MEASUREMENT_GAS_SIM');
    if (mode === '0') {
        return { skipped: true };
    }
    if (mode !== '1') {
        return { unavailable: true, reason: 'pre_send_simulation_not_enabled' };
    }
    const timeoutMs = simulationTimeoutMs();
    // Set once the bounded wait gives up, before the caller can send: a node-info
    // lookup that resolves later must not start a simulation against post-send state.
    let abandoned = false;
    try {
        const work = (async () => {
            const nodeInfo = params.nodeInfo ??
                await createAztecNodeClient(params.nodeUrl).getNodeInfo();
            if (abandoned) {
                throw new MeasurementTimeout(timeoutMs);
            }
            return simulateWithGasMetadata(
                options => params.interaction.simulate(options),
                params.sendOpts,
                {
                    operationLabel: config.action,
                    chainId: nodeInfo.l1ChainId,
                    rollupVersion: nodeInfo.rollupVersion,
                    operationIdentity: {
                        actor_role: config.actorRole,
                        contract_class: config.contractClass,
                        status_transition: config.statusTransition,
                        ...(config.operationIdentity ?? {}),
                    },
                },
            );
        })();
        const sample = (await withTimeout(work, timeoutMs)) as unknown as Record<string, unknown>;
        return { ...sample, state: 'pre_send' };
    } catch (error) {
        abandoned = true;
        return {
            state: 'pre_send',
            error: errorFields(error),
            timed_out: error instanceof MeasurementTimeout,
            timeout_ms: timeoutMs,
        };
    }
}

interface SendParams {
    interaction: {
        simulate(options: any): Promise<unknown>;
        send(options: any): Promise<any>;
    };
    wallet: any;
    nodeUrl: string;
    sendOpts: any;
    measurement?: TransactionMeasurementConfig;
    nodeInfo?: { l1ChainId: string | number | bigint; rollupVersion: string | number | bigint };
}

export async function sendWithTxMeasurement(params: SendParams): Promise<any> {
    if (params.measurement === undefined) {
        return params.interaction.send(params.sendOpts);
    }

    const config = params.measurement;
    let invocationId = 'unavailable';
    let startedWall = '';
    try {
        invocationId = randomUUID();
        startedWall = new Date().toISOString();
    } catch (error) {
        reportTelemetryError(error);
    }
    let gasSimulation: Record<string, unknown> = { unavailable: true, reason: 'telemetry_error' };
    try {
        // Pre-send state only. Off unless opted in; bounded; before the timed window.
        gasSimulation = await preSendGasSimulation(params, config);
    } catch (error) {
        reportTelemetryError(error);
    }
    // Started before the send and read afterwards only if already settled, so
    // the caller's return never waits on it.
    let payment: PaymentInfo | undefined;
    let paymentError: unknown;
    let paymentFailed = false;
    paymentFields(params.sendOpts).then(
        value => { payment = value; },
        error => { paymentError = error; paymentFailed = true; },
    );

    const observation: SendObservation = { calls: 0 };
    let restore: (() => void) | undefined;
    try {
        restore = observeSendTx(params.wallet, observation);
    } catch (error) {
        restore = undefined;
        reportTelemetryError(error);
    }
    const hookInstalled = restore !== undefined;

    let result: any;
    let failure: unknown;
    let failed = false;
    let confirmedNs: bigint | undefined;
    let attemptEndedNs: bigint | undefined;
    const pxeStartedNs = process.hrtime.bigint();
    try {
        // The authoritative send: exactly once, unaffected by measurement.
        result = await sendStorage.run(observation, () => params.interaction.send(params.sendOpts));
        confirmedNs = process.hrtime.bigint();
        attemptEndedNs = confirmedNs;
    } catch (error) {
        failure = error;
        failed = true;
        attemptEndedNs = process.hrtime.bigint();
    } finally {
        try {
            restore?.();
        } catch (error) {
            reportTelemetryError(error);
        }
    }

    // Synchronous from here on: no optional work is awaited after the send.
    try {
        const receipt = resultReceipt(result);
        const resultHash = result?.txHash?.toString?.() ?? receipt?.txHash?.toString?.();
        resolveUnscoped(observation, resultHash);
        if (observation.txHash && resultHash && observation.txHash !== resultHash) {
            observation.ambiguous = true;
        }
        if (paymentFailed) throw paymentError;
        const paid: PaymentInfo | UnavailablePayment = payment ?? UNSETTLED_PAYMENT;
        const caller = addressString(params.sendOpts?.from);
        const status = hookStatus(hookInstalled, observation);
        const txHash = resultHash ?? (status === 'ambiguous' ? null : observation.txHash ?? null);
        const transactionExtra = {
            actor_role: config.actorRole,
            caller,
            contract_class: config.contractClass,
            status_transition: config.statusTransition,
            payment_method: paid.method,
            fee_payer: paid.feePayer,
        };
        const record = {
            schema_version: TX_ATTEMPT_SCHEMA,
            recorded_at: new Date().toISOString(),
            started_at: startedWall,
            invocation_id: invocationId,
            // Back-compatible key: the attempt is identified by its invocation.
            attempt_id: invocationId,
            attempt_label: config.attemptLabel,
            lease_id: config.leaseIdValue,
            scenario_id: config.scenarioId,
            actor_role: config.actorRole,
            action: config.action,
            proof_producing_platform: config.proofProducingPlatform ?? 'none',
            pxe_host: config.pxeHost,
            private_authority_records_used: config.privateAuthorityRecords ?? [],
            caller,
            contract_class: config.contractClass,
            status_transition: config.statusTransition,
            tx_hash: txHash,
            payment_method: paid.method,
            fee_payer: paid.feePayer,
            external_payment_method_present: paid.externalPaymentMethodPresent,
            operation_identity: config.operationIdentity ?? {},
            outcome: failed ? 'FAILED' : 'SUCCESS',
            hook_status: status,
            hook_observed_calls: observation.calls,
            clock: {
                api: 'process.hrtime.bigint',
                domain: 'process-local CLOCK_MONOTONIC',
                unit: 'nanoseconds',
                owning_process_pid: process.pid,
            },
            timing: timingFields({
                pxeStartedNs,
                submissionStartedNs: status === 'ambiguous' ? undefined : observation.submissionStartedNs,
                submissionRpcReturnedNs: status === 'ambiguous' ? undefined : observation.submissionRpcReturnedNs,
                confirmedNs,
                attemptEndedNs,
            }, status === 'ambiguous'),
            gas_simulation: gasSimulation,
            transaction: receipt === undefined
                ? txHash === null
                    ? null
                    : {
                        label: config.action,
                        tx_hash: txHash,
                        status: null,
                        execution_result: null,
                        transaction_fee: null,
                        block_hash: null,
                        block_number: null,
                        epoch_number: null,
                        ...transactionExtra,
                    }
                : receiptMetric(config.action, receipt, transactionExtra),
            error: failed ? errorFields(failure) : null,
        };
        if (receipt !== undefined && receipt !== null && typeof receipt === 'object') {
            Object.defineProperty(receipt, 'txMeasurement', {
                value: record,
                enumerable: false,
                configurable: true,
            });
        }
        writeRecord(config.outputDir, recordFileName(config, invocationId), record);
    } catch (error) {
        reportTelemetryError(error);
    }

    if (failed) throw failure;
    return result;
}

function addressString(value: unknown): string {
    if (value === undefined || value === null) return '';
    const text = (value as { toString?: () => string }).toString?.();
    return typeof text === 'string' ? text : String(value);
}

function timingFields(values: {
    pxeStartedNs?: bigint;
    submissionStartedNs?: bigint;
    submissionRpcReturnedNs?: bigint;
    confirmedNs?: bigint;
    attemptEndedNs?: bigint;
}, ambiguous: boolean) {
    const elapsed = (from?: bigint, to?: bigint) => ambiguous ? null : difference(from, to);
    return {
        pxe_preparation_started_ns: ns(values.pxeStartedNs),
        submission_started_ns: ns(values.submissionStartedNs),
        submission_rpc_returned_ns: ns(values.submissionRpcReturnedNs),
        confirmed_inclusion_received_ns: ns(values.confirmedNs),
        attempt_ended_ns: ns(values.attemptEndedNs),
        pxe_preparation_ns: elapsed(values.pxeStartedNs, values.submissionStartedNs),
        // Submit to the node's sendTx RPC returning.
        rpc_send_ns: elapsed(values.submissionStartedNs, values.submissionRpcReturnedNs),
        // RPC return to the client observing confirmation (includes polling granularity).
        inclusion_ns: elapsed(values.submissionRpcReturnedNs, values.confirmedNs),
        submission_to_confirmed_ns: elapsed(values.submissionStartedNs, values.confirmedNs),
        start_to_confirmed_ns: elapsed(values.pxeStartedNs, values.confirmedNs),
        submission_to_attempt_end_ns: elapsed(
            values.submissionStartedNs,
            values.attemptEndedNs,
        ),
        start_to_attempt_end_ns: elapsed(values.pxeStartedNs, values.attemptEndedNs),
    };
}

function resultReceipt(result: unknown): any | undefined {
    if (result === null || typeof result !== 'object') return undefined;
    return (result as Record<string, unknown>).receipt;
}

interface PaymentInfo {
    method: 'PREEXISTING_FEE_JUICE' | 'SponsoredFPC' | 'EXTERNAL_FEE_PAYMENT_METHOD';
    feePayer: string;
    externalPaymentMethodPresent: boolean;
}

interface UnavailablePayment {
    method: null;
    feePayer: null;
    externalPaymentMethodPresent: null;
}

/** Payment attribution that had not settled when the send returned. */
const UNSETTLED_PAYMENT: UnavailablePayment = { method: null, feePayer: null, externalPaymentMethodPresent: null };

async function paymentFields(sendOpts: any): Promise<PaymentInfo> {
    const paymentMethod = sendOpts?.fee?.paymentMethod;
    if (paymentMethod === undefined) {
        return {
            method: 'PREEXISTING_FEE_JUICE',
            feePayer: addressString(sendOpts?.from),
            externalPaymentMethodPresent: false,
        };
    }
    const feePayer = typeof paymentMethod.getFeePayer === 'function'
        ? await paymentMethod.getFeePayer()
        : undefined;
    const name = paymentMethod.constructor?.name;
    return {
        method: name === 'SponsoredFeePaymentMethod'
            ? 'SponsoredFPC'
            : 'EXTERNAL_FEE_PAYMENT_METHOD',
        feePayer: addressString(feePayer),
        externalPaymentMethodPresent: true,
    };
}

function sanitizeName(value: string): string {
    const clean = value.replace(/[^A-Za-z0-9_-]+/g, '_').slice(0, 80);
    return clean === '' ? 'unspecified' : clean;
}

function recordFileName(config: TransactionMeasurementConfig, invocationId: string): string {
    return `${sanitizeName(config.scenarioId)}.${sanitizeName(config.action)}.${sanitizeName(invocationId)}.json`;
}

/**
 * Publish one complete record: write and fsync an exclusive temporary file,
 * then hard-link it to the final name (fails with EEXIST rather than replace)
 * and remove the temporary name. Readers ignore `*.tmp*` names.
 */
export function writeRecord(directory: string, fileName: string, record: unknown): string {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const finalPath = join(directory, fileName);
    const temporaryPath = join(directory, `.${fileName}.tmp-${process.pid}-${randomUUID()}`);
    const payload = Buffer.from(JSON.stringify(record, null, 2) + '\n', 'utf8');
    let fd: number | undefined;
    let temporaryCreated = false;
    try {
        fd = openSync(temporaryPath, 'wx', 0o600);
        temporaryCreated = true;
        let offset = 0;
        while (offset < payload.length) {
            offset += writeSync(fd, payload, offset, payload.length - offset);
        }
        fsyncSync(fd);
        closeSync(fd);
        fd = undefined;
        linkSync(temporaryPath, finalPath);
        return finalPath;
    } finally {
        if (fd !== undefined) {
            try { closeSync(fd); } catch { /* already reported by the caller */ }
        }
        if (temporaryCreated) {
            try { unlinkSync(temporaryPath); } catch { /* best effort */ }
        }
    }
}

function difference(start?: bigint, end?: bigint): string | null {
    return start === undefined || end === undefined ? null : (end - start).toString();
}

function ns(value?: bigint): string | null {
    return value?.toString() ?? null;
}

function errorFields(error: unknown) {
    return {
        name: error instanceof Error ? error.name : 'NonErrorThrow',
        message: error instanceof Error ? error.message : String(error),
    };
}
