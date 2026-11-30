/** Aztec v6 embedded wallet with a native-only private execution pipeline.
 *
 * The oracle server binds loopback inside a role-owned network and PID namespace.
 * Its URL is visible in the executor argv, so this must not be used in a shared
 * host network/PID namespace. Caller supplies trusted binary paths and SHA-256
 * pins through deployment configuration.
 */
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { Barretenberg, BackendType } from '@aztec-foundation/bb.js';
import { createLogger } from '@aztec-labs/foundation/log';
import { openTmpStore } from '@aztec-labs/kv-store/lmdb-v2';
import { BundledProtocolContractsProvider } from '@aztec-labs/protocol-contracts/providers/bundle';
import { getPXEConfig } from '@aztec-labs/pxe/config';
import { PXE, PXE_DATA_SCHEMA_VERSION, openStore } from '@aztec-labs/pxe/server';
import { getStandardAuthRegistry } from '@aztec-labs/standard-contracts/auth-registry';
import { getStandardHandshakeRegistry } from '@aztec-labs/standard-contracts/handshake-registry';
import { getStandardMultiCallEntrypoint } from '@aztec-labs/standard-contracts/multi-call-entrypoint';
import type { AztecNode } from '@aztec-labs/stdlib/interfaces/client';
import { EmbeddedWallet, WalletDB } from '@aztec-labs/wallets/embedded';
import { NativePXESimulatorPrototype } from './native_pxe_simulator.js';
import { NativeChonkProver } from './native_chonk_prover.js';
import { assertNativeActorIsolation } from './native_pxe_isolation.js';

const executeFile = promisify(execFile);
const walletEntry = pathToFileURL(createRequire(import.meta.url).resolve('@aztec-labs/wallets/embedded')).href;
// v6 does not export its bundled account provider or DB schema constant.
const providerUrl = new URL('../account-contract-providers/bundle.js', walletEntry).href;
const walletDbUrl = new URL('../wallet_db.js', walletEntry).href;

async function checkedBinary(path: string | undefined, expected: string | undefined, label: string): Promise<string> {
    if (!path || !isAbsolute(path) || !expected || !/^[0-9a-f]{64}$/.test(expected)) {
        throw new Error(`${label} requires an absolute path and a lowercase SHA-256 pin`);
    }
    const actual = createHash('sha256').update(await readFile(path)).digest('hex');
    if (actual !== expected) throw new Error(`${label} SHA-256 mismatch`);
    return path;
}

export async function createNativeWallet(node: AztecNode, options: { ephemeral?: boolean } = {}): Promise<EmbeddedWallet> {
    await assertNativeActorIsolation();
    const info = await node.getNodeInfo();
    if (info.realProofs !== true) throw new Error('Native PXE requires an Aztec node reporting realProofs=true');
    const manifest = JSON.parse(await readFile(new URL('../../native-toolchain.json', import.meta.url), 'utf8'));
    const pins = manifest.linux?.[process.arch];
    if (!pins || process.platform !== 'linux' || manifest.aztec !== '6.0.0' || manifest.noir !== '1.0.0-rc.3') {
        throw new Error('Unsupported native toolchain manifest or platform');
    }
    if (info.nodeVersion !== manifest.aztec) throw new Error('Native PXE requires the pinned Aztec node version');
    if ((process.env.NATIVE_NOIR_EXECUTE_SHA256 && process.env.NATIVE_NOIR_EXECUTE_SHA256 !== pins['noir-execute']) ||
        (process.env.NATIVE_BB_SHA256 && process.env.NATIVE_BB_SHA256 !== pins.bb)) throw new Error('Native binary pin differs from the toolchain manifest');
    const noir = await checkedBinary(process.env.NATIVE_NOIR_EXECUTE, pins['noir-execute'], 'noir-execute');
    const bb = await checkedBinary(process.env.NATIVE_BB, pins.bb, 'bb');
    const version = await executeFile(noir, ['--version']);
    if (version.stdout.trim() !== 'noir-execute version = 1.0.0-rc.3') throw new Error('Incompatible noir-execute version');
    const rawThreads = process.env.NATIVE_PXE_THREADS;
    if (!rawThreads || !/^[1-9][0-9]*$/.test(rawThreads) || Number(rawThreads) > 1024) throw new Error('NATIVE_PXE_THREADS must be a positive integer');
    const threads = Number(rawThreads);
    // initSingleton can reuse an earlier backend despite the requested options.
    const instance = await Barretenberg.initSingleton({ backend: BackendType.NativeUnixSocket, bbPath: bb, threads });
    const actual = (instance as unknown as { options?: { backend?: BackendType; bbPath?: string; threads?: number } }).options;
    if (actual?.backend !== BackendType.NativeUnixSocket || actual.bbPath !== bb || actual.threads !== threads) {
        throw new Error('Existing Barretenberg singleton is not the pinned native backend');
    }
    const simulator = new NativePXESimulatorPrototype(noir);
    const log = createLogger('native-embedded-wallet');
    const config = { ...getPXEConfig(), dataDirectory: options.ephemeral ? undefined : 'aztec-wallet-data', autoSync: false, proverEnabled: true,
        ...info.l1ContractAddresses, l1ChainId: info.l1ChainId, rollupVersion: info.rollupVersion, l2BlockBatchSize: 50 };
    const pxeStore = options.ephemeral
        ? await openTmpStore('pxe_data', true, config.dataStoreMapSizeKb, undefined, log.getBindings())
        : await openStore('pxe_data', PXE_DATA_SCHEMA_VERSION, { dataDirectory: config.dataDirectory!, dataStoreMapSizeKb: config.dataStoreMapSizeKb,
            l1ChainId: info.l1ChainId, rollupAddress: info.l1ContractAddresses.rollupAddress }, log.getBindings());
    const prover = new NativeChonkProver(simulator, { backend: BackendType.NativeUnixSocket, bbPath: bb, threads });
    let pxe: PXE | undefined;
    let walletStore: Awaited<ReturnType<typeof openTmpStore>> | undefined;
    try {
        pxe = await PXE.create({ node, store: pxeStore, proofCreator: prover, simulator,
            protocolContractsProvider: new BundledProtocolContractsProvider(),
            preloadedContractsProvider: { getPreloadedContracts: async () => [await getStandardMultiCallEntrypoint(), await getStandardAuthRegistry(), await getStandardHandshakeRegistry()] },
            config, loggerOrSuffix: log });
        const { BundleAccountContractsProvider } = await import(providerUrl);
        const { WALLET_DATA_SCHEMA_VERSION } = await import(walletDbUrl);
        walletStore = options.ephemeral
            ? await openTmpStore('wallet_data', true, undefined, undefined, log.getBindings())
            : await openStore('wallet_data', WALLET_DATA_SCHEMA_VERSION, { dataDirectory: config.dataDirectory!, dataStoreMapSizeKb: config.dataStoreMapSizeKb,
                l1ChainId: info.l1ChainId, rollupAddress: info.l1ContractAddresses.rollupAddress }, log.getBindings());
        const wallet = new EmbeddedWallet(pxe, node, new WalletDB(walletStore, log.info), new BundleAccountContractsProvider(), log);
        await wallet.initStubClasses();
        return wallet;
    } catch (error) {
        if (walletStore) await walletStore.close();
        if (pxe) await pxe.stop(); else await pxeStore.close();
        throw error;
    }
}
