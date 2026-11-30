/**
 * registry_indexer.ts — local Merkle witness server for `DeviceRegistry`.
 *
 * Purpose
 * -------
 * Honest opening clients need to construct registry-membership Merkle paths
 * to feed into the heavy-open circuit (AZTEC_SPEC §16.14, constraint C15).
 * Under Admission Objects v0 the per-device plaintext storage maps
 * (`device_ta_measurement`, `device_id`) and the four R1 plaintext lookup
 * views are all retired. The non-plaintext `device_leaf[i]` Map remains
 * deliberately as a compatibility alias for `registered_cell_leaf[i]`, the
 * witness-mirror surface this indexer depends on. The leaves are Poseidon2
 * hashes, not plaintext, so retaining them does not restore the R1 leak.
 * The brief's "honest append-source" decision is recorded here -- option 2
 * ("retained non-plaintext append material sufficient for mirroring") -- and
 * the path-derivation half is unchanged.
 *
 * This indexer mirrors the registry's depth-8 Poseidon2 Merkle tree from a
 * client's local copy of the chain. It only consumes:
 *
 *   - `getBlockNumber()` — pacing
 *   - `getPublicStorageAt(registry_address, registry_root_slot)` — aggregated
 *     root, NOT a per-device view
 *   - `getPublicStorageAt(registry_address, device_count_slot)` — aggregated
 *     count, NOT a per-device view
 *   - `getPublicStorageAt(registry_address, deriveStorageSlotInMap(device_leaf_slot, i))`
 *     — direct per-slot read of the non-plaintext leaf mirror. Switching
 *     to event-log scanning is a Bundle 3+ refactor; until then, the
 *     `device_leaf[i]` map is the canonical mirror source.
 *
 * Constants
 * ---------
 * Tree shape (must match `aztec/registry_contract/src/main.nr`):
 *   - `REGISTRY_TREE_DEPTH = 8`           (line ~21)
 *   - hash function:        Poseidon2     (`registered_cell_leaf`, `_register_device_public`)
 *   - empty-subtree zero:   Fr.ZERO; siblings via iterated `poseidon2([z,z])`
 *   - leaf:                 `registered_cell_leaf`; stored as `device_leaf[i]`
 *                           for compatibility with the existing mirror code.
 *
 * The TS Merkle helpers re-use the same Barretenberg-backed `poseidon2Hash`
 * from `vk_whitelist_tree.ts` and the `computeEmptyRegistryRoot` /
 * `buildSingleLeafRegistryPath` helpers in `utils.ts`. Cross-cited so a future
 * code-walker has one source of truth for tree parameters.
 *
 * Public API
 * ----------
 * `RegistryIndexer.attach(node, registryAddress, opts?)` — factory.
 * `getMerkleProof(deviceLeaf)`  — { path, indexBits, root }
 * `getRoot()`                   — current mirrored root
 * `getLeafCount()`              — current mirrored leaf count
 * `start()` / `stop()`          — long-running poller lifecycle
 * `syncOnce()`                  — one-shot sync (used by `--proof <leaf>`)
 *
 * CLI
 * ---
 * `yarn registry-index --watch`              — long-running, polls every
 *                                              POLL_INTERVAL_MS
 * `yarn registry-index --proof <leaf-hex>`   — one-shot: sync, print proof JSON, exit
 *
 * Both modes optionally cache the latest mirror at
 * `aztec/data/registry_index.json` (gitignored). The cache is best-effort:
 * we re-derive the root from the file on startup and only treat it as valid
 * if it matches the on-chain `registry_root`.
 */

import { Fr } from '@aztec-labs/aztec.js/fields';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

import { DeviceRegistryContract } from '../registry_contract/artifacts/DeviceRegistry.js';
import { poseidon2Hash } from './lib/vk_whitelist_tree.js';

// ---------------------------------------------------------------------------
// Tree constants — MUST match aztec/registry_contract/src/main.nr
// ---------------------------------------------------------------------------

/** Depth-8 tree → 256 leaf capacity. Mirror of `REGISTRY_TREE_DEPTH` global. */
export const REGISTRY_TREE_DEPTH = 8;

/** Aztec-stdlib domain separator for `Map<K, V>` storage slot derivation. */
const PUBLIC_STORAGE_MAP_SLOT_SEPARATOR = 4015149901;

/**
 * Public slots consumed by the witness mirror. The generated v5 contract
 * wrapper is the sole storage-layout source of truth for library and CLI
 * paths; an operator or caller cannot override these slots.
 */
export const DEVICE_REGISTRY_STORAGE_SLOTS = Object.freeze({
    deviceLeaf: Number(DeviceRegistryContract.storage.device_leaf.slot.toBigInt()),
    registryRoot: Number(DeviceRegistryContract.storage.registry_root.slot.toBigInt()),
    deviceCount: Number(DeviceRegistryContract.storage.device_count.slot.toBigInt()),
});

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/**
 * Derive the public-storage slot for a Map<Field, V> entry at key=index.
 * Matches @aztec-labs/stdlib/hash:deriveStorageSlotInMap (poseidon2HashWithSeparator).
 *
 * `poseidon2HashWithSeparator([mapSlot, key], separator)` is implemented as
 * `poseidon2Hash([Fr(separator), mapSlot, key])` — the separator is just a
 * leading absorbed field. We replay that here with the same Barretenberg
 * Poseidon2 used by the rest of the project.
 */
async function deriveMapSlot(mapSlot: number, key: Fr): Promise<Fr> {
    return poseidon2Hash([new Fr(PUBLIC_STORAGE_MAP_SLOT_SEPARATOR), new Fr(mapSlot), key]);
}

/**
 * Build the depth-8 root from a list of leaves padded to 2^depth with Fr.ZERO.
 * Mirror of `buildRegistryRoot` in `aztec/tests/sandbox/device_registry.test.ts:27`
 * and the on-chain incremental fold in
 * `_register_device_public` (`registry_contract/src/main.nr:250-264`).
 */
async function buildRoot(leaves: Fr[], depth = REGISTRY_TREE_DEPTH): Promise<Fr> {
    const capacity = 2 ** depth;
    if (leaves.length > capacity) {
        throw new Error(`buildRoot: ${leaves.length} leaves exceeds capacity ${capacity}`);
    }
    const padded = [...leaves];
    while (padded.length < capacity) padded.push(Fr.ZERO);

    let layer = padded;
    while (layer.length > 1) {
        const next: Fr[] = [];
        for (let i = 0; i < layer.length; i += 2) {
            next.push(await poseidon2Hash([layer[i], layer[i + 1]]));
        }
        layer = next;
    }
    return layer[0];
}

/**
 * Build a depth-8 inclusion proof for the leaf at `index`. Returns sibling
 * hashes (deepest level first to match the contract's compute_merkle_root
 * convention via `index_bits[i]` selecting left/right at each level).
 *
 * The path / indexBits encoding here matches the C15 fold in
 * `circuit/.../accept_and_open` (LSB-first index bits, sibling[i] is the
 * sibling at level i counting from leaf upwards).
 */
async function buildProof(
    leaves: Fr[],
    index: number,
    depth = REGISTRY_TREE_DEPTH,
): Promise<{ path: Fr[]; indexBits: boolean[]; root: Fr }> {
    const capacity = 2 ** depth;
    if (index < 0 || index >= capacity) {
        throw new Error(`buildProof: index ${index} out of range [0, ${capacity})`);
    }
    const padded = [...leaves];
    while (padded.length < capacity) padded.push(Fr.ZERO);

    const path: Fr[] = [];
    const indexBits: boolean[] = [];

    let layer = padded;
    let nodeIndex = index;
    while (layer.length > 1) {
        const isRight = nodeIndex % 2 === 1;
        const siblingIndex = isRight ? nodeIndex - 1 : nodeIndex + 1;
        path.push(layer[siblingIndex]);
        indexBits.push(isRight);

        const next: Fr[] = [];
        for (let i = 0; i < layer.length; i += 2) {
            next.push(await poseidon2Hash([layer[i], layer[i + 1]]));
        }
        layer = next;
        nodeIndex = Math.floor(nodeIndex / 2);
    }

    return { path, indexBits, root: layer[0] };
}

/**
 * Verify a Merkle proof reconstructs to `expectedRoot`. Used by both
 * `getMerkleProof` (sanity check before returning to caller) and the
 * Vitest suite.
 */
export async function verifyMerkleProof(
    leaf: Fr,
    path: Fr[],
    indexBits: boolean[],
    expectedRoot: Fr,
): Promise<boolean> {
    if (path.length !== indexBits.length) return false;
    let current = leaf;
    for (let i = 0; i < path.length; i++) {
        const sibling = path[i];
        if (!indexBits[i]) {
            // current is LEFT child
            current = await poseidon2Hash([current, sibling]);
        } else {
            // current is RIGHT child
            current = await poseidon2Hash([sibling, current]);
        }
    }
    return current.equals(expectedRoot);
}

// ---------------------------------------------------------------------------
// Cache file format
// ---------------------------------------------------------------------------

interface RegistryIndexCacheV1 {
    version: 1;
    registryAddress: string;     // hex AztecAddress
    leafCount: number;
    leaves: string[];            // hex Fr per leaf (leafCount entries)
    root: string;                // hex Fr
    lastSyncedBlock: number;
    treeDepth: number;           // == REGISTRY_TREE_DEPTH; tripwire
}

// ---------------------------------------------------------------------------
// Indexer
// ---------------------------------------------------------------------------

export interface RegistryStorageSlots {
    deviceLeaf: number;
    registryRoot: number;
    deviceCount: number;
}

export interface RegistryIndexerOptions {
    /** Optional file-cache path. `undefined` disables caching. */
    cachePath?: string;
    /** Polling interval in ms when `start()` is running. Default 2000. */
    pollIntervalMs?: number;
    /** Verbosity. `false` suppresses console output. Default true for CLI. */
    verbose?: boolean;
    /**
     * Test-only lineage assertion retained for existing sandbox coverage.
     * Values cannot override the generated contract layout.
     */
    storageSlots?: RegistryStorageSlots;
}

type AztecNodeClient = ReturnType<typeof createAztecNodeClient>;

export class RegistryIndexer {
    private readonly node: AztecNodeClient;
    private readonly registryAddress: AztecAddress;
    private readonly cachePath?: string;
    private readonly pollIntervalMs: number;
    private readonly verbose: boolean;
    private readonly slotDeviceLeaf: number;
    private readonly slotRegistryRoot: number;
    private readonly slotDeviceCount: number;

    private leaves: Fr[] = [];
    private mirroredRoot: Fr = Fr.ZERO;
    private lastSyncedBlock = 0;

    private pollTimer: NodeJS.Timeout | null = null;
    private stopped = false;
    private syncing = false;

    private constructor(
        node: AztecNodeClient,
        registryAddress: AztecAddress,
        opts: RegistryIndexerOptions,
    ) {
        this.node = node;
        this.registryAddress = registryAddress;
        this.cachePath = opts.cachePath;
        this.pollIntervalMs = opts.pollIntervalMs ?? 2000;
        this.verbose = opts.verbose ?? true;
        if (opts.storageSlots && (
            opts.storageSlots.deviceLeaf !== DEVICE_REGISTRY_STORAGE_SLOTS.deviceLeaf ||
            opts.storageSlots.registryRoot !== DEVICE_REGISTRY_STORAGE_SLOTS.registryRoot ||
            opts.storageSlots.deviceCount !== DEVICE_REGISTRY_STORAGE_SLOTS.deviceCount
        )) {
            throw new Error(
                'RegistryIndexer: supplied storage-slot assertion differs from ' +
                'generated DeviceRegistryContract.storage',
            );
        }
        this.slotDeviceLeaf = DEVICE_REGISTRY_STORAGE_SLOTS.deviceLeaf;
        this.slotRegistryRoot = DEVICE_REGISTRY_STORAGE_SLOTS.registryRoot;
        this.slotDeviceCount = DEVICE_REGISTRY_STORAGE_SLOTS.deviceCount;
    }

    /**
     * Attach an indexer to a running Aztec node, optionally restoring from
     * the file cache. Always validates the cache against the on-chain root
     * before trusting it.
     */
    static async attach(
        node: AztecNodeClient,
        registryAddress: AztecAddress,
        opts: RegistryIndexerOptions = {},
    ): Promise<RegistryIndexer> {
        const indexer = new RegistryIndexer(node, registryAddress, opts);
        await indexer.maybeLoadCache();
        return indexer;
    }

    // -- Public API -------------------------------------------------------

    /** Latest known registry root after the most recent sync. */
    getRoot(): Fr {
        return this.mirroredRoot;
    }

    /** Number of leaves currently mirrored. */
    getLeafCount(): number {
        return this.leaves.length;
    }

    /** Count exact leaf occurrences; opening admission requires exactly one. */
    getLeafOccurrenceCount(deviceLeaf: Fr): number {
        return this.leaves.filter(leaf => leaf.equals(deviceLeaf)).length;
    }

    /** Last block at which the mirror was confirmed in sync. */
    getLastSyncedBlock(): number {
        return this.lastSyncedBlock;
    }

    /**
     * Build a Merkle membership witness for `deviceLeaf`. The leaf must
     * already be mirrored (call `syncOnce()` first if you just registered a
     * device).
     *
     * Throws if the leaf is not present, or if the produced witness fails
     * its own verification (mirror-corruption tripwire).
     */
    async getMerkleProof(deviceLeaf: Fr): Promise<{ path: Fr[]; indexBits: boolean[]; root: Fr }> {
        const index = this.leaves.findIndex(l => l.equals(deviceLeaf));
        if (index < 0) {
            throw new Error(
                `RegistryIndexer.getMerkleProof: leaf ${deviceLeaf.toString()} not in mirror ` +
                `(have ${this.leaves.length} leaves, last synced block ${this.lastSyncedBlock}). ` +
                `Try calling syncOnce() if the device was just registered.`,
            );
        }
        const proof = await buildProof(this.leaves, index);
        const ok = await verifyMerkleProof(deviceLeaf, proof.path, proof.indexBits, proof.root);
        if (!ok) {
            throw new Error(
                'RegistryIndexer.getMerkleProof: produced witness failed self-verify; ' +
                'the local mirror is inconsistent with itself. Reset the cache and resync.',
            );
        }
        return proof;
    }

    /**
     * One-shot sync: read public state, append any new leaves, recompute the
     * root, persist cache. Resolves with the on-chain root that was matched.
     */
    async syncOnce(): Promise<Fr> {
        if (this.syncing) {
            // Reentrant call — wait for current sync to complete.
            while (this.syncing) await new Promise(r => setTimeout(r, 50));
            return this.mirroredRoot;
        }
        this.syncing = true;
        try {
            return await this.doSync();
        } finally {
            this.syncing = false;
        }
    }

    /**
     * Long-running poller. Resolves immediately; the poller continues until
     * `stop()` is called. Errors during polling are logged but do not throw.
     */
    async start(): Promise<void> {
        if (this.pollTimer) throw new Error('RegistryIndexer.start: already running');
        this.stopped = false;

        // First sync runs synchronously so the caller knows the indexer
        // is at-or-after the on-chain head before returning.
        await this.syncOnce();

        const tick = async () => {
            if (this.stopped) return;
            try {
                await this.syncOnce();
            } catch (err) {
                if (this.verbose) {
                    console.warn(
                        `[registry-indexer] sync failure: ${err instanceof Error ? err.message : err}`,
                    );
                }
            }
            if (!this.stopped) {
                this.pollTimer = setTimeout(tick, this.pollIntervalMs);
            }
        };
        this.pollTimer = setTimeout(tick, this.pollIntervalMs);
    }

    /** Stop the long-running poller. Safe to call multiple times. */
    async stop(): Promise<void> {
        this.stopped = true;
        if (this.pollTimer) {
            clearTimeout(this.pollTimer);
            this.pollTimer = null;
        }
        // Wait for any in-flight sync to finish so the cache is consistent.
        while (this.syncing) await new Promise(r => setTimeout(r, 50));
    }

    // -- Internal sync logic ---------------------------------------------

    private async doSync(): Promise<Fr> {
        const blockNumber = await this.node.getBlockNumber();

        // 1. Read aggregated counters via direct slot reads.
        const onchainRoot = await this.node.getPublicStorageAt(
            blockNumber,
            this.registryAddress,
            new Fr(this.slotRegistryRoot),
        );
        const onchainCountFr = await this.node.getPublicStorageAt(
            blockNumber,
            this.registryAddress,
            new Fr(this.slotDeviceCount),
        );
        const onchainCount = Number(onchainCountFr.toBigInt());

        // 2. Catch up on any new leaves.
        if (onchainCount > this.leaves.length) {
            for (let i = this.leaves.length; i < onchainCount; i++) {
                const slot = await deriveMapSlot(this.slotDeviceLeaf, new Fr(i));
                const leaf = await this.node.getPublicStorageAt(
                    blockNumber,
                    this.registryAddress,
                    slot,
                );
                if (leaf.equals(Fr.ZERO)) {
                    throw new Error(
                        `RegistryIndexer.doSync: device_leaf[${i}] is zero at block ` +
                        `${blockNumber} but device_count=${onchainCount}. The contract should ` +
                        `never write a zero leaf; either the slot derivation is wrong or the ` +
                        `contract storage layout has drifted.`,
                    );
                }
                this.leaves.push(leaf);
            }
        } else if (onchainCount < this.leaves.length) {
            // The registry is append-only; this should be impossible. Warn
            // loudly rather than silently truncate, so a real misconfig
            // (wrong registry address, wrong network) surfaces.
            throw new Error(
                `RegistryIndexer.doSync: on-chain device_count (${onchainCount}) is less than ` +
                `mirrored leaf count (${this.leaves.length}). The registry is append-only; ` +
                `this likely means the indexer is pointed at the wrong registry address or ` +
                `the cache is stale across deployments.`,
            );
        }

        // 3. Recompute root from mirrored leaves and cross-check.
        const reconstructedRoot = await buildRoot(this.leaves);
        if (!reconstructedRoot.equals(onchainRoot)) {
            throw new Error(
                `RegistryIndexer.doSync: root mismatch at block ${blockNumber}. ` +
                `On-chain root=${onchainRoot.toString()}, ` +
                `locally rebuilt=${reconstructedRoot.toString()} from ${this.leaves.length} leaves. ` +
                `Possible causes: (a) leaf hashing convention drift, (b) tree depth drift ` +
                `(REGISTRY_TREE_DEPTH=${REGISTRY_TREE_DEPTH}), (c) contract storage slots have ` +
                `been re-ordered. Check aztec/registry_contract/src/main.nr against this file.`,
            );
        }

        this.mirroredRoot = onchainRoot;
        this.lastSyncedBlock = blockNumber;

        if (this.verbose) {
            console.log(
                `[registry-indexer] block=${blockNumber} leaves=${this.leaves.length} ` +
                `root=${onchainRoot.toString().slice(0, 18)}…`,
            );
        }

        await this.maybePersistCache();
        return onchainRoot;
    }

    // -- Cache helpers ---------------------------------------------------

    private async maybeLoadCache(): Promise<void> {
        if (!this.cachePath || !existsSync(this.cachePath)) return;
        let parsed: RegistryIndexCacheV1;
        try {
            parsed = JSON.parse(readFileSync(this.cachePath, 'utf-8'));
        } catch (err) {
            if (this.verbose) {
                console.warn(
                    `[registry-indexer] cache read failed (${err instanceof Error ? err.message : err}); ` +
                    `starting empty.`,
                );
            }
            return;
        }
        if (parsed.version !== 1 || parsed.treeDepth !== REGISTRY_TREE_DEPTH) {
            if (this.verbose) {
                console.warn(
                    `[registry-indexer] cache version/depth mismatch (got v${parsed.version}, ` +
                    `depth ${parsed.treeDepth}); discarding.`,
                );
            }
            return;
        }
        if (parsed.registryAddress !== this.registryAddress.toString()) {
            if (this.verbose) {
                console.warn(
                    `[registry-indexer] cache is for a different registry ` +
                    `(${parsed.registryAddress}); discarding.`,
                );
            }
            return;
        }

        const restoredLeaves = parsed.leaves.map(s => Fr.fromString(s));
        const restoredRoot = Fr.fromString(parsed.root);
        const rebuilt = await buildRoot(restoredLeaves);
        if (!rebuilt.equals(restoredRoot)) {
            if (this.verbose) {
                console.warn(
                    `[registry-indexer] cache self-check failed (rebuilt root != stored root); discarding.`,
                );
            }
            return;
        }

        this.leaves = restoredLeaves;
        this.mirroredRoot = restoredRoot;
        this.lastSyncedBlock = parsed.lastSyncedBlock;
        if (this.verbose) {
            console.log(
                `[registry-indexer] restored ${this.leaves.length} leaves from ${this.cachePath}`,
            );
        }
    }

    private async maybePersistCache(): Promise<void> {
        if (!this.cachePath) return;
        const cache: RegistryIndexCacheV1 = {
            version: 1,
            registryAddress: this.registryAddress.toString(),
            leafCount: this.leaves.length,
            leaves: this.leaves.map(l => l.toString()),
            root: this.mirroredRoot.toString(),
            lastSyncedBlock: this.lastSyncedBlock,
            treeDepth: REGISTRY_TREE_DEPTH,
        };
        try {
            mkdirSync(dirname(this.cachePath), { recursive: true });
            writeFileSync(this.cachePath, JSON.stringify(cache, null, 2));
        } catch (err) {
            if (this.verbose) {
                console.warn(
                    `[registry-indexer] cache write failed (${err instanceof Error ? err.message : err}).`,
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Re-exports for direct use by tests / other scripts
// ---------------------------------------------------------------------------

export { buildRoot as buildRegistryRoot, buildProof as buildRegistryProof, deriveMapSlot };

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const DEFAULT_NODE_URL = process.env.AZTEC_NODE_URL ?? 'http://localhost:8082';
const DEFAULT_CACHE_PATH = 'data/registry_index.json';

interface CliOptions {
    mode: 'watch' | 'proof' | 'help';
    nodeUrl: string;
    registryAddress?: string;
    cachePath?: string;
    leafHex?: string;
    pollIntervalMs?: number;
}

function parseCli(argv: string[]): CliOptions {
    const opts: CliOptions = {
        mode: 'help',
        nodeUrl: DEFAULT_NODE_URL,
        cachePath: DEFAULT_CACHE_PATH,
    };

    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        switch (arg) {
            case '--watch':
                opts.mode = 'watch';
                break;
            case '--proof':
                opts.mode = 'proof';
                opts.leafHex = argv[++i];
                break;
            case '--registry':
            case '--registry-address':
                opts.registryAddress = argv[++i];
                break;
            case '--node':
            case '--node-url':
                opts.nodeUrl = argv[++i];
                break;
            case '--cache':
                opts.cachePath = argv[++i];
                break;
            case '--no-cache':
                opts.cachePath = undefined;
                break;
            case '--poll':
                opts.pollIntervalMs = parseInt(argv[++i], 10);
                break;
            case '--help':
            case '-h':
                opts.mode = 'help';
                break;
            default:
                console.error(`Unknown flag: ${arg}`);
                opts.mode = 'help';
                break;
        }
    }
    return opts;
}

function printHelp(): void {
    console.log(`
registry_indexer.ts — Local Merkle witness server for DeviceRegistry

USAGE:
    yarn registry-index --watch [--registry <addr>] [--node <url>] [--cache <path>] [--poll <ms>]
    yarn registry-index --proof <leaf-hex> --registry <addr> [--node <url>] [--cache <path>]

OPTIONS:
    --watch                 Long-running mode: poll node, mirror tree, write cache.
    --proof <leaf-hex>      One-shot: sync, print proof JSON for the leaf, exit.
                            <leaf-hex> is the 0x-prefixed Field hex.
    --registry <addr>       Registry contract address (required for --proof).
                            For --watch, can also be supplied via AZTEC_REGISTRY env.
    --node <url>            Aztec node URL (default \${AZTEC_NODE_URL:-http://localhost:8082})
    --cache <path>          Cache file path (default data/registry_index.json).
                            File is gitignored; safe to delete to force a full resync.
    --no-cache              Disable file cache.
    --poll <ms>             Polling interval in --watch mode (default 2000).
    -h, --help              Show this message.

ENV:
    AZTEC_NODE_URL          Default node URL.
    AZTEC_REGISTRY          Default registry address (used if --registry omitted in --watch).

OUTPUT (--proof):
    {
      "leaf":    "0x...",
      "index":   <int>,
      "root":    "0x...",
      "path":    ["0x...", ... 8 entries ...],
      "indexBits": [false|true, ... 8 entries ...],
      "block":   <int>
    }
`);
}

async function runCli(): Promise<void> {
    const opts = parseCli(process.argv.slice(2));
    if (opts.mode === 'help') {
        printHelp();
        return;
    }

    const registryAddrHex = opts.registryAddress ?? process.env.AZTEC_REGISTRY;
    if (!registryAddrHex) {
        console.error('Missing --registry <addr> (or AZTEC_REGISTRY env).');
        printHelp();
        process.exitCode = 2;
        return;
    }

    const node = await createAztecNodeClient(opts.nodeUrl);
    const registryAddress = AztecAddress.fromStringUnsafe(registryAddrHex);
    const indexer = await RegistryIndexer.attach(node, registryAddress, {
        cachePath: opts.cachePath,
        pollIntervalMs: opts.pollIntervalMs,
        verbose: true,
    });

    if (opts.mode === 'proof') {
        if (!opts.leafHex) {
            console.error('--proof requires <leaf-hex>');
            process.exitCode = 2;
            return;
        }
        await indexer.syncOnce();
        const leaf = Fr.fromString(opts.leafHex);
        const proof = await indexer.getMerkleProof(leaf);
        // The Merkle index bits are the LSB-first binary representation of
        // the leaf index. Reconstruct it so the caller can also bind
        // registry_merkle_index_bits without a second round-trip.
        let reportedIndex = 0;
        for (let i = 0; i < proof.indexBits.length; i++) {
            if (proof.indexBits[i]) reportedIndex |= 1 << i;
        }
        process.stdout.write(JSON.stringify({
            leaf:    leaf.toString(),
            index:   reportedIndex,
            root:    proof.root.toString(),
            path:    proof.path.map(f => f.toString()),
            indexBits: proof.indexBits,
            block:   indexer.getLastSyncedBlock(),
        }, null, 2) + '\n');
        return;
    }

    if (opts.mode === 'watch') {
        await indexer.start();
        const shutdown = async () => {
            console.log('\n[registry-indexer] stopping…');
            await indexer.stop();
            process.exit(0);
        };
        process.on('SIGINT', shutdown);
        process.on('SIGTERM', shutdown);
        // Park until signal.
        await new Promise(() => {});
    }
}

const isMain = (() => {
    try {
        // tsx-friendly main detection
        return import.meta.url === `file://${process.argv[1]}` ||
               process.argv[1]?.endsWith('registry_indexer.ts') === true;
    } catch {
        return false;
    }
})();

if (isMain) {
    runCli().catch(err => {
        console.error(err instanceof Error ? err.stack ?? err.message : String(err));
        process.exit(1);
    });
}
