import { createNativeBarretenberg, nativeBBExecutable } from './proving_backend.js';
/**
 * VK Whitelist Merkle Tree Generator
 *
 * Generates a depth-4 Merkle tree from approved circuit verification keys.
 * Uses poseidon2 hash to match the contract's hashing (aztec::protocol::hash::poseidon2_hash).
 *
 * Persists tree to: data/vk_whitelist.json
 *
 * Usage:
 *   yarn vk-tree                              # Generate tree from the settlement, open and release VKs
 *   tsx scripts/vk_whitelist_tree.ts proof 0   # Get proof for leaf index 0
 *   tsx scripts/vk_whitelist_tree.ts show      # Show current tree
 */

import { Barretenberg } from '@aztec-foundation/bb.js';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { writeFileSync, readFileSync, existsSync, mkdirSync } from 'node:fs';

// ============================================================================
// CONFIGURATION
// ============================================================================

const TREE_FILE = 'data/vk_whitelist.json';
const TREE_DEPTH = 4; // Supports up to 16 VKs (2^4)

// ============================================================================
// TYPES
// ============================================================================

export interface MerkleTree {
    root: string;
    depth: number;
    leaves: string[];   // vk_hash (poseidon2) for each VK, padded to 2^depth
    namedSlots: VkWhitelistNamedSlot[]; // Required leaf slots with stable names
    vks: string[][];    // Original VKs (115 fields each, only actual VKs)
    vkCount: number;    // Number of actual VKs (not padding)
}

export interface MerkleProof {
    leafIndex: number;
    vkHash: string;
    path: string[];        // Sibling hashes (TREE_DEPTH elements)
    pathIndices: number[]; // 0 = left child, 1 = right child (for each level)
}

export interface VkWhitelistTarget {
    leafIndex: number;
    name: string;
    circuitPath: string;
}

export interface VkWhitelistNamedSlot extends VkWhitelistTarget {
    vkHash: string;
}

// Circuit targets in the channel's VK whitelist. Leaf ordering is load-bearing:
// the contract bakes the resulting vk_merkle_root into PublicImmutable storage
// and pins each entry point to its leaf (VK_LEAF_* in contract/src/main.nr and
// scripts/lib/utils.ts).
export const REQUIRED_VK_TARGETS: readonly VkWhitelistTarget[] = Object.freeze([
    {
        leafIndex: 0,
        name: 'receipt_base_cosig_receipt_only',
        circuitPath: 'circuit/target/receipt_base_cosig_receipt_only.json',
    },
    {
        leafIndex: 1,
        name: 'accept_and_open',
        circuitPath: 'circuit/target/accept_and_open.json',
    },
    {
        leafIndex: 2,
        name: 'terminal_release',
        circuitPath: 'circuit/target/terminal_release.json',
    },
]);

/**
 * The approved release whitelist root (`data/vk_whitelist.json`). A channel
 * bakes this value into immutable storage at deployment and the provider
 * refuses any other, so a funding actor must refuse a different tree before it
 * opens a wallet or sends anything. Re-pin together with the generated file.
 */
export const APPROVED_VK_WHITELIST_ROOT =
    '0x1a64a5dc6b9b5059ef52e256ee60ece976b22bc5e3c292e2b12a16a78ac71a51';

function validateTargetSlots(targets: readonly VkWhitelistTarget[]): void {
    targets.forEach((target, expectedLeafIndex) => {
        if (target.leafIndex !== expectedLeafIndex) {
            throw new Error(
                `VK target slot drift: ${target.name} is configured for leaf ` +
                `${target.leafIndex}, expected leaf ${expectedLeafIndex}`,
            );
        }
    });
}

export function missingRequiredVKTargets(
    pathExists: (path: string) => boolean = existsSync,
): VkWhitelistTarget[] {
    validateTargetSlots(REQUIRED_VK_TARGETS);
    return REQUIRED_VK_TARGETS.filter(target => !pathExists(target.circuitPath));
}

export function assertRequiredVKTargetsPresent(
    pathExists: (path: string) => boolean = existsSync,
): void {
    const missing = missingRequiredVKTargets(pathExists);
    if (missing.length === 0) {
        return;
    }

    const formatted = missing
        .map(target => `  leaf ${target.leafIndex} (${target.name}): ${target.circuitPath}`)
        .join('\n');
    throw new Error(
        `Missing required VK circuit target(s):\n${formatted}\n` +
        'Run: yarn compile:circuit before yarn vk-tree.',
    );
}

export function buildNamedSlots(vkHashes: readonly string[]): VkWhitelistNamedSlot[] {
    validateTargetSlots(REQUIRED_VK_TARGETS);
    if (vkHashes.length < REQUIRED_VK_TARGETS.length) {
        throw new Error(
            `Cannot build named VK slots: got ${vkHashes.length} VK hash(es), ` +
            `expected ${REQUIRED_VK_TARGETS.length}`,
        );
    }

    return REQUIRED_VK_TARGETS.map(target => ({
        ...target,
        vkHash: vkHashes[target.leafIndex],
    }));
}

// ============================================================================
// HASH FUNCTIONS (matching Noir aztec::protocol::hash::poseidon2_hash)
// ============================================================================

let bbInstance: Barretenberg | null = null;

async function getBB(): Promise<Barretenberg> {
    if (!bbInstance) {
        bbInstance = await createNativeBarretenberg({ threads: 1 });
    }
    return bbInstance;
}

export async function cleanup(): Promise<void> {
    if (bbInstance) {
        await bbInstance.destroy();
        bbInstance = null;
    }
}

/**
 * Compute poseidon2 hash of multiple fields.
 * Matches aztec::protocol::hash::poseidon2_hash in Noir.
 */
export async function poseidon2Hash(inputs: Fr[]): Promise<Fr> {
    const bb = await getBB();
    const result = await bb.poseidon2Hash({
        inputs: inputs.map(f => new Uint8Array(f.toBuffer())),
    });
    return Fr.fromBuffer(Buffer.from(result.hash));
}

/**
 * Hash a VK (115 fields) to a single field using poseidon2.
 * Must match contract's poseidon2_hash(verification_key).
 */
export async function hashVK(vk: Fr[]): Promise<Fr> {
    if (vk.length !== 115) {
        throw new Error(`VK must have 115 fields, got ${vk.length}`);
    }
    return poseidon2Hash(vk);
}

// ============================================================================
// MERKLE TREE CONSTRUCTION
// ============================================================================

/**
 * Build Merkle tree from VK hashes.
 * Zero-pads leaves to fill 2^TREE_DEPTH slots.
 * Returns layers[0] = leaves, layers[depth] = [root].
 */
export async function buildTree(vkHashes: Fr[]): Promise<{
    root: Fr;
    layers: Fr[][];
}> {
    const numLeaves = 2 ** TREE_DEPTH;

    if (vkHashes.length > numLeaves) {
        throw new Error(`Too many VKs: ${vkHashes.length} > ${numLeaves}. Increase TREE_DEPTH.`);
    }

    // Pad with zeros
    const leaves = [...vkHashes];
    while (leaves.length < numLeaves) {
        leaves.push(Fr.ZERO);
    }

    const layers: Fr[][] = [leaves];
    let currentLayer = leaves;

    // Build tree bottom-up
    while (currentLayer.length > 1) {
        const nextLayer: Fr[] = [];
        for (let i = 0; i < currentLayer.length; i += 2) {
            const left = currentLayer[i];
            const right = currentLayer[i + 1];
            const parent = await poseidon2Hash([left, right]);
            nextLayer.push(parent);
        }
        layers.push(nextLayer);
        currentLayer = nextLayer;
    }

    return { root: currentLayer[0], layers };
}

/**
 * Generate Merkle proof for a specific leaf.
 * The proof contains sibling hashes from leaf to root.
 * pathIndices[i] = 0 if node is LEFT child at level i, 1 if RIGHT child.
 * Matches contract's compute_merkle_root() LSB-first bit ordering.
 */
export function generateProof(leafIndex: number, layers: Fr[][]): MerkleProof {
    if (leafIndex < 0 || leafIndex >= layers[0].length) {
        throw new Error(`Invalid leaf index: ${leafIndex}`);
    }

    const path: string[] = [];
    const pathIndices: number[] = [];

    let currentIndex = leafIndex;
    for (let level = 0; level < TREE_DEPTH; level++) {
        const isRightChild = currentIndex % 2 === 1;
        const siblingIndex = isRightChild ? currentIndex - 1 : currentIndex + 1;

        path.push(layers[level][siblingIndex].toString());
        pathIndices.push(isRightChild ? 1 : 0);

        currentIndex = Math.floor(currentIndex / 2);
    }

    return {
        leafIndex,
        vkHash: layers[0][leafIndex].toString(),
        path,
        pathIndices,
    };
}

/**
 * Verify a Merkle proof locally (for testing).
 */
export async function verifyProof(
    proof: MerkleProof,
    expectedRoot: string,
): Promise<boolean> {
    let current = Fr.fromString(proof.vkHash);

    for (let i = 0; i < proof.path.length; i++) {
        const sibling = Fr.fromString(proof.path[i]);
        const isRightChild = proof.pathIndices[i] === 1;

        if (isRightChild) {
            current = await poseidon2Hash([sibling, current]);
        } else {
            current = await poseidon2Hash([current, sibling]);
        }
    }

    return current.toString() === expectedRoot;
}

// ============================================================================
// VALIDATION
// ============================================================================

export interface ValidatedVkWhitelistTree {
    root: Fr;
    leaves: string[];
    namedSlots: VkWhitelistNamedSlot[];
    vkCount: number;
}

function whitelistField(value: unknown, name: string): Fr {
    if (typeof value !== 'string' || !/^0x[0-9a-fA-F]{1,64}$/.test(value)) {
        throw new Error(`VK whitelist ${name} must be a 0x-prefixed field`);
    }
    return Fr.fromString(value);
}

/**
 * Check a parsed whitelist completely: shape, the zero padding, the named
 * slots against `REQUIRED_VK_TARGETS`, each VK against its leaf, the root
 * rebuilt from the leaves, and that root against the approved release root.
 * Throws on the first problem; returns the tree only when all hold.
 */
export async function validateVkWhitelistTree(
    parsed: unknown,
    { expectedRoot = APPROVED_VK_WHITELIST_ROOT }: { expectedRoot?: string } = {},
): Promise<ValidatedVkWhitelistTree> {
    validateTargetSlots(REQUIRED_VK_TARGETS);
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('VK whitelist must be a JSON object');
    }
    const tree = parsed as Record<string, unknown>;
    if (tree.depth !== TREE_DEPTH) {
        throw new Error(`VK whitelist depth must be ${TREE_DEPTH}, got ${String(tree.depth)}`);
    }
    const width = 2 ** TREE_DEPTH;
    if (!Array.isArray(tree.leaves) || tree.leaves.length !== width) {
        throw new Error(`VK whitelist must have exactly ${width} leaves`);
    }
    const leaves = tree.leaves.map((leaf, i) => whitelistField(leaf, `leaf ${i}`));
    if (tree.vkCount !== REQUIRED_VK_TARGETS.length) {
        throw new Error(`VK whitelist vkCount must be ${REQUIRED_VK_TARGETS.length}, got ${String(tree.vkCount)}`);
    }
    const vkCount = REQUIRED_VK_TARGETS.length;
    for (let i = vkCount; i < width; i++) {
        if (!leaves[i].equals(Fr.ZERO)) {
            throw new Error(`VK whitelist padding leaf ${i} must be zero`);
        }
    }
    if (!Array.isArray(tree.namedSlots) || tree.namedSlots.length !== REQUIRED_VK_TARGETS.length) {
        throw new Error(`VK whitelist must name exactly ${REQUIRED_VK_TARGETS.length} slots`);
    }
    const namedSlots: VkWhitelistNamedSlot[] = [];
    for (const target of REQUIRED_VK_TARGETS) {
        const matches = (tree.namedSlots as unknown[]).filter(slot =>
            slot !== null && typeof slot === 'object' &&
            (slot as Record<string, unknown>).leafIndex === target.leafIndex);
        if (matches.length !== 1) {
            throw new Error(`VK whitelist must name leaf ${target.leafIndex} exactly once`);
        }
        const slot = matches[0] as Record<string, unknown>;
        if (slot.name !== target.name || slot.circuitPath !== target.circuitPath) {
            throw new Error(
                `VK whitelist leaf ${target.leafIndex} is named ${String(slot.name)}, expected ${target.name}`,
            );
        }
        if (!whitelistField(slot.vkHash, `slot ${target.name} vkHash`).equals(leaves[target.leafIndex])) {
            throw new Error(`VK whitelist slot ${target.name} does not match leaf ${target.leafIndex}`);
        }
        namedSlots.push({ ...target, vkHash: slot.vkHash as string });
    }
    if (!Array.isArray(tree.vks) || tree.vks.length !== vkCount) {
        throw new Error(`VK whitelist must carry exactly ${vkCount} verification keys`);
    }
    for (let i = 0; i < vkCount; i++) {
        const vk = tree.vks[i];
        if (!Array.isArray(vk)) throw new Error(`VK whitelist vks[${i}] must be a field list`);
        const fields = vk.map((value, j) => whitelistField(value, `vks[${i}][${j}]`));
        if (!(await hashVK(fields)).equals(leaves[i])) {
            throw new Error(`VK whitelist vks[${i}] does not hash to leaf ${i}`);
        }
    }
    const declaredRoot = whitelistField(tree.root, 'root');
    const { root } = await buildTree(leaves);
    if (!root.equals(declaredRoot)) {
        throw new Error('VK whitelist root does not match its leaves');
    }
    if (!root.equals(whitelistField(expectedRoot, 'approved root'))) {
        throw new Error(`VK whitelist root ${root.toString()} is not the approved release root ${expectedRoot}`);
    }
    return {
        root,
        leaves: tree.leaves as string[],
        namedSlots,
        vkCount,
    };
}

// ============================================================================
// FILE PERSISTENCE
// ============================================================================

export function saveTree(tree: MerkleTree): void {
    if (!existsSync('data')) {
        mkdirSync('data', { recursive: true });
    }
    writeFileSync(TREE_FILE, JSON.stringify(tree, null, 2));
    console.log(`Tree saved to ${TREE_FILE}`);
}

export function loadTree(): MerkleTree | null {
    if (!existsSync(TREE_FILE)) {
        return null;
    }
    return JSON.parse(readFileSync(TREE_FILE, 'utf-8'));
}

// ============================================================================
// VK EXTRACTION
// ============================================================================

/**
 * Extract VK from a compiled circuit JSON (UltraHonk format).
 * Uses the pinned native v6 bb CLI, failing closed on missing/incompatible binaries.
 * Returns 115 Fr fields.
 */
export async function extractVKFromCircuit(circuitPath: string): Promise<Fr[]> {
    const { execFileSync } = await import('node:child_process');
    const { join } = await import('node:path');
    const { resolve } = await import('node:path');

    const { mkdtempSync, chmodSync } = await import('node:fs');
    const { tmpdir } = await import('node:os');
    const bbBin = (await nativeBBExecutable()).path;
    const vkOutDir = mkdtempSync(join(tmpdir(), 'lease-vk-extract-'));
    chmodSync(vkOutDir, 0o700);

    const absCircuit = resolve(circuitPath);

    let vkBytes: Buffer;
    try {
        // Native bb write_vk uses the same ZK recursive settings as proving.
        execFileSync(bbBin, [
            'write_vk', '-b', absCircuit, '-o', vkOutDir, '-t', 'noir-recursive',
        ], { stdio: 'pipe', env: { ...process.env, HARDWARE_CONCURRENCY: '1' } });
        vkBytes = readFileSync(join(vkOutDir, 'vk'));
    } finally {
        const { rmSync } = await import('node:fs');
        rmSync(vkOutDir, { recursive: true, force: true });
    }

    const VK_FIELD_COUNT = 115;
    const FIELD_SIZE = 32;

    if (vkBytes.length !== VK_FIELD_COUNT * FIELD_SIZE) {
        throw new Error(`Expected ${VK_FIELD_COUNT * FIELD_SIZE} bytes VK, got ${vkBytes.length}`);
    }

    const fields: Fr[] = [];
    for (let i = 0; i < VK_FIELD_COUNT; i++) {
        const slice = vkBytes.slice(i * FIELD_SIZE, (i + 1) * FIELD_SIZE);
        fields.push(Fr.fromBuffer(Buffer.from(slice)));
    }

    return fields;
}

// ============================================================================
// CLI COMMANDS
// ============================================================================

async function cmdGenerate(): Promise<void> {
    console.log('Generating VK Whitelist Merkle Tree\n');
    assertRequiredVKTargetsPresent();

    const vks: Fr[][] = [];
    const vkHashes: Fr[] = [];

    for (const target of REQUIRED_VK_TARGETS) {
        console.log(`  Loading VK from leaf ${target.leafIndex} (${target.name}): ${target.circuitPath}`);
        const vk = await extractVKFromCircuit(target.circuitPath);
        const vkHash = await hashVK(vk);
        console.log(`  VK Hash: ${vkHash.toString()}`);

        vks.push(vk);
        vkHashes.push(vkHash);
    }

    if (vkHashes.length === 0) {
        console.error('No circuits found. Run: cd circuit && nargo compile');
        process.exit(1);
    }

    console.log(`\nBuilding tree (depth=${TREE_DEPTH}, capacity=${2 ** TREE_DEPTH} VKs)`);
    const { root, layers } = await buildTree(vkHashes);
    const vkHashStrings = vkHashes.map(f => f.toString());

    console.log(`  Root: ${root.toString()}`);

    // Verify proofs for all VKs
    for (let i = 0; i < vkHashes.length; i++) {
        const proof = generateProof(i, layers);
        const valid = await verifyProof(proof, root.toString());
        console.log(`  Proof for VK[${i}]: ${valid ? 'Valid' : 'INVALID'}`);
    }

    const tree: MerkleTree = {
        root: root.toString(),
        depth: TREE_DEPTH,
        leaves: layers[0].map(f => f.toString()),
        namedSlots: buildNamedSlots(vkHashStrings),
        vks: vks.map(vk => vk.map(f => f.toString())),
        vkCount: vkHashes.length,
    };

    saveTree(tree);

    console.log('\nSummary:');
    console.log(`  VKs in tree: ${vkHashes.length}`);
    console.log(`  Tree capacity: ${2 ** TREE_DEPTH}`);
    console.log(`  Root: ${root.toString()}`);

    await cleanup();
}

async function cmdProof(indexStr: string): Promise<void> {
    const index = parseInt(indexStr, 10);

    const tree = loadTree();
    if (!tree) {
        console.error(`No tree found. Run: yarn vk-tree`);
        process.exit(1);
    }

    if (index < 0 || index >= tree.vkCount) {
        console.error(`Invalid index ${index}. Tree has ${tree.vkCount} VKs.`);
        process.exit(1);
    }

    // Rebuild layers from saved hashes
    const vkHashes = tree.leaves.map(s => Fr.fromString(s));
    const { layers } = await buildTree(vkHashes.slice(0, tree.vkCount));

    const proof = generateProof(index, layers);

    console.log('Merkle Proof:\n');
    console.log(`Leaf Index: ${proof.leafIndex}`);
    console.log(`VK Hash: ${proof.vkHash}`);
    console.log(`\nPath (sibling hashes):`);
    proof.path.forEach((h, i) => {
        const side = proof.pathIndices[i] === 0 ? 'L' : 'R';
        console.log(`  [${i}] ${side}: ${h}`);
    });
    console.log(`\nPath Indices: [${proof.pathIndices.join(', ')}]`);

    const valid = await verifyProof(proof, tree.root);
    console.log(`\nVerification: ${valid ? 'Valid' : 'INVALID'}`);

    await cleanup();
}

async function cmdShow(): Promise<void> {
    const tree = loadTree();
    if (!tree) {
        console.error(`No tree found. Run: yarn vk-tree`);
        process.exit(1);
    }

    console.log('VK Whitelist Merkle Tree\n');
    console.log(`Root: ${tree.root}`);
    console.log(`Depth: ${tree.depth}`);
    console.log(`VKs: ${tree.vkCount} / ${2 ** tree.depth}`);
    console.log('\nLeaves (VK hashes):');
    const namesByIndex = new Map(
        (tree.namedSlots ?? []).map(slot => [slot.leafIndex, slot.name]),
    );
    for (let i = 0; i < tree.vkCount; i++) {
        const slotName = namesByIndex.get(i);
        const namePrefix = slotName ? ` ${slotName}` : '';
        console.log(`  [${i}]${namePrefix}: ${tree.leaves[i]}`);
    }
    console.log(`  [${tree.vkCount}..${2 ** tree.depth - 1}] (padding zeros)`);
}

// ============================================================================
// MAIN
// ============================================================================

export async function main(args = process.argv.slice(2)) {
    const command = args[0] || 'generate';

    try {
        switch (command) {
            case 'generate':
                await cmdGenerate();
                break;
            case 'proof':
                await cmdProof(args[1] || '0');
                break;
            case 'show':
                await cmdShow();
                break;
            default:
                console.log('Usage:');
                console.log('  tsx scripts/vk_whitelist_tree.ts generate   # Generate tree');
                console.log('  tsx scripts/vk_whitelist_tree.ts proof 0    # Get proof for leaf 0');
                console.log('  tsx scripts/vk_whitelist_tree.ts show       # Show current tree');
        }
    } catch (e) {
        console.error('Error:', e);
        process.exit(1);
    }
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch((err) => {
        console.error(err);
        process.exit(1);
    });
}

export { TREE_DEPTH, TREE_FILE };
