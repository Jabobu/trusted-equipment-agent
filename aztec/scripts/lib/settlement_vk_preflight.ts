export const SETTLEMENT_VK_LEAF_INDEX = 0;

export interface SettlementVkPreflightResult {
    proofVkHash: string;
    whitelistLeafHash: string;
    whitelistRoot: string;
    manifestVkMerkleRoot?: string;
    leafIndex: number;
}

interface VkWhitelistLike {
    root: unknown;
    leaves: readonly unknown[];
    namedSlots?: readonly {
        leafIndex: unknown;
        name?: unknown;
        vkHash?: unknown;
    }[];
}

/**
 * Fail before close_channel simulation if the generated settlement proof was
 * built with a VK that is not the exact deployed settlement whitelist leaf.
 */
export function assertSettlementProofVkMatchesWhitelist(params: {
    proof: Record<string, unknown>;
    vkTree: VkWhitelistLike;
    manifest?: Record<string, any>;
    leafIndex?: number;
}): SettlementVkPreflightResult {
    const leafIndex = params.leafIndex ?? SETTLEMENT_VK_LEAF_INDEX;
    const slot = params.vkTree.namedSlots?.find(
        item => Number(item.leafIndex) === leafIndex,
    );
    const proofVkHash = normalizeFieldHex(params.proof.vkHash, 'proof.vkHash');
    const whitelistLeafHash = normalizeFieldHex(
        params.vkTree.leaves[leafIndex] ?? slot?.vkHash,
        `whitelist.leaf[${leafIndex}]`,
    );
    const whitelistRoot = normalizeFieldHex(params.vkTree.root, 'whitelist.root');
    const manifestVkMerkleRoot = manifestVkRoot(params.manifest);
    const diagnostics = [
        `proof.vkHash=${proofVkHash}`,
        `whitelist.leaf[${leafIndex}]=${whitelistLeafHash}`,
        `whitelist.root=${whitelistRoot}`,
        `manifest.vk_merkle_root=${manifestVkMerkleRoot ?? '<missing>'}`,
    ].join('; ');

    if (manifestVkMerkleRoot !== undefined && manifestVkMerkleRoot !== whitelistRoot) {
        throw new Error(
            `settlement VK whitelist root mismatch before close_channel: ${diagnostics}`,
        );
    }
    if (proofVkHash !== whitelistLeafHash) {
        throw new Error(
            `settlement proof VK is not whitelisted before close_channel: ${diagnostics}`,
        );
    }

    return {
        proofVkHash,
        whitelistLeafHash,
        whitelistRoot,
        manifestVkMerkleRoot,
        leafIndex,
    };
}

function manifestVkRoot(manifest: Record<string, any> | undefined): string | undefined {
    const value =
        manifest?.class_instance_verification?.channel_state?.vk_merkle_root ??
        manifest?.settlement?.onchain_preflight?.vk_merkle_root ??
        manifest?.deal_terms?.vk_merkle_root;
    return value === undefined ? undefined : normalizeFieldHex(value, 'manifest.vk_merkle_root');
}

function normalizeFieldHex(value: unknown, name: string): string {
    if (value === undefined || value === null) {
        throw new Error(`${name} is missing`);
    }
    const raw = valueToString(value);
    if (raw.startsWith('PENDING_')) {
        throw new Error(`${name} is pending`);
    }
    const text = raw.replace(/^0x/i, '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(text)) {
        throw new Error(`${name} must be 32 bytes of hex`);
    }
    return `0x${text}`;
}

function valueToString(value: unknown): string {
    if (typeof value === 'string') {
        return value;
    }
    if (typeof value === 'bigint') {
        return value.toString(16).padStart(64, '0');
    }
    const text = (value as { toString?: () => string }).toString?.();
    if (typeof text !== 'string' || text === '[object Object]') {
        throw new Error('field value cannot be stringified');
    }
    return text;
}
