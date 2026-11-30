import { describe, expect, test } from 'vitest';

import {
    assertSettlementProofVkMatchesWhitelist,
} from '../../scripts/lib/settlement_vk_preflight.js';

const ROOT = '0x01898637f047e49d957ea97d7a473978a9ea229d98a79e0b7fa8185e81c153c3';
const LEAF = '0x1b89134a9124db93079f06083c9db8941993c7ad1575637030a1c7268cf46379';
const RUN_11_PROOF_VK = '0x04137e5ea8acd0befd416c46cd9506a49488cbc6ed19c23e029b4a2b40870de7';

describe('settlement VK preflight', () => {
    test('accepts a settlement proof whose vkHash matches the settlement whitelist leaf', () => {
        const result = assertSettlementProofVkMatchesWhitelist({
            proof: { vkHash: LEAF.toUpperCase() },
            vkTree: tree(),
            manifest: {
                deal_terms: {
                    vk_merkle_root: ROOT.replace(/^0x/, ''),
                },
            },
        });

        expect(result).toEqual({
            proofVkHash: LEAF,
            whitelistLeafHash: LEAF,
            whitelistRoot: ROOT,
            manifestVkMerkleRoot: ROOT,
            leafIndex: 0,
        });
    });

    test('rejects a generated proof VK that is not the settlement whitelist leaf before close_channel', () => {
        expectMessage(
            () => assertSettlementProofVkMatchesWhitelist({
                proof: { vkHash: RUN_11_PROOF_VK },
                vkTree: tree(),
                manifest: {
                    class_instance_verification: {
                        channel_state: {
                            vk_merkle_root: ROOT,
                        },
                    },
                },
            }),
            [
                'settlement proof VK is not whitelisted before close_channel',
                `proof.vkHash=${RUN_11_PROOF_VK}`,
                `whitelist.leaf[0]=${LEAF}`,
                `whitelist.root=${ROOT}`,
                `manifest.vk_merkle_root=${ROOT}`,
            ],
        );
    });

    test('rejects local whitelist root drift against the manifest root', () => {
        const wrongRoot = '0x11898637f047e49d957ea97d7a473978a9ea229d98a79e0b7fa8185e81c153c3';
        expectMessage(
            () => assertSettlementProofVkMatchesWhitelist({
                proof: { vkHash: LEAF },
                vkTree: tree(),
                manifest: {
                    deal_terms: {
                        vk_merkle_root: wrongRoot,
                    },
                },
            }),
            [
                'settlement VK whitelist root mismatch before close_channel',
                `proof.vkHash=${LEAF}`,
                `whitelist.leaf[0]=${LEAF}`,
                `whitelist.root=${ROOT}`,
                `manifest.vk_merkle_root=${wrongRoot}`,
            ],
        );
    });
});

function tree() {
    return {
        root: ROOT,
        leaves: [
            LEAF,
            '0x0000000000000000000000000000000000000000000000000000000000000000',
        ],
        namedSlots: [
            {
                leafIndex: 0,
                name: 'deliberately_wrong_slot',
                vkHash: LEAF,
            },
        ],
    };
}

function expectMessage(fn: () => void, parts: string[]): void {
    try {
        fn();
    } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        for (const part of parts) {
            expect(message).toContain(part);
        }
        return;
    }
    throw new Error('expected function to throw');
}
