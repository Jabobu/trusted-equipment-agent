import { afterAll, describe, expect, test } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { Fr } from '@aztec-labs/aztec.js/fields';

import {
    VK_LEAF_ACCEPT_AND_OPEN,
    VK_LEAF_SETTLEMENT,
    VK_LEAF_TERMINAL_RELEASE,
} from '../../scripts/lib/utils.js';
import {
    APPROVED_VK_WHITELIST_ROOT,
    REQUIRED_VK_TARGETS,
    validateVkWhitelistTree,
    assertRequiredVKTargetsPresent,
    buildNamedSlots,
    buildTree,
    generateProof,
    verifyProof,
    cleanup,
} from '../../scripts/lib/vk_whitelist_tree.js';

describe('VK whitelist tree generation metadata', () => {
    afterAll(async () => { await cleanup(); });
    test('pins required named slots to leaves 0-2', () => {
        expect(REQUIRED_VK_TARGETS.map(({ leafIndex, name, circuitPath }) => ({
            leafIndex,
            name,
            circuitPath,
        }))).toEqual([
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
    });

    test('fails closed when any required circuit target is missing', () => {
        const existingTargets = new Set(['circuit/target/accept_and_open.json']);

        expect(() => assertRequiredVKTargetsPresent(path => existingTargets.has(path)))
            .toThrow(
                /Missing required VK circuit target\(s\):[\s\S]*leaf 0 \(receipt_base_cosig_receipt_only\)[\s\S]*leaf 2 \(terminal_release\)/,
            );
    });

    test('records named slots with the generated VK hashes', () => {
        const hashes = [
            '0x0000000000000000000000000000000000000000000000000000000000000001',
            '0x0000000000000000000000000000000000000000000000000000000000000002',
            '0x0000000000000000000000000000000000000000000000000000000000000003',
        ];

        expect(buildNamedSlots(hashes)).toEqual([
            {
                leafIndex: 0,
                name: 'receipt_base_cosig_receipt_only',
                circuitPath: 'circuit/target/receipt_base_cosig_receipt_only.json',
                vkHash: hashes[0],
            },
            {
                leafIndex: 1,
                name: 'accept_and_open',
                circuitPath: 'circuit/target/accept_and_open.json',
                vkHash: hashes[1],
            },
            {
                leafIndex: 2,
                name: 'terminal_release',
                circuitPath: 'circuit/target/terminal_release.json',
                vkHash: hashes[2],
            },
        ]);
    });

    test('production whitelist holds the three V1 statements, settlement at leaf 0', () => {
        const vkTree = JSON.parse(readFileSync('data/vk_whitelist.json', 'utf-8'));
        const receiptOnlySlot = vkTree.namedSlots.find(
            (slot: { leafIndex: number }) => slot.leafIndex === 0,
        );

        expect(receiptOnlySlot).toEqual({
            leafIndex: 0,
            name: 'receipt_base_cosig_receipt_only',
            circuitPath: 'circuit/target/receipt_base_cosig_receipt_only.json',
            vkHash: vkTree.leaves[0],
        });
        expect(vkTree.vkCount).toBe(3);
        expect(vkTree.namedSlots.map((slot: { name: string }) => slot.name)).not.toContain('receipt_verifier');
        // Independently checked using native Noir rc.3 / tests/fixtures/native_vk_tree.
        expect(vkTree.leaves.slice(0, 3)).toEqual([
            '0x1ba0dc3916a27ecdb63adf49be6fda7ffba2b2622be79b6e565d2d9c1f52446f',
            '0x19aa75c24949f6338de2520c7240c83755ee403bec9a60b1f69bf126917663ea',
            '0x12845663851d0edc56b118c056e5fdcf4ba51fecee6a607c136c542ddb21d3ac',
        ]);
        expect(vkTree.leaves.slice(3).every((leaf: string) => BigInt(leaf) === 0n)).toBe(true);
        expect(vkTree.root).toBe('0x1a64a5dc6b9b5059ef52e256ee60ece976b22bc5e3c292e2b12a16a78ac71a51');
        expect(existsSync('circuit/target/receipt_base_cosig_receipt_only.json')).toBe(true);
        expect(existsSync('circuit/target/receipt_base_cosig.json')).toBe(false);
    });
    test('the approved root pin equals the generated whitelist and the real tree validates (B1, N4)', async () => {
        const tree = JSON.parse(readFileSync('data/vk_whitelist.json', 'utf8'));
        expect(APPROVED_VK_WHITELIST_ROOT).toBe(tree.root);
        const validated = await validateVkWhitelistTree(tree);
        expect(validated.root.toString()).toBe(APPROVED_VK_WHITELIST_ROOT);
        expect(validated.vkCount).toBe(3);
        expect(validated.namedSlots.map(slot => slot.name)).toEqual(REQUIRED_VK_TARGETS.map(t => t.name));
        // Case-insensitive root comparison through Fr.
        await expect(validateVkWhitelistTree(tree, { expectedRoot: APPROVED_VK_WHITELIST_ROOT.toUpperCase().replace('0X', '0x') }))
            .resolves.toBeDefined();
    });

    test('a valid tree is refused against a different approved root', async () => {
        const tree = JSON.parse(readFileSync('data/vk_whitelist.json', 'utf8'));
        await expect(validateVkWhitelistTree(tree, {
            expectedRoot: '0x1344f60d8ad5bdf5be3ef23dc062d3e0a1e4d3ac4b8fa86ab79f187b70d6368f',
        })).rejects.toThrow(/is not the approved release root/);
    });

    test.each([
        ['wrong depth', (t: any) => { t.depth = 5; }, /depth must be 4/],
        ['short leaf list', (t: any) => { t.leaves = t.leaves.slice(0, 15); }, /exactly 16 leaves/],
        ['wrong vkCount', (t: any) => { t.vkCount = 4; }, /vkCount must be 3/],
        ['slot hash differs from its leaf', (t: any) => { t.namedSlots[0].vkHash = t.leaves[1]; }, /does not match leaf 0/],
        ['missing VKs', (t: any) => { t.vks = t.vks.slice(0, 2); }, /exactly 3 verification keys/],
        ['non-field leaf', (t: any) => { t.leaves[0] = 'not-a-field'; }, /leaf 0 must be a 0x-prefixed field/],
        ['not an object', (_t: any) => 'nope', /must be a JSON object/],
    ])('refuses %s', async (_label, mutate, message) => {
        const tree = JSON.parse(readFileSync('data/vk_whitelist.json', 'utf8'));
        const replaced = mutate(tree);
        await expect(validateVkWhitelistTree(replaced === undefined ? tree : replaced)).rejects.toThrow(message);
    });

    test('the contract and actor leaf constants agree with the named slots (N4)', () => {
        const contract = readFileSync('contract/src/main.nr', 'utf8');
        const leaf = (name: string) => Number(new RegExp(`global ${name}: Field = (\\d+);`).exec(contract)?.[1]);
        expect(leaf('VK_LEAF_SETTLEMENT')).toBe(VK_LEAF_SETTLEMENT);
        expect(leaf('VK_LEAF_ACCEPT_AND_OPEN')).toBe(VK_LEAF_ACCEPT_AND_OPEN);
        expect(leaf('VK_LEAF_TERMINAL_RELEASE')).toBe(VK_LEAF_TERMINAL_RELEASE);
        expect(REQUIRED_VK_TARGETS.map(t => t.leafIndex)).toEqual([
            VK_LEAF_SETTLEMENT, VK_LEAF_ACCEPT_AND_OPEN, VK_LEAF_TERMINAL_RELEASE,
        ]);
    });

    test('earlier authorization roots reject the current settlement VK membership', async () => {
        const tree = JSON.parse(readFileSync('data/vk_whitelist.json', 'utf8'));
        const { layers } = await buildTree(tree.leaves.slice(0, 3).map((field: string) => Fr.fromString(field)));
        const path = generateProof(0, layers);
        expect(await verifyProof(path, tree.root)).toBe(true);
        // v5 root, and the earlier v6 root that also authorized receipt_verifier.
        for (const root of ['0x1344f60d8ad5bdf5be3ef23dc062d3e0a1e4d3ac4b8fa86ab79f187b70d6368f',
                            '0x0cbc70e31245c25bcde17e8c9551f3de1decd786df2f1eae8dd974255cadc83c']) {
            expect(await verifyProof(path, root)).toBe(false);
        }
    });

});
