import { mkdtempSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { afterAll, describe, expect, test, vi } from 'vitest';

import {
    BUNDLED_VK_WHITELIST_PATH,
    defaultVkWhitelistPath,
    main,
    parseArgs,
    preflightInitDeposit,
} from '../../apps/client/distributed_client_init_deposit.js';
import { buildTree, cleanup } from '../../scripts/lib/vk_whitelist_tree.js';
import { loadApprovedVkWhitelistTree } from '../../scripts/lib/utils.js';

const aztec = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const REAL_WHITELIST = join(aztec, 'data/vk_whitelist.json');

const BASE_ARGV = [
    '--manifest', 'm.json',
    '--opening-package', 'pkg.json',
    '--opening-authorization', 'auth.json',
    '--private-state', 'priv.json',
];

afterAll(async () => { await cleanup(); });

describe('distributed_client_init_deposit VK whitelist path resolution', () => {
    test('precedence: --vk-whitelist, AZTEC_VK_WHITELIST_PATH, LEASE_ACCEPTANCE_AZTEC_DIR, bundled actor default', () => {
        // Layer 4: resolved from the actor source, never the working directory.
        expect(BUNDLED_VK_WHITELIST_PATH).toBe(REAL_WHITELIST);
        expect(defaultVkWhitelistPath({})).toBe(REAL_WHITELIST);
        // Layer 3.
        expect(defaultVkWhitelistPath({ LEASE_ACCEPTANCE_AZTEC_DIR: '/checkout/aztec' }))
            .toBe('/checkout/aztec/data/vk_whitelist.json');
        // Layer 2 over 3.
        expect(defaultVkWhitelistPath({
            AZTEC_VK_WHITELIST_PATH: '/explicit/vk_whitelist.json',
            LEASE_ACCEPTANCE_AZTEC_DIR: '/checkout/aztec',
        })).toBe('/explicit/vk_whitelist.json');
        // Layer 1 over 2 and 3.
        expect(parseArgs([...BASE_ARGV, '--vk-whitelist', '/override/vk.json'], {
            AZTEC_VK_WHITELIST_PATH: '/env/vk.json',
            LEASE_ACCEPTANCE_AZTEC_DIR: '/checkout/aztec',
        }).vkWhitelist).toBe('/override/vk.json');
        expect(parseArgs(BASE_ARGV, { LEASE_ACCEPTANCE_AZTEC_DIR: '/checkout/aztec' }).vkWhitelist)
            .toBe('/checkout/aztec/data/vk_whitelist.json');
        expect(parseArgs(BASE_ARGV, {}).vkWhitelist).toBe(REAL_WHITELIST);
    });

    test('the bundled default does not depend on the working directory', () => {
        const cwd = process.cwd();
        const elsewhere = mkdtempSync(join(tmpdir(), 'init-deposit-cwd-'));
        try {
            process.chdir(elsewhere);
            expect(defaultVkWhitelistPath({})).toBe(REAL_WHITELIST);
        } finally {
            process.chdir(cwd);
        }
    });
});

function realTree(): any {
    return JSON.parse(readFileSync(REAL_WHITELIST, 'utf8'));
}

function flipHexDigit(value: string): string {
    const last = value[value.length - 1];
    return value.slice(0, -1) + (last === '0' ? '1' : '0');
}

async function selfConsistentUnapprovedTree(): Promise<any> {
    // Swap leaves 0 and 1 together with their VKs and slot hashes: every
    // internal check holds, only the root is not the approved one.
    const tree = realTree();
    [tree.leaves[0], tree.leaves[1]] = [tree.leaves[1], tree.leaves[0]];
    [tree.vks[0], tree.vks[1]] = [tree.vks[1], tree.vks[0]];
    for (const slot of tree.namedSlots) slot.vkHash = tree.leaves[slot.leafIndex];
    tree.root = (await buildTree(tree.leaves.map((leaf: string) => Fr.fromString(leaf)))).root.toString();
    return tree;
}

const BAD_TREES: Array<[string, () => Promise<any> | any, RegExp]> = [
    ['flipped root', () => ({ ...realTree(), root: flipHexDigit(realTree().root) }), /root does not match its leaves/],
    ['renamed slot', () => {
        const tree = realTree();
        tree.namedSlots[1].name = 'receipt_verifier';
        return tree;
    }, /leaf 1 is named receipt_verifier/],
    ['missing slot', () => {
        const tree = realTree();
        tree.namedSlots = tree.namedSlots.slice(0, 2);
        return tree;
    }, /name exactly 3 slots/],
    ['VK not matching its leaf', () => {
        const tree = realTree();
        tree.vks[2][7] = flipHexDigit(tree.vks[2][7]);
        return tree;
    }, /vks\[2\] does not hash to leaf 2/],
    ['non-zero padding leaf', () => {
        const tree = realTree();
        tree.leaves[9] = '0x' + '0'.repeat(63) + '1';
        return tree;
    }, /padding leaf 9 must be zero/],
    ['self-consistent tree with an unapproved root', selfConsistentUnapprovedTree, /is not the approved release root/],
];

function spies() {
    return {
        createTestWallet: vi.fn(async () => { throw new Error('must not open a wallet'); }),
        deployManufacturingChannel: vi.fn(async () => { throw new Error('must not deploy'); }),
        initAndDeposit: vi.fn(async () => { throw new Error('must not deposit'); }),
        sendWithTxMeasurement: vi.fn(async () => { throw new Error('must not send'); }),
    };
}

function expectNothingSent(deps: ReturnType<typeof spies>) {
    expect(deps.createTestWallet).not.toHaveBeenCalled();
    expect(deps.deployManufacturingChannel).not.toHaveBeenCalled();
    expect(deps.initAndDeposit).not.toHaveBeenCalled();
    expect(deps.sendWithTxMeasurement).not.toHaveBeenCalled();
}

describe('distributed_client_init_deposit refuses a wrong whitelist before any wallet or send (B1)', () => {
    test('a missing whitelist file', async () => {
        const deps = spies();
        const missing = join(mkdtempSync(join(tmpdir(), 'vk-missing-')), 'vk_whitelist.json');
        await expect(main([...BASE_ARGV, '--vk-whitelist', missing], deps as any))
            .rejects.toThrow(/VK whitelist not found/);
        expectNothingSent(deps);
    });

    test('a symlinked or malformed whitelist file', async () => {
        const deps = spies();
        const dir = mkdtempSync(join(tmpdir(), 'vk-bad-'));
        symlinkSync(REAL_WHITELIST, join(dir, 'link.json'));
        await expect(main([...BASE_ARGV, '--vk-whitelist', join(dir, 'link.json')], deps as any))
            .rejects.toThrow(/regular non-symlink file/);
        writeFileSync(join(dir, 'garbled.json'), '{"root": ');
        await expect(main([...BASE_ARGV, '--vk-whitelist', join(dir, 'garbled.json')], deps as any))
            .rejects.toThrow(/not valid JSON/);
        expectNothingSent(deps);
    });

    test.each(BAD_TREES)('%s', async (_label, make, message) => {
        const deps = spies();
        const path = join(mkdtempSync(join(tmpdir(), 'vk-tree-')), 'vk_whitelist.json');
        writeFileSync(path, JSON.stringify(await make()));
        await expect(main([...BASE_ARGV, '--vk-whitelist', path], deps as any)).rejects.toThrow(message);
        await expect(preflightInitDeposit(parseArgs([...BASE_ARGV, '--vk-whitelist', path], {})))
            .rejects.toThrow(message);
        expectNothingSent(deps);
    });

    test('the approved whitelist passes and the next refusal is still before any wallet', async () => {
        const deps = spies();
        const missingManifest = join(mkdtempSync(join(tmpdir(), 'vk-ok-')), 'm.json');
        const argv = ['--manifest', missingManifest, '--opening-package', 'pkg.json',
            '--opening-authorization', 'auth.json', '--private-state', 'priv.json'];
        await expect(main(argv, deps as any)).rejects.toThrow(/file not found/);
        expectNothingSent(deps);
        const tree = await loadApprovedVkWhitelistTree(REAL_WHITELIST);
        expect(tree.vkCount).toBe(3);
    });
});
