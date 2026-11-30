import { describe, expect, it, vi } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const fixture = vi.hoisted(() => ({ status: 2n, sequence: 0n, finalHash: 11n, mined: true, sends: 0 }));
const word = (n: number) => `0x${n.toString(16).padStart(64, '0')}`;
vi.mock('@aztec-labs/aztec.js/node', () => ({ createAztecNodeClient: () => ({
    getTxReceipt: async (tx: any) => ({ txHash: tx, blockNumber: 41,
        isMined: () => fixture.mined, hasExecutionSucceeded: () => fixture.mined }),
}) }));
vi.mock('../../contract/artifacts/ManufacturingChannel.js', () => ({ ManufacturingChannelContract: {
    artifact: {}, at: async () => ({ methods: { zero_work_close: () => { fixture.sends++; throw Error('unexpected send'); } } }),
} }));
vi.mock('../../registry_contract/artifacts/DeviceRegistry.js', () => ({ DeviceRegistryContract: { artifact: {}, at: async () => ({}) } }));
vi.mock('../../scripts/lib/utils.js', async importOriginal => {
    const original = await importOriginal<any>();
    return { ...original, createTestWallet: async () => ({ wallet: { stop: async () => {} }, address: {}, sendOpts: {} }),
        receiptMetric: () => ({ action: 'zero_work_close' }) };
});
vi.mock('../../scripts/lib/settlement_actor.js', () => ({ parseSettlementActorRole: (role: string) => role,
    resolveSettlementActor: ({ role }: any) => ({ role, walletAlias: 'cell' }),
    assertSettlementActorAddress: () => {}, settlementActorMetricFields: () => ({}) }));
vi.mock('../../scripts/lib/contract_instance_checks.js', () => ({
    registerAndVerifyPublishedContractInstance: async () => ({ report: {} }), serializeContractInstanceReport: () => ({}) }));
vi.mock('../../scripts/lib/receipt_sync.js', () => ({ waitForReceiptSync: async () => {},
    stopWalletAfterReceiptSync: async (wallet: any) => wallet.stop() }));
vi.mock('../../apps/client/distributed_client_close_finalize.js', async () => {
    const { writeFileSync } = await import('node:fs');
    return { writeReadbackEffect: (path: string, value: unknown) => writeFileSync(path, JSON.stringify(value)) };
});
vi.mock('../../scripts/lib/onchain_preflight.js', async importOriginal => {
    const original = await importOriginal<any>();
    const { Fr } = await import('@aztec-labs/aztec.js/fields');
    const { AztecAddress } = await import('@aztec-labs/aztec.js/addresses');
    return { ...original, readOnchainChannelState: async () => ({ status: fixture.status, settledSequence: fixture.sequence,
        challengeWindow: 3n, finalReceiptHash: new Fr(fixture.finalHash), latestReceiptHash: new Fr(11n),
        registryAddress: AztecAddress.fromStringUnsafe(`0x${'1'.padStart(64, '0')}`), registryRoot: new Fr(14n),
        vkMerkleRoot: new Fr(15n), dealTermsCommitment: new Fr(16n), acceptanceDeadlineBlock: 100n,
        currentBlock: 41n, currentBlockSource: 'test' }) };
});
import { main } from '../../apps/client/distributed_client_zero_work_close.js';

describe('zero-work close readback actor', () => {
    it('proves a mined zero close without another send or invented preflight', async () => {
        const dir = mkdtempSync(join(tmpdir(), 'r4-zero-readback-'));
        try {
            const manifestPath = join(dir, 'manifest.open.json'), out = join(dir, 'readback.json'), tx = word(99);
            const manifest = { schema_version: 'distributed_deployment_manifest_v1', status: 'OPEN_ACCEPTED',
                run: { run_id: 'run', deal_id_hex: word(7) }, parties: { cell_address: word(8), client_address: word(9) },
                deployed: { registry_address: word(1), channel_address: word(2), token_address: word(3), channel_instance_hex: 'aa' },
                deal_terms: { deal_terms_commitment: word(16) }, open: { onchain_preflight: {
                    registry_root_snapshot: word(14), vk_merkle_root: word(15) } } };
            writeFileSync(manifestPath, JSON.stringify(manifest));
            const args = ['--manifest', manifestPath, '--out', out, '--actor-role', 'cell', '--readback-zero-close',
                '--expected-zero-close-tx-hash', tx];
            fixture.status = 2n; fixture.sequence = 0n; fixture.finalHash = 11n; fixture.mined = true; fixture.sends = 0;
            await main(args);
            const result = JSON.parse(readFileSync(out, 'utf8'));
            expect(result.status).toBe('ZERO_WORK_CLOSE_PENDING');
            expect(result.zero_work_close.preflight).toBe(null);
            expect(result.zero_work_close.readback.tx_hash).toBe(tx);
            expect(fixture.sends).toBe(0);
            expect(JSON.parse(readFileSync(manifestPath, 'utf8'))).toEqual(manifest);
            fixture.sequence = 1n;
            await expect(main(args)).rejects.toThrow('sequence is not zero');
            fixture.sequence = 0n; fixture.finalHash = 12n;
            await expect(main(args)).rejects.toThrow('zero-work final receipt hash');
            fixture.finalHash = 11n; fixture.mined = false;
            await expect(main(args)).rejects.toThrow('not mined successfully');
            expect(fixture.sends).toBe(0);
        } finally { rmSync(dir, { recursive: true, force: true }); }
    });
});
