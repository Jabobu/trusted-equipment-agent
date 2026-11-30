import { describe, expect, it, vi } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
// Regression (R4 review, Sol P1): the provider's normal zero-work close receives the provider-built
// OPEN manifest, which keeps the registry and VK roots only under open.onchain_preflight.
const fixture = vi.hoisted(() => ({ status: 1n, sends: 0, registryRoot: 14n }));
const word = (n: number) => `0x${n.toString(16).padStart(64, '0')}`;
vi.mock('@aztec-labs/aztec.js/node', () => ({ createAztecNodeClient: () => ({}) }));
vi.mock('../../contract/artifacts/ManufacturingChannel.js', () => ({ ManufacturingChannelContract: {
    artifact: {}, at: async () => ({ methods: { zero_work_close: () => ({ kind: 'zero_work_close' }) } }),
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
vi.mock('../../scripts/lib/tx_measurement.js', () => ({
    txMeasurementFromEnv: () => undefined,
    sendWithTxMeasurement: async () => {
        fixture.sends++; fixture.status = 2n;
        return { receipt: { txHash: `0x${'5'.repeat(64)}`, blockNumber: 42 } };
    },
}));
vi.mock('../../apps/client/distributed_client_close_finalize.js', async () => {
    const { writeFileSync } = await import('node:fs');
    return { writeReadbackEffect: (path: string, value: unknown) => writeFileSync(path, JSON.stringify(value)) };
});
vi.mock('../../scripts/lib/onchain_preflight.js', async importOriginal => {
    const original = await importOriginal<any>();
    const { Fr } = await import('@aztec-labs/aztec.js/fields');
    const { AztecAddress } = await import('@aztec-labs/aztec.js/addresses');
    return { ...original, readOnchainChannelState: async () => ({ status: fixture.status, settledSequence: 0n,
        challengeWindow: 3n, finalReceiptHash: new Fr(11n), latestReceiptHash: new Fr(11n),
        registryAddress: AztecAddress.fromStringUnsafe(`0x${'1'.padStart(64, '0')}`), registryRoot: new Fr(fixture.registryRoot),
        vkMerkleRoot: new Fr(15n), dealTermsCommitment: new Fr(16n), acceptanceDeadlineBlock: 100n,
        currentBlock: 41n, currentBlockSource: 'test' }) };
});
import { main } from '../../apps/client/distributed_client_zero_work_close.js';

describe('provider zero-work close with a provider-built OPEN manifest', () => {
    it('reads the roots from the retained OPEN preflight and sends exactly one close', async () => {
        const dir = mkdtempSync(join(tmpdir(), 'r4-zero-normal-'));
        try {
            const manifestPath = join(dir, 'manifest.open.json'), out = join(dir, 'zero-close.json');
            // Shape of runtime/cell/provider/open.py: no registry.registry_root, no deal_terms.vk_merkle_root.
            const manifest = { schema_version: 'distributed_deployment_manifest_v1', status: 'OPEN_ACCEPTED',
                run: { run_id: 'run', deal_id_hex: word(7) }, parties: { cell_address: word(8), client_address: word(9) },
                deployed: { registry_address: word(1), channel_address: word(2), token_address: word(3), channel_instance_hex: 'aa' },
                deal_terms: { deal_terms_commitment: word(16) }, open: { onchain_preflight: {
                    registry_root_snapshot: word(14), vk_merkle_root: word(15) } } };
            writeFileSync(manifestPath, JSON.stringify(manifest));
            const args = ['--manifest', manifestPath, '--out', out, '--actor-role', 'cell'];
            fixture.status = 1n; fixture.sends = 0; fixture.registryRoot = 14n;
            await main(args);
            const result = JSON.parse(readFileSync(out, 'utf8'));
            expect(result.status).toBe('ZERO_WORK_CLOSE_PENDING');
            expect(result.zero_work_close.tx_hash).toBeDefined();
            expect(fixture.sends).toBe(1);
            // A root that differs from the retained OPEN preflight still refuses before any send.
            fixture.status = 1n; fixture.sends = 0; fixture.registryRoot = 99n;
            await expect(main(['--manifest', manifestPath, '--out', join(dir, 'other.json'), '--actor-role', 'cell']))
                .rejects.toThrow('registry root snapshot');
            expect(fixture.sends).toBe(0);
        } finally { rmSync(dir, { recursive: true, force: true }); }
    });
});
