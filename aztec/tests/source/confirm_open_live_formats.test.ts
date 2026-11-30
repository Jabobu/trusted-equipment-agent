import { describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
// Regression (R4 S5 campaign, 16 Nov): the customer's open confirmation crashed on the provider's
// OpenAcceptedNotice, whose tx_hash (like every hex field it writes) has no 0x prefix. Fixtures here
// use the field formats recorded in that live run: notice and Receipt0Ready fields without 0x, the
// customer's deposit manifest with 0x addresses. TxHash is the real class, not a mock.
const seen = vi.hoisted(() => ({ hashes: [] as string[], receipt0: 0n }));
vi.mock('@aztec-labs/aztec.js/node', () => ({ createAztecNodeClient: () => ({
    getTxReceipt: async (hash: any) => {
        seen.hashes.push(hash.toString());
        return { isMined: () => true, hasExecutionSucceeded: () => true, blockNumber: 7 };
    },
}) }));
vi.mock('../../scripts/lib/native_wallet.js', async () => {
    const { AztecAddress } = await import('@aztec-labs/aztec.js/addresses');
    const { ContractInitializationStatus } = await import('@aztec-labs/aztec.js/wallet');
    return { createNativeWallet: async () => ({
        getAccounts: async () => [{ alias: 'client', item: AztecAddress.fromStringUnsafe(`0x${'09'.repeat(32)}`) }],
        getContractMetadata: async () => ({ initializationStatus: ContractInitializationStatus.INITIALIZED }),
        stop: async () => {},
    }) };
});
vi.mock('../../contract/artifacts/ManufacturingChannel.js', () => ({ ManufacturingChannelContract: { artifact: {}, at: async () => ({}) } }));
vi.mock('../../registry_contract/artifacts/DeviceRegistry.js', () => ({ DeviceRegistryContract: { artifact: {} } }));
vi.mock('../../scripts/lib/contract_instance_checks.js', () => ({
    registerAndVerifyPublishedContractInstance: async () => ({ report: {} }), serializeContractInstanceReport: () => ({}) }));
vi.mock('../../scripts/lib/receipt_sync.js', () => ({ waitForReceiptSync: async () => {},
    stopWalletAfterReceiptSync: async (wallet: any) => wallet.stop() }));
vi.mock('../../scripts/lib/utils.js', async () => {
    const { Fr } = await import('@aztec-labs/aztec.js/fields');
    return { STATUS_OPEN: 1n, statusLabel: (s: bigint) => String(s), readChannelStatus: async () => 1n,
        readLatestReceiptHash: async () => new Fr(seen.receipt0) };
});
import { main } from '../../apps/client/distributed_client_confirm_open.js';

function signed(message: Record<string, string>, key: any, pub: string): Record<string, string> {
    const body: Record<string, string> = { ...message, sender_pubkey: pub };
    const sorted: Record<string, string> = {};
    for (const k of Object.keys(body).sort()) sorted[k] = body[k];
    const signature = sign('sha256', Buffer.from(JSON.stringify(sorted)), { key, dsaEncoding: 'ieee-p1363' });
    return { ...body, signature: signature.toString('hex') };
}

describe('customer open confirmation with live record formats', () => {
    it('accepts the provider notice tx_hash without 0x and queries the prefixed hash', async () => {
        const dir = mkdtempSync(join(tmpdir(), 'confirm-open-formats-'));
        try {
            const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
            const jwk = publicKey.export({ format: 'jwk' }) as any;
            const pub = Buffer.concat([Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]).toString('hex');
            const bare = (b: string) => b.repeat(32);
            const deal = bare('ab'), channel = bare('0c'), openTx = bare('1e'), receipt0 = bare('05');
            seen.hashes = []; seen.receipt0 = BigInt(`0x${receipt0}`);
            const manifest = { schema_version: 'distributed_deployment_manifest_v1', status: 'DEAL_INIT_DEPOSIT_READY',
                run: { run_id: 'run', deal_id_hex: deal },
                deployed: { channel_address: `0x${channel}`, registry_address: `0x${bare('01')}`, channel_instance_hex: 'aa' },
                parties: { client_wallet_alias: 'client' } };
            const notice = signed({ schema_version: 'distributed_comms_v2', message_type: 'OpenAcceptedNotice',
                from_role: 'cell', run_id: 'run', generated_at: '2026-11-16T18:46:51Z', deal_id: deal,
                channel_address: channel, tx_hash: openTx, public_inputs_hash: bare('77') }, privateKey, pub);
            const ready = { schema_version: 'distributed_comms_v2', message_type: 'Receipt0Ready', run_id: 'run',
                deal_id: deal, channel_address: channel, receipt_0_hash: receipt0 };
            const paths = ['manifest', 'ready', 'notice'].map(n => join(dir, `${n}.json`));
            [manifest, ready, notice].forEach((v, i) => writeFileSync(paths[i], JSON.stringify(v)));
            const out = join(dir, 'OpenConfirmed.json');
            await main(['--manifest', paths[0], '--receipt0-ready', paths[1], '--open-accepted-notice', paths[2],
                '--out', out, '--expected-cell-comms-pubkey', pub]);
            expect(seen.hashes).toEqual([`0x${openTx}`]);
            const confirmation = JSON.parse(readFileSync(out, 'utf8'));
            expect(confirmation.status).toBe('OPEN_CONFIRMED');
            expect(confirmation.open_tx_hash).toBe(openTx);  // output format unchanged
        } finally { rmSync(dir, { recursive: true, force: true }); }
    });
});
