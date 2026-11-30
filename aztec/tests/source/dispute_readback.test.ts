import {beforeEach, describe, expect, it, vi} from 'vitest';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {Fr} from '@aztec-labs/aztec.js/fields';
const mocked = vi.hoisted(() => ({read: vi.fn(), sync: vi.fn(async () => {})}));
vi.mock('../../scripts/lib/onchain_preflight.js', async original => ({
    ...(await original<typeof import('../../scripts/lib/onchain_preflight.js')>()), readOnchainChannelState: mocked.read,
}));
vi.mock('../../scripts/lib/receipt_sync.js', () => ({waitForReceiptSync: mocked.sync, stopWalletAfterReceiptSync: async () => {}}));
import {readbackDispute} from '../../apps/cell/distributed_cell_dispute.js';
const tx='0x'+'01'.repeat(32), block='0x'+'02'.repeat(32);
const field=(n:number) => `0x${n.toString(16).padStart(64,'0')}`;
const address={toString: () => 'cell', equals: () => true};
const proof={publicInputs:[field(2),field(9),field(2),field(1),field(3),field(4)],metadata:{receiptHash:field(2)}};
const state={status:3n,settledSequence:2n,latestReceiptHash:new Fr(1n),finalReceiptHash:new Fr(2n),
    clientAuthorizationKeyCommitment:new Fr(3n),sessionReceiptKeyCommitment:new Fr(4n),
    dealTermsCommitment:new Fr(5n),challengeWindow:3n,currentBlock:20n};
const receipt={txHash:{toString:()=>tx},blockHash:{toString:()=>block},blockNumber:19,
    isMined:()=>true,hasExecutionSucceeded:()=>true};
function params(reportPath:string) { return {node:{getTxReceipt:async()=>receipt},wallet:{},channel:{},registry:{},
    from:address,nodeUrl:'http://node',hash:tx,proof,manifest:{deal_terms:{deal_terms_commitment:field(5)}},
    manifestPath:'/manifest',proofPath:'/proof',reportPath,actor:{role:'cell',walletAlias:'cell',expectedAddress:address},
    actorAddress:address,channelReport:{},registryReport:{}}; }
beforeEach(() => { mocked.read.mockReset(); mocked.sync.mockClear(); mocked.read.mockResolvedValue(state); });
describe('zero-send dispute readback', () => {
    it('writes bound report with no invented pre-state', async () => {
        const dir=mkdtempSync(join(tmpdir(),'r4-dispute-'));
        try { const path=join(dir,'report.json'); await readbackDispute(params(path) as any);
            const report=JSON.parse(readFileSync(path,'utf8'));
            expect(report.before).toBeNull(); expect(report.outcome).toBe('DISPUTED');
            expect(report.dispute_tx_hash).toBe(tx); expect(report.after.settled_sequence).toBe('2');
            expect(report.readback.block_hash).toBe(block); expect(mocked.sync).toHaveBeenCalledOnce();
        } finally { rmSync(dir,{recursive:true,force:true}); }
    });
    it('refuses reverted receipt or incorrect disputed state before writing', async () => {
        const dir=mkdtempSync(join(tmpdir(),'r4-dispute-'));
        try { const path=join(dir,'report.json'); const p=params(path);
            p.node.getTxReceipt=async()=>({...receipt,hasExecutionSucceeded:()=>false});
            await expect(readbackDispute(p as any)).rejects.toThrow('not mined successfully');
            mocked.read.mockResolvedValue({...state, settledSequence:3n});
            await expect(readbackDispute(params(path) as any)).rejects.toThrow('settled sequence mismatch');
        } finally { rmSync(dir,{recursive:true,force:true}); }
    });
});
