import { describe, expect, it, vi } from 'vitest';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';

import { ManufacturingChannelContract } from '../../contract/artifacts/ManufacturingChannel.js';

import {
    canonicalChannelKey,
    parseInitializationSecretInput,
    readPublicTermsCommitment,
    readTokenContractClassId,
} from '../../apps/cell/coordinator_channel_initialization.js';

describe('coordinator Channel Initialization Request', () => {
    it('accepts one canonical nonzero BN254 key', () => {
        const key = '01'.repeat(32);
        expect(parseInitializationSecretInput(JSON.stringify({
            schema_version: 'manufacturing_initialization_request/v1',
            channel_decryption_key: key,
        }))).toEqual({
            schema_version: 'manufacturing_initialization_request/v1',
            channel_decryption_key: key,
        });
    });

    it.each([
        '',
        '00'.repeat(32),
        '11',
        'ff'.repeat(32),
        'not-hex',
    ])('rejects an invalid Channel key without echoing it: %s', (key) => {
        expect(() => canonicalChannelKey(key)).toThrow(/channel_decryption_key/);
        try {
            canonicalChannelKey(key);
        } catch (err) {
            expect(String(err)).not.toContain(key || 'never-present');
        }
    });

    it('rejects added fields in the secret-bearing stdin object', () => {
        expect(() => parseInitializationSecretInput(JSON.stringify({
            schema_version: 'manufacturing_initialization_request/v1',
            channel_decryption_key: '01'.repeat(32),
            debug_copy: true,
        }))).toThrow(/unexpected fields/);
    });

    it('passes the token address from stdin to the node and reads its current class', async () => {
        const input = parseInitializationSecretInput(JSON.stringify({
            schema_version: 'manufacturing_initialization_request/v1',
            channel_decryption_key: '01'.repeat(32),
            token_address: '02',
        }));
        expect(input.token_address).toBe(`0x${'00'.repeat(31)}02`);
        const getContract = vi.fn().mockResolvedValue({
            currentContractClassId: { toString: () => `0x${'ab'.repeat(32)}` },
        });
        await expect(readTokenContractClassId({ getContract }, input.token_address))
            .resolves.toBe(`0x${'ab'.repeat(32)}`);
        expect(getContract.mock.calls[0][0].toString()).toBe(input.token_address);
        getContract.mockResolvedValue(undefined);
        await expect(readTokenContractClassId({ getContract }, input.token_address)).resolves.toBeNull();
        getContract.mockRejectedValue(new Error('node unavailable'));
        await expect(readTokenContractClassId({ getContract }, input.token_address)).resolves.toBeNull();
    });

    it('reads the public commitment with the cell wallet account', async () => {
        const from = {} as any;
        // The SDK's return shape: { result, ...offchain output } (aztec.js 6.0.0).
        const simulate = vi.fn().mockResolvedValue({ result: 0x1234n, offchainEffects: [], offchainMessages: [] });
        const channel = { methods: { get_deal_terms_commitment: () => ({ simulate }) } } as any;
        await expect(readPublicTermsCommitment(channel, from)).resolves.toBe(`0x${'0'.repeat(60)}1234`);
        expect(simulate).toHaveBeenCalledWith({ from });
        simulate.mockResolvedValue({ result: undefined, offchainEffects: [], offchainMessages: [] });
        await expect(readPublicTermsCommitment(channel, from)).resolves.toBeNull();
        simulate.mockRejectedValue(new Error('unreadable'));
        await expect(readPublicTermsCommitment(channel, from)).resolves.toBeNull();
    });

    // Live B0, 13 Nov (normal_paid_lifecycle-20261113T142705Z): the coordinator refused
    // begin with 'T5: channel terms commitment unreadable' because the reader called
    // toString() on simulate()'s return object. This drives the SDK's own
    // ContractFunctionInteraction.simulate() for the real channel artifact, so the return
    // shape and the ABI decoding are the SDK's; only the wallet's simulateTx is a stub.
    it.each([
        ['a full-width commitment', `0x${'30'.repeat(32)}`],
        ['a commitment with leading zero bytes', `0x${'00'.repeat(31)}05`],
    ])('reads %s through the SDK simulate() of the channel artifact', async (_label, commitment) => {
        const value = Fr.fromString(commitment);
        const simulateTx = vi.fn().mockResolvedValue({
            getPublicReturnValues: () => [{ values: [value] }],
            offchainEffects: [],
            publicInputs: { constants: { anchorBlockHeader: { globalVariables: { timestamp: 0n } } } },
        });
        const wallet = { simulateTx } as any;
        const channel = ManufacturingChannelContract.at(AztecAddress.fromStringUnsafe(`0x${'00'.repeat(30)}1234`), wallet);
        const from = AztecAddress.fromStringUnsafe(`0x${'00'.repeat(30)}5678`);
        const returned = await channel.methods.get_deal_terms_commitment().simulate({ from });
        expect(Object.keys(returned)).toContain('result');          // the shape the reader must handle
        await expect(readPublicTermsCommitment(channel, from)).resolves.toBe(commitment);
        expect(simulateTx).toHaveBeenCalled();
    });
});
