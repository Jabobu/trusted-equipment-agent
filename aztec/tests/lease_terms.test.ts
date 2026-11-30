import { readFileSync } from 'node:fs';
import { afterAll, describe, expect, it } from 'vitest';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { prcRulesCid } from '../scripts/lib/prc_lease.js';
import { computeDealTermsCommitment } from '../scripts/lib/utils.js';
import { checkInput } from '../apps/cell/coordinator_terms_check.js';
import { cleanup } from '../scripts/lib/vk_whitelist_tree.js';

const vector = JSON.parse(readFileSync(new URL('../../integration/prc-lease-scope/lease-v1-vectors.json', import.meta.url), 'utf8'));
const f = (n: number) => new Fr(BigInt(n));
const a = (n: number) => AztecAddress.fromBigIntUnsafe(BigInt(n));
afterAll(cleanup);

async function sample(withCommitment = false) {
    const v = vector.agreement;
    const body = Buffer.from(v.encoded_hex, 'hex');
    const rules = Fr.fromBuffer(prcRulesCid(f(9).toBuffer(), body));
    const inputs = { dealId: Fr.fromString(`0x${v.fields.job_id}`), rulesCid: rules,
        escrowAmount: f(100), maxTransitions: f(3), registryRoot: f(11), admissionProfileCommitment: f(12),
        deviceBindingCommitment: f(13), cellCommitment: f(14), availabilityEpochSnapshot: f(15),
        openingAuthorizationHash: f(16), cellAddress: a(17), clientAddress: a(18), tokenAddress: a(19) };
    const commitment = withCommitment ? await computeDealTermsCommitment(inputs) : Fr.ZERO;
    const signed = v.encoded_hex + v.signature_hex;
    return {
        job_id: v.fields.job_id, client_pubkey: v.fields.customer_xy,
        prc_signed_agreement: signed, policy_fingerprint: v.fields.policy_fingerprint,
        terms_commitment: commitment.toString(),
        commitment_inputs: { registry_root: inputs.registryRoot.toString(),
            admission_profile_commitment: inputs.admissionProfileCommitment.toString(),
            device_binding_commitment: inputs.deviceBindingCommitment.toString(), cell_commitment: inputs.cellCommitment.toString(),
            availability_epoch_snapshot: inputs.availabilityEpochSnapshot.toString(),
            opening_authorization_commitment: inputs.openingAuthorizationHash.toString(), cell_address: inputs.cellAddress.toString() },
        lease_terms: { schema_version: 'manufacturing_lease_terms/v1', rules_cid: rules.toString(),
            escrow_amount: inputs.escrowAmount.toString(), max_transitions: inputs.maxTransitions.toString(),
            client_address: inputs.clientAddress.toString(), token_address: inputs.tokenAddress.toString(),
            prc: { schema_version: 'prc_lease_terms_v1', signed_agreement_hex: signed,
                policy_fingerprint_hex: v.fields.policy_fingerprint, scope_mask: v.fields.scope_mask,
                original_rules_cid: f(9).toString(), rules_cid: rules.toString() } },
    };
}

describe('lease terms admission', () => {
    it('accepts the existing signed agreement vector and commitment', async () => {
        await expect(checkInput(await sample(true))).resolves.toBeUndefined();
    });
    it('rejects a wrong agreement at T1', async () => {
        const input = await sample();
        input.prc_signed_agreement = '00'.repeat(216);
        await expect(checkInput(input)).rejects.toThrow('T1:');
    });
    it('rejects a modified signed agreement even when the request matches it', async () => {
        const input = await sample();
        const signed = input.prc_signed_agreement.slice(0, -2) + '00';
        input.prc_signed_agreement = input.lease_terms.prc.signed_agreement_hex = signed;
        await expect(checkInput(input)).rejects.toThrow('T1:');
    });
    it('rejects a policy fingerprint other than the coordinator pin', async () => {
        const input = await sample();
        input.policy_fingerprint = '04'.repeat(32);
        await expect(checkInput(input)).rejects.toThrow('T1:');
    });
    it('rejects unbound fields in the retained terms', async () => {
        const input = await sample();
        Object.assign(input.lease_terms, { extra: 'not committed' });
        await expect(checkInput(input)).rejects.toThrow('T1:');
    });
    it('rejects a wrong rules CID at T2', async () => {
        const input = await sample();
        input.lease_terms.prc.rules_cid = f(20).toString();
        await expect(checkInput(input)).rejects.toThrow('T2:');
    });
    it('rejects a wrong outer rules CID at T2', async () => {
        const input = await sample();
        input.lease_terms.rules_cid = f(20).toString();
        await expect(checkInput(input)).rejects.toThrow('T2:');
    });
    it('rejects a wrong commitment input at T3', async () => {
        const input = await sample(true);
        input.commitment_inputs.registry_root = f(20).toString();
        await expect(checkInput(input)).rejects.toThrow('T3:');
    });
    it('checks the agreement before malformed later inputs', async () => {
        const input = await sample();
        input.prc_signed_agreement = '00'.repeat(216);
        input.commitment_inputs.registry_root = '0xzz';
        await expect(checkInput(input)).rejects.toThrow('T1:');
    });
    it('checks the rules CID before malformed commitment inputs', async () => {
        const input = await sample();
        input.lease_terms.prc.rules_cid = f(20).toString();
        input.commitment_inputs.registry_root = '0xzz';
        await expect(checkInput(input)).rejects.toThrow('T2:');
    });
});
