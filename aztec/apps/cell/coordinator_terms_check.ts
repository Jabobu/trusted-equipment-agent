import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { readFileSync } from 'node:fs';
import { checkLeaseTerms, LeaseTermsCheckError } from '../../scripts/lib/lease_terms.js';
import { cleanup } from '../../scripts/lib/vk_whitelist_tree.js';

function field(value: unknown): Fr {
    if (typeof value !== 'string' || !value || value.startsWith('PENDING_')) throw new Error('invalid field');
    return Fr.fromString(value.startsWith('0x') ? value : `0x${value}`);
}

function address(value: unknown): AztecAddress {
    if (typeof value !== 'string' || !value || value.startsWith('PENDING_')) throw new Error('invalid address');
    return AztecAddress.fromStringUnsafe(value.startsWith('0x') ? value : `0x${value}`);
}

export async function checkInput(input: any): Promise<void> {
    const terms = input.lease_terms;
    if (!terms || typeof terms !== 'object' || Array.isArray(terms) ||
        terms.schema_version !== 'manufacturing_lease_terms/v1') throw new Error('T1: invalid lease terms');
    const fields = ['schema_version', 'rules_cid', 'escrow_amount', 'max_transitions', 'client_address', 'token_address'];
    if (terms.prc !== undefined) fields.push('prc');
    if (Object.keys(terms).sort().join(',') !== fields.sort().join(',')) throw new Error('T1: invalid lease terms fields');
    if (terms.prc !== undefined && (!terms.prc || typeof terms.prc !== 'object' || Array.isArray(terms.prc) ||
        Object.keys(terms.prc).sort().join(',') !== ['schema_version', 'signed_agreement_hex', 'policy_fingerprint_hex',
            'scope_mask', 'original_rules_cid', 'rules_cid'].sort().join(','))) throw new Error('T1: invalid PRC terms fields');
    if (terms.prc !== undefined && (typeof input.prc_signed_agreement !== 'string' ||
        typeof input.policy_fingerprint !== 'string')) throw new Error('T1: missing agreement or policy');
    if (terms.prc === undefined && input.prc_signed_agreement != null) throw new Error('T1: missing PRC terms');
    let jobId;
    let clientPublicKey;
    try {
        if (typeof input.client_pubkey !== 'string' || !/^[0-9a-f]{128}$/.test(input.client_pubkey)) throw new Error('invalid client key');
        clientPublicKey = Buffer.from(input.client_pubkey, 'hex');
        jobId = field(input.job_id);
    } catch {
        throw new Error('T1: invalid job or customer key');
    }
    try {
        await checkLeaseTerms({ jobId, clientPublicKey, prc: terms.prc,
        rulesCid: () => field(terms.rules_cid),
        commitmentInputs: () => {
            const i = input.commitment_inputs;
            return {
                dealId: jobId, rulesCid: field(terms.rules_cid),
                escrowAmount: field(terms.escrow_amount), maxTransitions: field(terms.max_transitions),
                registryRoot: field(i.registry_root), admissionProfileCommitment: field(i.admission_profile_commitment),
                deviceBindingCommitment: field(i.device_binding_commitment), cellCommitment: field(i.cell_commitment),
                availabilityEpochSnapshot: field(i.availability_epoch_snapshot),
                openingAuthorizationHash: field(i.opening_authorization_commitment),
                cellAddress: address(i.cell_address), clientAddress: address(terms.client_address),
                tokenAddress: address(terms.token_address),
            };
        },
        expectedCommitment: () => field(input.terms_commitment),
        expectedSignedAgreement: input.prc_signed_agreement ?? undefined,
        policyFingerprint: input.policy_fingerprint ?? undefined });
    } catch (err) {
        if (err instanceof LeaseTermsCheckError) throw new Error(`${err.stage}: ${err.message}`);
        throw err;
    }
}

export async function main(): Promise<void> {
    try {
        await checkInput(JSON.parse(readFileSync(0, 'utf8')));
        console.log(JSON.stringify({ ok: true }));
    } catch (err) {
        const message = err instanceof Error ? err.message : '';
        const stage = /^T[123]:/.exec(message)?.[0] ?? 'T1:';
        const detail = message.slice(stage.length).trim();
        const reasons = new Set(['signed PRC agreement differs from request', 'PRC policy fingerprint differs from coordinator policy',
            'PRC agreement does not match selected opening terms', 'private PRC rules CID mismatch', 'PRC rules CID mismatch',
            'deal_terms_commitment mismatch']);
        console.log(JSON.stringify({ ok: false, reason: `${stage} ${reasons.has(detail) ? detail : 'invalid lease terms'}` }));
    } finally {
        await cleanup();
    }
}

if (import.meta.url === `file://${process.argv[1]}`) void main();
