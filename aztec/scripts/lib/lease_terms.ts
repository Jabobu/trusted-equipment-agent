import { Fr } from '@aztec-labs/aztec.js/fields';
import { prcRulesCid, validateSignedAgreement } from './prc_lease.js';
import { computeDealTermsCommitment, type DealTermsCommitmentParams } from './utils.js';

type PrcTerms = {
    schema_version: string;
    signed_agreement_hex: string;
    policy_fingerprint_hex: string;
    scope_mask: number;
    original_rules_cid: string;
    rules_cid: string;
};

export class LeaseTermsCheckError extends Error {
    constructor(readonly stage: 'T1' | 'T2' | 'T3', message: string) {
        super(message);
    }
}

function exactHex(value: unknown, size: number, name: string): Buffer {
    if (typeof value !== 'string' || !new RegExp(`^[0-9a-f]{${size * 2}}$`).test(value)) {
        throw new Error(`${name} must be ${size} bytes of lowercase hex`);
    }
    return Buffer.from(value, 'hex');
}

function field(value: unknown, name: string): Fr {
    if (typeof value !== 'string' || !value || value.startsWith('PENDING_')) throw new Error(`${name} is missing`);
    return Fr.fromString(value.startsWith('0x') ? value : `0x${value}`);
}

export async function checkLeaseTerms(params: {
    jobId: Fr;
    rulesCid: () => Fr;
    commitmentInputs: () => DealTermsCommitmentParams;
    expectedCommitment: () => Fr;
    clientPublicKey: Uint8Array;
    prc?: PrcTerms;
    expectedSignedAgreement?: string;
    policyFingerprint?: string;
    onAgreementBody?: (body: Buffer) => void;
}): Promise<{ commitment: Fr; agreementBody?: Buffer }> {
    let body: Buffer | undefined;
    if (params.prc !== undefined) {
        const terms = params.prc;
        try {
            if (terms.schema_version !== 'prc_lease_terms_v1') throw new Error('invalid PRC terms schema');
            const signed = exactHex(terms.signed_agreement_hex, 216, 'signed PRC agreement');
            const policy = exactHex(terms.policy_fingerprint_hex, 32, 'PRC policy fingerprint');
            if (params.expectedSignedAgreement !== undefined && terms.signed_agreement_hex !== params.expectedSignedAgreement)
                throw new Error('signed PRC agreement differs from request');
            if (params.policyFingerprint !== undefined && terms.policy_fingerprint_hex !== params.policyFingerprint)
                throw new Error('PRC policy fingerprint differs from coordinator policy');
            body = validateSignedAgreement(signed, params.jobId.toBuffer(), params.clientPublicKey, policy, terms.scope_mask);
        } catch (err) {
            throw new LeaseTermsCheckError('T1', err instanceof Error ? err.message : 'invalid PRC agreement');
        }
        params.onAgreementBody?.(body);
        try {
            const original = field(terms.original_rules_cid, 'original PRC rules CID');
            const derived = Fr.fromBuffer(prcRulesCid(original.toBuffer(), body));
            if (!derived.equals(field(terms.rules_cid, 'private PRC rules CID'))) throw new Error('private PRC rules CID mismatch');
            if (!derived.equals(params.rulesCid())) throw new Error('PRC rules CID mismatch');
        } catch (err) {
            throw new LeaseTermsCheckError('T2', err instanceof Error ? err.message : 'invalid PRC rules CID');
        }
    }
    try {
        const commitment = await computeDealTermsCommitment(params.commitmentInputs());
        if (!commitment.equals(params.expectedCommitment())) throw new Error('deal_terms_commitment mismatch');
        return { commitment, agreementBody: body };
    } catch (err) {
        throw new LeaseTermsCheckError('T3', err instanceof Error ? err.message : 'invalid commitment');
    }
}
