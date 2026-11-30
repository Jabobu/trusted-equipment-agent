import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, test } from 'vitest';

const repo = resolve(import.meta.dirname, '../../..');

function source(path: string): string {
    return readFileSync(resolve(repo, path), 'utf8');
}

/** Text the non-key-commission images compile: every
 * `#ifdef PRC_KEY_COMMISSION_PROFILE` branch removed, an `#else` branch kept. */
function withoutKeyCommissionBlocks(text: string): string {
    const kept: string[] = [];
    let depth = 0;
    let skippingDepth = 0;
    for (const line of text.split('\n')) {
        const directive = line.trim();
        if (directive.startsWith('#if')) {
            depth += 1;
            if (!skippingDepth && directive.split('/*')[0].trim() === '#ifdef PRC_KEY_COMMISSION_PROFILE') {
                skippingDepth = depth;
                continue;
            }
        } else if (directive.startsWith('#else') && skippingDepth === depth) {
            skippingDepth = 0;
            continue;
        } else if (directive.startsWith('#endif')) {
            depth -= 1;
            if (skippingDepth === depth + 1) {
                skippingDepth = 0;
                continue;
            }
        }
        if (!skippingDepth) kept.push(line);
    }
    expect(depth).toBe(0);
    return kept.join('\n');
}

describe('atomic secure-world source migration', () => {
    test('OP-TEE overlay exposes one guarded caller-restricted P-256 command', () => {
        const core = source(
            'runtime/cell/tee/pta/atomic_attestation_optee/overlay/core/pta/attestation.c',
        );
        const header = source(
            'runtime/cell/tee/pta/atomic_attestation_optee/overlay/lib/libutee/include/pta_attestation.h',
        );
        expect(header).toContain('PTA_ATTESTATION_GET_PLATFORM_EVIDENCE 0x0');
        expect(header).not.toContain('GET_PUBKEY');
        expect(header).not.toContain('HASH_TA_MEMORY');
        expect(core).toContain('#ifndef CFG_TEGRA_FUSE');
        expect(core).toContain('tegra_fuse_get_ecid()');
        expect(core).toContain('put_be32(canonical_ecid, ecid->ecid[3])');
        expect(core).toContain('put_be32(canonical_ecid + 12, ecid->ecid[0])');
        expect(core).toContain('memcmp(&calling->ctx->uuid, &lease_execution_ta_uuid');
        expect(core).not.toContain('uuid_equal(');
        expect(core).toContain('TEE_ALG_ECDSA_P256');
        expect(core).toContain('normalize_low_s(evidence + OFF_SIGNATURE)');
        expect(core).toContain("purpose == PTA_ATTESTATION_PURPOSE_ENROLLMENT");
        expect(core).not.toContain('RSA');
        expect(core).not.toContain('RSASSA');
    });

    test('TA and host expose 442 bytes with no raw ECID command', () => {
        const taHeader = source('runtime/cell/tee/ta/include/lease_execution_ta.h');
        const ta = source('runtime/cell/tee/ta/lease_execution_ta.c');
        const host = source('runtime/cell/tee/host/tee_helper.c');
        const submk = source('runtime/cell/tee/ta/sub.mk');
        expect(taHeader).toContain('#define MFG_ATTEST_EVIDENCE_SIZE      442');
        expect(taHeader).toContain('#define MFG_CELL_COMMITMENT_VERSION 2');
        expect(ta).not.toContain('CMD_GET_ECID');
        expect(host).not.toContain('getecid');
        expect(submk).not.toContain('ecid.c');
        expect(host).toContain('#define MFG_ATTEST_EVIDENCE_SIZE 442');
    });

    test('ordinary salt use is load-only and commissioning is explicit', () => {
        const salt = source('runtime/cell/tee/ta/salt.c');
        const ta = source('runtime/cell/tee/ta/lease_execution_ta.c');
        expect(salt).not.toContain('salt_get_or_create');
        expect(salt).toContain('TEE_Result salt_load');
        expect(salt).toContain('TEE_Result salt_commission');
        expect(salt).toContain('res != TEE_ERROR_ITEM_NOT_FOUND');
        expect(salt).toContain('REE deletion/rollback history remains undetectable');
        expect(ta).toContain('res = salt_load(salt, &commitment_epoch)');
        expect(ta).not.toContain('CMD_COMMISSION_CELL_SALT');
        // Only the key-commission image's CREATE creates the salt.
        expect(ta).toContain('salt_commission(salt, &epoch)');
        expect(withoutKeyCommissionBlocks(ta)).not.toContain('salt_commission');
        expect(withoutKeyCommissionBlocks(salt)).not.toContain('salt_commission');
        expect(withoutKeyCommissionBlocks(salt)).toContain('TEE_Result salt_load');
    });

    test('pinned complete-tree compile check builds the guarded T234 configuration', () => {
        const check = source(
            'runtime/cell/tee/pta/atomic_attestation_optee/compile_check.sh',
        );
        expect(check).toContain('EXPECTED_REVISION=0eced3cd13e02d49a8025ba51645d5fe93452219');
        expect(check).toContain('CFG_ATTESTATION_PTA=y');
        expect(check).toContain('CFG_JETSON_FTPM_HELPER_PTA=y');
        expect(check).toContain('PLATFORM_FLAVOR=t234');
        expect(check).toContain('test -s "$scratch/build/core/tee.elf"');
        expect(check).toContain('test -s "$scratch/build/core/tee-raw.bin"');
    });
});
