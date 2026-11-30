import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import type { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import {
    actorSendOpts,
    feePaymentManifestFields,
    parseFeePaymentMode,
} from '../../scripts/lib/utils.js';

const utilsSource = source('../../scripts/lib/utils.ts');
const prepareSource = source('../../apps/client/distributed_client_prepare.ts');
const recoverySource = source('../../apps/client/distributed_client_unopened_recovery.ts');
const registrationSource = source('../../apps/cell/distributed_complete_registration.ts');
const preflightSource = source('../../apps/neutral/direct_fee_juice_preflight.ts');
const wrapperSource = source('../../scripts/run_tsx_aztec_runtime.sh');
const actorSource = source('../../scripts/run_native_actor.sh');
const standaloneSource = source('../../scripts/run_native_standalone_container.sh');
const proxySource = source('../../scripts/lib/native_actor_proxy.mjs');

describe('direct Fee Juice measurement source', () => {
    const actor = AztecAddress.fromBigIntUnsafe(11n);
    const sponsorAddress = AztecAddress.fromBigIntUnsafe(12n);
    const sponsor = {} as SponsoredFeePaymentMethod;

    it('defaults to sponsored and rejects unknown modes', () => {
        expect(parseFeePaymentMode(undefined)).toBe('sponsored');
        expect(parseFeePaymentMode('')).toBe('sponsored');
        expect(parseFeePaymentMode('sponsored')).toBe('sponsored');
        expect(parseFeePaymentMode('preexisting_fee_juice')).toBe('preexisting_fee_juice');
        expect(() => parseFeePaymentMode('claim')).toThrow(/must be sponsored or preexisting_fee_juice/);
    });

    it('omits the complete fee option in direct mode', () => {
        expect(actorSendOpts(actor, 'preexisting_fee_juice', sponsor)).toEqual({ from: actor });
        expect(actorSendOpts(actor, 'preexisting_fee_juice', sponsor)).not.toHaveProperty('fee');
        expect(actorSendOpts(actor, 'sponsored', sponsor)).toEqual({
            from: actor,
            fee: { paymentMethod: sponsor },
        });
    });

    it('records the actual direct or sponsored payer', () => {
        expect(feePaymentManifestFields({
            mode: 'preexisting_fee_juice',
            actorAddress: actor,
            sponsoredFpcAddress: sponsorAddress,
        })).toMatchObject({
            fee_payment_model: 'PREEXISTING_FEE_JUICE',
            fee_payer_address: actor.toString(),
        });
        expect(feePaymentManifestFields({
            mode: 'sponsored',
            actorAddress: actor,
            sponsoredFpcAddress: sponsorAddress,
        })).toMatchObject({
            fee_payment_model: 'SponsoredFPC',
            fee_payer_address: sponsorAddress.toString(),
        });
    });

    it('fails closed instead of silently sponsoring a missing direct-mode alias', () => {
        expect(utilsSource).toContain('direct Fee Juice mode requires a pre-funded initialized account alias');
        expect(prepareSource).toContain('direct Fee Juice mode requires pre-funded alias');
        expect(prepareSource).toContain('feePaymentManifestFields({');
        expect(recoverySource).toContain('actorSendOpts(address, feePaymentMode');
        expect(registrationSource).toContain('feePaymentManifestFields({');
    });

    it('defines a fresh bootstrap and a balance-reconciled disposable smoke', () => {
        expect(preflightSource).toContain('bootstrap requires a fresh wallet alias');
        expect(preflightSource).toContain('new FeeJuicePaymentMethodWithClaim(address, claim)');
        expect(preflightSource).toContain('deployment.send({ from: address })');
        expect(preflightSource).toContain('before - after !== fee');
        expect(preflightSource).toContain('external_payment_method_present: false');
        expect(preflightSource).toContain('claim_private_material_exported_to_evidence: false');
        expect(preflightSource).toContain('--drive-setup-blocks');
        expect(preflightSource).toContain("classification: 'excluded_fee_bootstrap'");
        expect(preflightSource).toContain("TokenContract.deploy(");
        expect(preflightSource).toContain("receiptMetric('excluded_setup_block_driver_account'");
        expect(preflightSource).not.toMatch(/console\.log\([^\n]*(ANVIL_PRIVATE_KEY|claimSecret)/);
    });

    it('propagates the mode through the Docker runtime wrapper', () => {
        expect(wrapperSource).toContain('run_native_actor.sh');
        expect(actorSource).toMatch(/for name in [^\n]*AZTEC_FEE_PAYMENT_MODE/);
        expect(actorSource).toMatch(/for name in [^\n]*ANVIL_PRIVATE_KEY/);
        expect(actorSource).toMatch(/for name in [^\n]*TX_MEASUREMENT_OUT/);
        expect(actorSource).toContain('NATIVE_ACTOR_ANVIL_URL=$anvil_url');
        expect(proxySource).toContain('ANVIL_RPC_URL: anvil');
        expect(standaloneSource).toMatch(/for name in [^\n]*AZTEC_FEE_PAYMENT_MODE/);
        expect(standaloneSource).toMatch(/for name in [^\n]*TX_MEASUREMENT_OUT/);
    });
});

function source(relative: string): string {
    return readFileSync(new URL(relative, import.meta.url), 'utf8');
}
