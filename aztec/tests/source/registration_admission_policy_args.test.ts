import { describe, expect, test } from 'vitest';

import { main as bootstrapMain } from '../../apps/cell/distributed_bootstrap_deploy.js';
import { main as proofMain } from '../../apps/cell/generate_reg_proof.js';

const actors = [
    ['registration bootstrap', bootstrapMain],
    ['registration proof', proofMain],
] as const;

describe('registration admission directory policy arguments', () => {
    for (const [label, main] of actors) {
        test(`${label} rejects a duplicate root-owned policy before effects`, async () => {
            await expect(main([
                '--root-owned-witness-directory',
                '--root-owned-witness-directory',
            ])).rejects.toThrow('duplicate argument: --root-owned-witness-directory');
        });

        test(`${label} rejects unknown and incomplete arguments before effects`, async () => {
            await expect(main(['--unknown-policy'])).rejects.toThrow(
                'unknown or incomplete argument: --unknown-policy',
            );
            await expect(main(['--device-cert'])).rejects.toThrow(
                'unknown or incomplete argument: --device-cert',
            );
        });
    }
});
