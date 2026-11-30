import { exit } from 'node:process';

import {
    loadAndValidateDeviceRegVkPublic,
} from './lib/device_reg_vk_public.js';
import { cleanup } from './lib/vk_whitelist_tree.js';

interface Args {
    artifact?: string;
    circuit?: string;
    expectedSha256?: string;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh scripts/validate_device_reg_vk_public.ts \\
    --artifact PATH --circuit PATH [--expected-sha256 HEX]

Validates the exact public device_reg VK schema, compiled-circuit SHA-256,
noir-recursive verifier target, public-input count, VK field encoding/count,
optional artifact SHA-256, and Poseidon2 VK hash.
`;
}

function parseArgs(argv: string[]): Args {
    const args: Args = {};
    for (let index = 0; index < argv.length; index++) {
        const arg = argv[index];
        if (arg === '--help' || arg === '-h') {
            console.log(usage());
            exit(0);
        } else if (arg === '--artifact' && argv[index + 1]) {
            args.artifact = argv[++index];
        } else if (arg === '--circuit' && argv[index + 1]) {
            args.circuit = argv[++index];
        } else if (arg === '--expected-sha256' && argv[index + 1]) {
            args.expectedSha256 = argv[++index];
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.artifact) throw new Error('--artifact is required');
    if (!args.circuit) throw new Error('--circuit is required');
    return args;
}

async function main() {
    const args = parseArgs(process.argv.slice(2));
    const artifact = await loadAndValidateDeviceRegVkPublic(args.artifact!, {
        circuitPath: args.circuit,
        expectedSha256: args.expectedSha256,
    });
    console.log('DEVICE_REG_VK_PUBLIC_VALID');
    console.log(`SCHEMA=${artifact.schema_version}`);
    console.log(`CIRCUIT_SHA256=${artifact.circuit_sha256}`);
    console.log(`VERIFIER_TARGET=${artifact.verifier_target}`);
    console.log(`PUBLIC_INPUT_COUNT=${artifact.public_input_count}`);
    console.log(`VK_FIELD_COUNT=${artifact.vk_as_fields.length}`);
    console.log(`VK_HASH=${artifact.vk_hash}`);
}

main()
    .catch(error => {
        console.error(`DEVICE_REG_VK_PUBLIC_INVALID: ${error instanceof Error ? error.message : String(error)}`);
        process.exitCode = 1;
    })
    .finally(async () => {
        await cleanup();
    });
