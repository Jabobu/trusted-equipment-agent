import { exit } from 'node:process';

import {
    provisionLabOem,
    type LabOemExpectedInputHashes,
    type LabOemProvisioningPaths,
} from '../../scripts/lib/admission_authority.js';

interface Args extends Partial<LabOemProvisioningPaths>, Partial<LabOemExpectedInputHashes> {
    mode?: string;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/admission_authority/offline_provision.ts \\
    --mode production \\
    --challenge-request PATH --attestation-capture PATH \\
    --measurement-policy PATH --policy-provenance PATH \\
    --output-root PATH \\
    --expect-challenge-sha256 HEX --expect-capture-sha256 HEX \\
    --expect-policy-sha256 HEX --expect-provenance-sha256 HEX \\
    --expect-evidence-sha256 HEX --expect-receipt-key-sha256 HEX

Runs one offline transactional lab-OEM ceremony. The existing owner-only
output root and all input paths must be absolute, durable, and outside the
repository and public Jetson package tree. The command creates one private
transaction tree, validates it, then publishes it with one directory rename.
It has no key, master, blind, test-material, resume, overwrite, or cleanup
flags and never prints private material or witness contents.
`;
}

function parseArgs(argv: string[]): {
    paths: LabOemProvisioningPaths;
    expectedInputHashes: LabOemExpectedInputHashes;
} {
    const args: Args = {};
    const options: Record<string, keyof Args> = {
        '--mode': 'mode',
        '--challenge-request': 'challengeRequest',
        '--attestation-capture': 'attestationCapture',
        '--measurement-policy': 'measurementPolicy',
        '--policy-provenance': 'policyProvenance',
        '--output-root': 'outputRoot',
        '--expect-challenge-sha256': 'challengeRequestSha256',
        '--expect-capture-sha256': 'attestationCaptureSha256',
        '--expect-policy-sha256': 'measurementPolicySha256',
        '--expect-provenance-sha256': 'policyProvenanceSha256',
        '--expect-evidence-sha256': 'evidenceSha256',
        '--expect-receipt-key-sha256': 'receiptPublicKeySha256',
    };
    for (let index = 0; index < argv.length; index++) {
        const arg = argv[index];
        if (arg === '--help' || arg === '-h') {
            console.log(usage());
            exit(0);
        }
        const key = options[arg];
        if (!key || !argv[index + 1]) throw new Error(`unknown or incomplete argument: ${arg}`);
        args[key] = argv[++index];
    }
    if (args.mode !== 'production') {
        throw new Error('--mode production is required; test material is not accepted by this entrypoint');
    }
    const required: Array<keyof Args> = [
        'challengeRequest',
        'attestationCapture',
        'measurementPolicy',
        'policyProvenance',
        'outputRoot',
        'challengeRequestSha256',
        'attestationCaptureSha256',
        'measurementPolicySha256',
        'policyProvenanceSha256',
        'evidenceSha256',
        'receiptPublicKeySha256',
    ];
    for (const key of required) {
        if (!args[key]) throw new Error(`required production argument is missing: ${key}`);
    }
    return {
        paths: {
            challengeRequest: args.challengeRequest!,
            attestationCapture: args.attestationCapture!,
            measurementPolicy: args.measurementPolicy!,
            policyProvenance: args.policyProvenance!,
            outputRoot: args.outputRoot!,
        },
        expectedInputHashes: {
            challengeRequestSha256: args.challengeRequestSha256!,
            attestationCaptureSha256: args.attestationCaptureSha256!,
            measurementPolicySha256: args.measurementPolicySha256!,
            policyProvenanceSha256: args.policyProvenanceSha256!,
            evidenceSha256: args.evidenceSha256!,
            receiptPublicKeySha256: args.receiptPublicKeySha256!,
        },
    };
}

async function main(): Promise<void> {
    const args = parseArgs(process.argv.slice(2));
    const result = await provisionLabOem({ mode: 'production', ...args });
    console.log('LAB_OEM_D3_CEREMONY_COMPLETE');
    console.log(`CEREMONY_ID=${result.ceremonyId}`);
    console.log(`FINAL_CEREMONY_DIRECTORY=${result.finalDirectory}`);
    console.log(`EXISTING_COMPLETED_CEREMONY=${result.existing}`);
    console.log(`CERTIFICATE_SHA256=${result.certificateSha256}`);
    console.log(`WITNESS_TRANSPORT_SHA256=${result.witnessSha256}`);
    console.log(`AUTHORITY_PUBLIC_KEY_SHA256=${result.oemPublicKeyHash}`);
    console.log(`CEREMONY_MANIFEST_SHA256=${result.manifestSha256}`);
    console.log('PRIVATE_VALUES_LOGGED=false');
}

main().catch(error => {
    console.error(`LAB_OEM_D3_CEREMONY_FAILED: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
});
