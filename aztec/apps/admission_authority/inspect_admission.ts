import { exit } from 'node:process';

import {
    inspectLabOemCeremony,
    type LabOemExpectedInputHashes,
    type LabOemProvisioningPaths,
} from '../../scripts/lib/admission_authority.js';

interface Args extends Partial<LabOemProvisioningPaths>, Partial<LabOemExpectedInputHashes> {}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/admission_authority/inspect_admission.ts \\
    --challenge-request PATH --attestation-capture PATH \\
    --measurement-policy PATH --policy-provenance PATH --output-root PATH \\
    --expect-challenge-sha256 HEX --expect-capture-sha256 HEX \\
    --expect-policy-sha256 HEX --expect-provenance-sha256 HEX \\
    --expect-evidence-sha256 HEX --expect-receipt-key-sha256 HEX

Read-only D3 inspector. It never creates, changes, publishes, repairs,
quarantines, or deletes a transaction and never prints private contents.
`;
}

export function parseInspectionArgs(argv: string[]): {
    paths: LabOemProvisioningPaths;
    expectedInputHashes: LabOemExpectedInputHashes;
} {
    const args: Args = {};
    const options: Record<string, keyof Args> = {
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
    const required = Object.values(options);
    for (const key of required) {
        if (!args[key]) throw new Error(`required inspector argument is missing: ${key}`);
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
    const args = parseInspectionArgs(process.argv.slice(2));
    const result = await inspectLabOemCeremony({ mode: 'production', ...args });
    console.log('LAB_OEM_D3_INSPECTION_COMPLETE');
    console.log(`CEREMONY_ID=${result.ceremonyId}`);
    console.log(`CEREMONY_STATE=${result.state}`);
    console.log(`FINAL_CEREMONY_DIRECTORY=${result.finalDirectory}`);
    if (result.transactionDirectory) {
        console.log(`TRANSACTION_DIRECTORY=${result.transactionDirectory}`);
    }
    if (result.reason) console.log(`REVIEW_REASON=${result.reason}`);
    if (result.certificateSha256) console.log(`CERTIFICATE_SHA256=${result.certificateSha256}`);
    if (result.witnessTransportSha256) {
        console.log(`WITNESS_TRANSPORT_SHA256=${result.witnessTransportSha256}`);
    }
    if (result.authorityPublicKeySha256) {
        console.log(`AUTHORITY_PUBLIC_KEY_SHA256=${result.authorityPublicKeySha256}`);
    }
    if (result.manifestSha256) console.log(`CEREMONY_MANIFEST_SHA256=${result.manifestSha256}`);
    console.log('PRIVATE_VALUES_LOGGED=false');
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch(error => {
        console.error(`LAB_OEM_D3_INSPECTION_FAILED: ${error instanceof Error ? error.message : String(error)}`);
        process.exitCode = 1;
    });
}
