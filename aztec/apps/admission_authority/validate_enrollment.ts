import { exit } from 'node:process';

import {
    loadAndValidateLabOemEnrollment,
} from '../../scripts/lib/admission_authority.js';

interface Args {
    challengeRequest?: string;
    attestationCapture?: string;
    measurementPolicy?: string;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/admission_authority/validate_enrollment.ts \\
    --challenge-request PATH --attestation-capture PATH \\
    --measurement-policy PATH

Performs the read-only D2 enrollment validation. It creates no replay marker,
authority key, certificate, witness, or other artifact, and prints hashes only.
`;
}

function parseArgs(argv: string[]): Required<Args> {
    const args: Args = {};
    const options: Record<string, keyof Args> = {
        '--challenge-request': 'challengeRequest',
        '--attestation-capture': 'attestationCapture',
        '--measurement-policy': 'measurementPolicy',
    };
    for (let index = 0; index < argv.length; index++) {
        const arg = argv[index];
        if (arg === '--help' || arg === '-h') {
            console.log(usage());
            exit(0);
        }
        const key = options[arg];
        if (!key || !argv[index + 1]) {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
        args[key] = argv[++index];
    }
    for (const key of [
        'challengeRequest',
        'attestationCapture',
        'measurementPolicy',
    ] as const) {
        if (!args[key]) {
            throw new Error(
                `--${key.replace(/[A-Z]/g, value => `-${value.toLowerCase()}`)} is required`,
            );
        }
    }
    return args as Required<Args>;
}

async function main(): Promise<void> {
    const args = parseArgs(process.argv.slice(2));
    const enrollment = await loadAndValidateLabOemEnrollment(
        args.challengeRequest,
        args.attestationCapture,
        args.measurementPolicy,
    );
    console.log('LAB_OEM_ENROLLMENT_VALID');
    console.log(`CAPTURE_SHA256=${enrollment.captureHash.toString('hex')}`);
    console.log(`EVIDENCE_SHA256=${enrollment.evidenceHash.toString('hex')}`);
    console.log(
        `RECEIPT_PUBLIC_KEY_SHA256=${enrollment.receiptPublicKeySha256.toString('hex')}`,
    );
    console.log('PRIVATE_VALUES_LOGGED=false');
}

main().catch(error => {
    console.error(
        `LAB_OEM_ENROLLMENT_INVALID: ${error instanceof Error ? error.message : String(error)}`,
    );
    process.exitCode = 1;
});
