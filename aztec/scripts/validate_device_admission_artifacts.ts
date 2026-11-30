import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { exit } from 'node:process';

import { loadAndValidateDeviceAdmissionArtifactsOffline } from './lib/device_admission_artifacts.js';

interface Args {
    deviceCert?: string;
    registrationWitness?: string;
    enrollmentEvidence?: string;
    authorityPublicKey?: string;
    authorityPublicKeySha256?: string;
    rootOwnedWitnessDirectory?: boolean;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh scripts/validate_device_admission_artifacts.ts \\
    --device-cert PATH --registration-witness PATH \\
    [--enrollment-evidence PATH] [--authority-public-key HEX] \\
    [--authority-public-key-sha256 HEX] [--root-owned-witness-directory]

Validates the atomic certificate/private-witness relation. The optional
enrollment evidence file contains exactly 442 raw bytes or 884 lowercase hex
characters. Raw ECID input is intentionally unsupported.
`;
}

function parseArgs(argv: string[]): Args {
    const args: Args = {};
    for (let index = 0; index < argv.length; index++) {
        const arg = argv[index];
        if (arg === '--help' || arg === '-h') {
            console.log(usage());
            exit(0);
        } else if (arg === '--device-cert' && argv[index + 1]) {
            args.deviceCert = argv[++index];
        } else if (arg === '--registration-witness' && argv[index + 1]) {
            args.registrationWitness = argv[++index];
        } else if (arg === '--enrollment-evidence' && argv[index + 1]) {
            args.enrollmentEvidence = argv[++index];
        } else if (arg === '--authority-public-key' && argv[index + 1]) {
            args.authorityPublicKey = argv[++index];
        } else if (arg === '--authority-public-key-sha256' && argv[index + 1]) {
            args.authorityPublicKeySha256 = argv[++index];
        } else if (arg === '--root-owned-witness-directory') {
            args.rootOwnedWitnessDirectory = true;
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.deviceCert) throw new Error('--device-cert is required');
    if (!args.registrationWitness) throw new Error('--registration-witness is required');
    return args;
}

function readEvidenceHex(path: string): string {
    const encoded = readFileSync(path);
    if (encoded.length === 442) return encoded.toString('hex');
    const text = encoded.toString('utf8').trim();
    if (/^[0-9a-f]{884}$/.test(text)) return text;
    throw new Error('enrollment evidence must be exactly 442 raw bytes or 884 lowercase hex');
}

async function main(): Promise<void> {
    const args = parseArgs(process.argv.slice(2));
    if (args.authorityPublicKeySha256 !== undefined &&
        !/^[0-9a-f]{64}$/.test(args.authorityPublicKeySha256)) {
        throw new Error('--authority-public-key-sha256 must be 32 bytes of lowercase hex');
    }
    const result = await loadAndValidateDeviceAdmissionArtifactsOffline(
        args.deviceCert!,
        args.registrationWitness!,
        {
            enrollmentEvidenceHex: args.enrollmentEvidence
                ? readEvidenceHex(args.enrollmentEvidence)
                : undefined,
            expectedAuthorityPublicKeyHex: args.authorityPublicKey,
            witnessDirectoryPolicy: args.rootOwnedWitnessDirectory
                ? 'root-traversable'
                : 'actor-private',
        },
    );
    const authorityKeySha256 = createHash('sha256')
        .update(result.parsedCertificate.authorityPublicKey)
        .digest('hex');
    if (args.authorityPublicKeySha256 !== undefined &&
        authorityKeySha256 !== args.authorityPublicKeySha256) {
        throw new Error('admission authority public-key SHA-256 mismatch');
    }
    console.log('DEVICE_ADMISSION_ARTIFACTS_VALID');
    console.log(`SCHEMA=${result.certificate.schema_version}`);
    console.log(`CERTIFICATE_ID=${result.certificateId}`);
    console.log(`DEVICE_ID=${result.parsedCertificate.deviceId.toString('hex')}`);
    console.log(`ATTESTATION_KEY_ID=${result.parsedCertificate.attestationKeyId.toString('hex')}`);
    console.log(`AUTHORITY_PUBLIC_KEY_SHA256=${authorityKeySha256}`);
    console.log('WITNESS_MODE=0600');
    console.log(`ENROLLMENT_EVIDENCE=${args.enrollmentEvidence ? 'verified' : 'not-supplied'}`);
}

main().catch(error => {
    console.error(
        `DEVICE_ADMISSION_ARTIFACTS_INVALID: ${error instanceof Error ? error.message : String(error)}`,
    );
    process.exitCode = 1;
});
