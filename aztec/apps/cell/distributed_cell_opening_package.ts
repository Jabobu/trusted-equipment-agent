/**
 * Cell role action: capture live attestation/commitment evidence, build
 * OpeningPackage and update the manifest.
 */

import { Fr } from '@aztec-labs/aztec.js/fields';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import {
    createECDH,
    createPrivateKey,
    sign,
} from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import {
    parseOpeningRequestV1,
    openingRequestHash,
} from '../../scripts/lib/atomic_attestation_protocol.js';
import {
    assertCellCommitmentFields,
    computeOpeningCommitmentChallenge,
    sha256Bytes,
} from '../../scripts/lib/cell_commitment_statement.js';
import {
    computeOpeningPlatformChallenge,
    normalizeP256LowS,
} from '../../scripts/lib/platform_attestation.js';
import { poseidon2Hash } from '../../scripts/lib/vk_whitelist_tree.js';
import {
    captureCellCommitmentStatement,
    readReceiptPublicKey,
} from './tee_commitment_statement.js';

interface Args {
    manifest?: string;
    runId?: string;
    dealId?: string;
    openingRequest?: string;
    commsPrivateKey?: string;
    outDir?: string;
    out?: string;
    manifestOut?: string;
    teeHelper: string;
    noSudo: boolean;
    sudoStdin: boolean;
    coordinatorTlsCert?: string;
    coordinatorTlsHost?: string;
    coordinatorTlsPort?: string;
}

const SCHEMA_VERSION = 'distributed_comms_v2';
const SECP256R1_CURVE = 'prime256v1';

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/cell/distributed_cell_opening_package.ts \\
    --manifest deployment_manifest.json \\
    --opening-request OpeningRequest.json \\
    --comms-private-key jetson_cell_comms_key.json \\
    --out-dir /opt/manufacturing-cell/aztec/distributed_signoff/RUN

Options:
  --out PATH          OpeningPackage path. Default: <out-dir>/OpeningPackage.json.
  --manifest-out P   Updated manifest path. Default: overwrite --manifest.
  --run-id ID       Signed request run ID (with --deal-id, use provider manifest).
  --deal-id HEX     Signed request deal ID (with --run-id).
  --tee-helper PATH  Default: /opt/manufacturing-cell/bin/tee_helper.
  --no-sudo          Call tee_helper directly instead of sudo -n tee_helper.
  --sudo-stdin       Read sudo password from stdin for each tee_helper call.
  --coordinator-tls-cert PATH
                      Public coordinator TLS certificate to bind into the
                      signed OpeningPackage. Default:
                      JETSON_COORD_TLS_CERT_PATH or
                      /opt/manufacturing-cell/config/server.crt.
  --coordinator-tls-host HOST
                      Coordinator TLS hostname to bind. Default:
                      JETSON_COORD_HOST or manifest.run.jetson_coord_host.
  --coordinator-tls-port PORT
                      Coordinator TLS port to bind. Default:
                      JETSON_COORD_PORT, manifest.run.jetson_coord_port, or
                      9443.
`;
}

export function parseArgs(argv: string[]): Args {
    const args: Args = {
        teeHelper: '/opt/manufacturing-cell/bin/tee_helper',
        noSudo: false,
        sudoStdin: false,
    };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') {
            console.log(usage());
            exit(0);
        } else if (arg === '--manifest' && argv[i + 1]) {
            args.manifest = argv[++i];
        } else if (arg === '--run-id' && argv[i + 1]) {
            args.runId = argv[++i];
        } else if (arg === '--deal-id' && argv[i + 1]) {
            args.dealId = argv[++i];
        } else if (arg === '--opening-request' && argv[i + 1]) {
            args.openingRequest = argv[++i];
        } else if (arg === '--comms-private-key' && argv[i + 1]) {
            args.commsPrivateKey = argv[++i];
        } else if (arg === '--out-dir' && argv[i + 1]) {
            args.outDir = argv[++i];
        } else if (arg === '--out' && argv[i + 1]) {
            args.out = argv[++i];
        } else if (arg === '--manifest-out' && argv[i + 1]) {
            args.manifestOut = argv[++i];
        } else if (arg === '--tee-helper' && argv[i + 1]) {
            args.teeHelper = argv[++i];
        } else if (arg === '--no-sudo') {
            args.noSudo = true;
        } else if (arg === '--sudo-stdin') {
            args.sudoStdin = true;
        } else if (arg === '--coordinator-tls-cert' && argv[i + 1]) {
            args.coordinatorTlsCert = argv[++i];
        } else if (arg === '--coordinator-tls-host' && argv[i + 1]) {
            args.coordinatorTlsHost = argv[++i];
        } else if (arg === '--coordinator-tls-port' && argv[i + 1]) {
            args.coordinatorTlsPort = argv[++i];
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (args.noSudo && args.sudoStdin) {
        throw new Error('--no-sudo and --sudo-stdin are mutually exclusive');
    }
    for (const key of ['manifest', 'openingRequest', 'commsPrivateKey'] as const) {
        if (!args[key]) {
            throw new Error(`missing required --${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`);
        }
    }
    if (Boolean(args.runId) !== Boolean(args.dealId)) {
        throw new Error('--run-id and --deal-id must be provided together');
    }
    if (args.runId) {
        for (const key of ['manifestOut', 'coordinatorTlsCert', 'coordinatorTlsHost', 'coordinatorTlsPort'] as const) {
            if (!args[key]) {
                throw new Error(`missing required --${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)} with --run-id`);
            }
        }
    }
    return args;
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const manifestPath = resolve(args.manifest!);
    const manifestOutPath = resolve(args.manifestOut ?? args.manifest!);
    const manifest = readJson(manifestPath);
    const openingRequestArtifact = readJson(resolve(args.openingRequest!));
    if (openingRequestArtifact.schema_version !== 'mfg_opening_request_artifact/v1' ||
        openingRequestArtifact.status !== 'OUTSTANDING') {
        throw new Error('opening request artifact must be OUTSTANDING v1');
    }
    const openingRequestBytes = Buffer.from(requiredString(
        openingRequestArtifact.opening_request_hex,
        'opening_request_hex',
    ), 'hex');
    const request = parseOpeningRequestV1(openingRequestBytes);
    const requestHash = openingRequestHash(openingRequestBytes);
    if (openingRequestArtifact.opening_request_hash !== requestHash.toString('hex')) {
        throw new Error('opening request artifact hash mismatch');
    }
    const runId = requiredString(args.runId ?? manifest.run?.run_id, 'manifest.run.run_id');
    const dealId = frHex(request.dealId);
    const expectedDealId = args.dealId
        ? cleanHex32(args.dealId, 'deal_id')
        : manifest.run?.deal_id_hex;
    if (expectedDealId !== dealId) {
        throw new Error('deal ID differs from opening request');
    }
    if (args.runId) {
        manifest.run = { ...(manifest.run ?? {}), run_id: runId, deal_id_hex: dealId };
    }
    const outDir = resolve(args.outDir ?? dirname(manifestPath));
    const openingPackagePath = resolve(args.out ?? `${outDir}/OpeningPackage.json`);
    const coordinatorTlsCertPath = resolve(
        args.coordinatorTlsCert
        ?? process.env.JETSON_COORD_TLS_CERT_PATH
        ?? '/opt/manufacturing-cell/config/server.crt',
    );
    const coordinatorTlsHost = requiredString(
        args.coordinatorTlsHost
        ?? process.env.JETSON_COORD_HOST
        ?? manifest.run?.jetson_coord_host,
        'coordinator_tls_host',
    );
    const coordinatorTlsPort = cleanPort(
        args.coordinatorTlsPort
        ?? process.env.JETSON_COORD_PORT
        ?? manifest.run?.jetson_coord_port
        ?? '9443',
        'coordinator_tls_port',
    );
    const coordinatorTlsCertPem = readCoordinatorTlsCertPem(coordinatorTlsCertPath);

    const commsPrivateKeyHex = readPrivateKeyHex(args.commsPrivateKey!, 'comms_private_key');
    const comms = p256FromPrivateHex(commsPrivateKeyHex);
    const registeredCellLeaf = frFromHex(
        requiredString(manifest.registry?.registered_cell_leaf, 'registered_cell_leaf'),
        'registered_cell_leaf',
    );
    const cellCommitment = frFromHex(
        requiredString(manifest.availability?.cell_commitment, 'cell_commitment'),
        'cell_commitment',
    );
    const availabilityEpochSnapshot = frFromHex(
        requiredString(manifest.availability?.availability_epoch_snapshot, 'availability_epoch_snapshot'),
        'availability_epoch_snapshot',
    );

    const chainContext = frFromHex(
        requiredString(manifest.registry?.chain_context, 'chain_context'),
        'chain_context',
    );
    const registryAddress = AztecAddress.fromStringUnsafe(
        requiredString(manifest.deployed?.registry_address, 'registry_address'),
    ).toField();
    const registryRoot = frFromHex(
        requiredString(manifest.registry?.registry_root, 'registry_root'),
        'registry_root',
    );
    const policyContext = frFromHex(
        requiredString(
            manifest.registry?.admission_profile_commitment,
            'admission_profile_commitment',
        ),
        'admission_profile_commitment',
    );
    if (!request.chainContext.equals(chainContext) ||
        !request.registryAddress.equals(registryAddress) ||
        !request.registryRoot.equals(registryRoot) ||
        !request.registeredCellLeaf.equals(registeredCellLeaf)) {
        throw new Error('opening request does not match the current Registry selection');
    }
    const teeInvocation = {
        teeHelper: args.teeHelper,
        noSudo: args.noSudo,
        sudoStdin: args.sudoStdin,
    };
    const receiptPublicKey = readReceiptPublicKey(teeInvocation);
    const sessionReceiptKeyHashBytes = sha256Bytes(receiptPublicKey);
    const sessionReceiptKeyHash = Fr.fromBufferReduce(sessionReceiptKeyHashBytes);
    const deviceBindingCommitment = await poseidon2Hash([
        registeredCellLeaf,
        sessionReceiptKeyHash,
    ]);
    const receiptPublicKeyHash = sha256Bytes(receiptPublicKey);
    const commitmentChallenge = computeOpeningCommitmentChallenge(
        requestHash,
        availabilityEpochSnapshot,
    );
    const captured = captureCellCommitmentStatement(teeInvocation, {
        purpose: 'opening',
        chainContext,
        registryAddress,
        registeredCellLeaf,
        challenge: commitmentChallenge,
        receiptPublicKeyHash,
        policyContext,
    }, receiptPublicKey, statementHash => computeOpeningPlatformChallenge(
        requestHash,
        statementHash,
    ));
    assertCellCommitmentFields(captured.parsed, {
        purpose: 'opening',
        chainContext,
        registryAddress,
        registeredCellLeaf,
        cellCommitment,
        commitmentEpoch: BigInt(
            requiredString(manifest.availability?.commitment_epoch, 'commitment_epoch'),
        ),
        challenge: commitmentChallenge,
        receiptPublicKeyHash,
        policyContext,
    });
    const evidence = captured.attestationEvidence;

    const message = signCommsMessage({
        schema_version: SCHEMA_VERSION,
        message_type: 'OpeningPackage',
        run_id: runId,
        deal_id: dealId,
        from_role: 'cell',
        generated_at: nowZ(),
        sender_pubkey: comms.publicKeyHex,
        opening_request_hex: openingRequestBytes.toString('hex'),
        opening_request_hash: requestHash.toString('hex'),
        registry_root: frHex(registryRoot),
        admission_profile_commitment: cleanHex32(
            requiredString(manifest.registry?.admission_profile_commitment, 'admission_profile_commitment'),
            'admission_profile_commitment',
        ),
        registered_cell_leaf: frHex(registeredCellLeaf),
        cell_commitment: frHex(cellCommitment),
        device_binding_commitment: frHex(deviceBindingCommitment),
        availability_epoch_snapshot: frHex(availabilityEpochSnapshot),
        session_receipt_key_hash: frHex(sessionReceiptKeyHash),
        platform_evidence_hash: sha256Bytes(evidence).toString('hex'),
        cell_commitment_statement_hash: captured.parsed.statementHash.toString('hex'),
        platform_attestation_evidence_hex: evidence.toString('hex'),
        cell_commitment_statement_hex: captured.statement.toString('hex'),
        cell_commitment_statement_signature_hex: captured.signature.toString('hex'),
        commitment_epoch: captured.parsed.commitmentEpoch.toString(),
        chain_context: frHex(chainContext),
        registry_address: frHex(registryAddress),
        coordinator_tls_host: coordinatorTlsHost,
        coordinator_tls_port: coordinatorTlsPort,
        coordinator_tls_cert_pem: coordinatorTlsCertPem,
    }, comms.privateKey);

    mkdirSync(outDir, { recursive: true });
    writeFileSync(openingPackagePath, JSON.stringify(message, null, 2) + '\n');
    writeFileSync(`${outDir}/opening_attestation_evidence.hex`, evidence.toString('hex') + '\n');
    writeFileSync(
        `${outDir}/opening_cell_commitment_statement.hex`,
        captured.statement.toString('hex') + '\n',
    );
    writeFileSync(
        `${outDir}/opening_cell_commitment_statement_signature.hex`,
        captured.signature.toString('hex') + '\n',
    );

    manifest.generated_at = nowZ();
    manifest.deal_terms = {
        ...(manifest.deal_terms ?? {}),
        device_binding_commitment: frHex(deviceBindingCommitment),
    };
    manifest.open = {
        ...(manifest.open ?? {}),
        session_receipt_key_hash: frHex(sessionReceiptKeyHash),
        coordinator_tls: {
            host: coordinatorTlsHost,
            port: Number(coordinatorTlsPort),
            cert_source: 'OpeningPackage.coordinator_tls_cert_pem',
        },
        opening_package_path: openingPackagePath,
    };
    manifest.artifact_paths = {
        ...(manifest.artifact_paths ?? {}),
        opening_package: openingPackagePath,
        opening_attestation_evidence: `${outDir}/opening_attestation_evidence.hex`,
        opening_cell_commitment_statement: `${outDir}/opening_cell_commitment_statement.hex`,
        opening_cell_commitment_statement_signature:
            `${outDir}/opening_cell_commitment_statement_signature.hex`,
    };
    mkdirSync(dirname(manifestOutPath), { recursive: true });
    writeFileSync(manifestOutPath, JSON.stringify(manifest, null, 2) + '\n');

    console.log('OPENING_PACKAGE_READY');
    console.log(`RUN_ID=${runId}`);
    console.log(`DEAL_ID=${dealId}`);
    console.log(`OPENING_PACKAGE=${openingPackagePath}`);
    console.log(`SESSION_RECEIPT_KEY_HASH=${frHex(sessionReceiptKeyHash)}`);
    console.log(`DEVICE_BINDING_COMMITMENT=${frHex(deviceBindingCommitment)}`);
    console.log(`MANIFEST=${manifestOutPath}`);
}

function readJson(path: string): Record<string, any> {
    if (!existsSync(path)) {
        throw new Error(`file not found: ${path}`);
    }
    return JSON.parse(readFileSync(path, 'utf-8'));
}

function readCoordinatorTlsCertPem(path: string): string {
    if (!existsSync(path)) {
        throw new Error(`coordinator TLS cert not found: ${path}`);
    }
    const normalized = readFileSync(path, 'utf-8').replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim();
    if (!normalized.includes('-----BEGIN CERTIFICATE-----') || !normalized.includes('-----END CERTIFICATE-----')) {
        throw new Error(`coordinator TLS cert is not a PEM certificate: ${path}`);
    }
    return `${normalized}\n`;
}

function readPrivateKeyHex(valueOrPath: string, name: string): string {
    let value = valueOrPath;
    if (existsSync(valueOrPath)) {
        const parsed = JSON.parse(readFileSync(valueOrPath, 'utf-8'));
        value = parsed.private_key ?? parsed.privateKey;
    }
    if (typeof value !== 'string') {
        throw new Error(`${name} must be raw private-key hex or a key JSON file`);
    }
    const clean = value.startsWith('0x') ? value.slice(2) : value;
    if (!/^[0-9a-f]{64}$/.test(clean)) {
        throw new Error(`${name} must be 32-byte lowercase hex`);
    }
    return clean;
}

function p256FromPrivateHex(privateKeyHex: string): {
    privateKey: ReturnType<typeof createPrivateKey>;
    publicKeyHex: string;
} {
    const ecdh = createECDH(SECP256R1_CURVE);
    ecdh.setPrivateKey(Buffer.from(privateKeyHex, 'hex'));
    const publicKey = ecdh.getPublicKey(undefined, 'uncompressed').subarray(1);
    const x = publicKey.subarray(0, 32);
    const y = publicKey.subarray(32, 64);
    const jwk = {
        kty: 'EC',
        crv: 'P-256',
        d: Buffer.from(privateKeyHex, 'hex').toString('base64url'),
        x: x.toString('base64url'),
        y: y.toString('base64url'),
    };
    return {
        privateKey: createPrivateKey({ key: jwk, format: 'jwk' }),
        publicKeyHex: publicKey.toString('hex'),
    };
}

function signLowS(privateKey: ReturnType<typeof createPrivateKey>, message: Buffer): Buffer {
    const raw = sign('sha256', message, { key: privateKey, dsaEncoding: 'ieee-p1363' });
    return normalizeP256LowS(Buffer.from(raw));
}

function signCommsMessage(message: Record<string, string>, privateKey: ReturnType<typeof createPrivateKey>): Record<string, string> {
    const signature = signLowS(privateKey, Buffer.from(canonicalJson(message), 'utf-8')).toString('hex');
    return { ...message, signature };
}

function canonicalJson(message: Record<string, string>): string {
    const sorted: Record<string, string> = {};
    for (const key of Object.keys(message).sort()) {
        sorted[key] = message[key];
    }
    return JSON.stringify(sorted);
}

function nowZ(): string {
    return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function frFromHex(value: string, name: string): Fr {
    return Fr.fromString(`0x${cleanHex32(value, name)}`);
}

function frHex(value: Fr): string {
    return value.toBuffer().toString('hex');
}

function cleanHex32(value: string, name: string): string {
    const clean = value.startsWith('0x') ? value.slice(2) : value;
    if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
        throw new Error(`${name} must be 32-byte hex`);
    }
    return clean.toLowerCase();
}

function cleanPort(value: string, name: string): string {
    if (!/^[0-9]+$/.test(value)) {
        throw new Error(`${name} must be a decimal port`);
    }
    const port = Number(value);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error(`${name} must be in 1..65535`);
    }
    return String(port);
}

function requiredString(value: unknown, name: string): string {
    if (typeof value !== 'string' || value.length === 0) {
        throw new Error(`${name} is missing`);
    }
    return value;
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch((err) => {
        console.error('Error:', err);
        exit(1);
    });
}
