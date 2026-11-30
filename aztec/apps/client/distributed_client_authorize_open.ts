/** Client verification and one-signature atomic opening authorization. */

import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import {
    createECDH,
    createPrivateKey,
    createPublicKey,
    sign,
    verify,
} from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import {
    buildOpeningAuthorizationV1,
    openingAuthorizationCommitment,
    openingAuthorizationDigest,
    openingRequestHash,
    parseOpeningRequestV1,
    signOpeningAuthorizationV1,
} from '../../scripts/lib/atomic_attestation_protocol.js';
import {
    assertCellCommitmentFields,
    computeOpeningCommitmentChallenge,
    parseCellCommitmentStatement,
    verifyCellCommitmentStatementSignature,
} from '../../scripts/lib/cell_commitment_statement.js';
import {
    ATTESTATION_PROFILE_ID,
    HARDWARE_PROFILE_ID,
    POLICY_EPOCH,
    VERIFICATION_POLICY_ID,
} from '../../scripts/lib/device_admission_artifacts.js';
import {
    computeOpeningPlatformChallenge,
    normalizeP256LowS,
    parseAndVerifyPlatformAttestationEvidence,
    sha256Bytes,
} from '../../scripts/lib/platform_attestation.js';
import {
    computeDealTermsCommitment,
} from '../../scripts/lib/utils.js';
import { prcProfileTranscript, prcRulesCid, validateSignedAgreement } from '../../scripts/lib/prc_lease.js';
import { poseidon2Hash } from '../../scripts/lib/vk_whitelist_tree.js';
import { RegistryIndexer } from '../../scripts/registry_indexer.js';

interface Args {
    nodeUrl: string;
    manifest?: string;
    openingPackage?: string;
    privateState?: string;
    commsPrivateKey?: string;
    out?: string;
    manifestOut?: string;
    rulesCid?: string;
    prcSignedAgreement?: string;
    prcPolicyFingerprint?: string;
    prcScopeMask?: string;
    maxTransitions?: string;
    expectedCellCommsPubkey?: string;
    registryCache?: string;
}

const SCHEMA_VERSION = 'distributed_comms_v2';
const REGISTRY_TREE_DEPTH = 8;

export function registryMembershipArtifactFields(
    proof: { path: Fr[]; indexBits: boolean[] },
): {
    registry_merkle_path_json: string;
    registry_merkle_index_bits_json: string;
} {
    if (proof.path.length !== REGISTRY_TREE_DEPTH ||
        proof.indexBits.length !== REGISTRY_TREE_DEPTH) {
        throw new Error(`Registry membership path must have depth ${REGISTRY_TREE_DEPTH}`);
    }
    if (!proof.indexBits.every(value => typeof value === 'boolean')) {
        throw new Error('Registry Merkle index bits must be booleans');
    }
    return {
        registry_merkle_path_json: JSON.stringify(proof.path.map(frHex)),
        registry_merkle_index_bits_json: JSON.stringify(proof.indexBits),
    };
}

function parseArgs(argv: string[]): Args {
    const args: Args = {
        nodeUrl: process.env.AZTEC_NODE_URL ?? 'http://localhost:8080',
    };
    for (let index = 0; index < argv.length; index++) {
        const arg = argv[index];
        if (arg === '--help' || arg === '-h') {
            console.log('Usage: scripts/run_tsx_aztec_runtime.sh apps/client/distributed_client_authorize_open.ts --manifest PATH --opening-package PATH --private-state PATH --comms-private-key PATH --out PATH');
            exit(0);
        } else if (arg === '--node' && argv[index + 1]) args.nodeUrl = argv[++index];
        else if (arg === '--manifest' && argv[index + 1]) args.manifest = argv[++index];
        else if (arg === '--opening-package' && argv[index + 1]) args.openingPackage = argv[++index];
        else if (arg === '--private-state' && argv[index + 1]) args.privateState = argv[++index];
        else if (arg === '--comms-private-key' && argv[index + 1]) args.commsPrivateKey = argv[++index];
        else if (arg === '--out' && argv[index + 1]) args.out = argv[++index];
        else if (arg === '--manifest-out' && argv[index + 1]) args.manifestOut = argv[++index];
        else if (arg === '--rules-cid' && argv[index + 1]) args.rulesCid = argv[++index];
        else if (arg === '--prc-signed-agreement' && argv[index + 1]) args.prcSignedAgreement = argv[++index];
        else if (arg === '--prc-policy-fingerprint' && argv[index + 1]) args.prcPolicyFingerprint = argv[++index];
        else if (arg === '--prc-scope-mask' && argv[index + 1]) args.prcScopeMask = argv[++index];
        else if (arg === '--max-transitions' && argv[index + 1]) args.maxTransitions = argv[++index];
        else if (arg === '--expected-cell-comms-pubkey' && argv[index + 1]) {
            args.expectedCellCommsPubkey = argv[++index];
        } else if (arg === '--registry-cache' && argv[index + 1]) {
            args.registryCache = argv[++index];
        } else throw new Error(`unknown or incomplete argument: ${arg}`);
    }
    for (const key of [
        'manifest',
        'openingPackage',
        'privateState',
        'commsPrivateKey',
        'out',
    ] as const) {
        if (!args[key]) throw new Error(`--${key.replace(/[A-Z]/g, c => `-${c.toLowerCase()}`)} is required`);
    }
    return args;
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const manifestPath = resolve(args.manifest!);
    const packagePath = resolve(args.openingPackage!);
    const privateStatePath = resolve(args.privateState!);
    const outputPath = resolve(args.out!);
    const manifestOutPath = resolve(args.manifestOut ?? manifestPath);
    const manifest = readJson(manifestPath);
    const openingPackage = readJson(packagePath);
    const privateState = readJson(privateStatePath);
    if (manifest.schema_version !== 'distributed_deployment_manifest_v1') {
        throw new Error('deployment manifest schema mismatch');
    }
    if (privateState.schema_version !== 'client_private_state_v1' ||
        privateState.opening_request_status !== 'OUTSTANDING') {
        throw new Error('client opening request must be OUTSTANDING');
    }
    verifyCommsSignature(
        openingPackage,
        'OpeningPackage',
        'cell',
        args.expectedCellCommsPubkey,
    );
    validateCoordinatorTlsBinding(openingPackage);
    if (openingPackage.run_id !== manifest.run?.run_id ||
        openingPackage.run_id !== privateState.run_id) {
        throw new Error('opening package run ID mismatch');
    }

    const requestBytes = exactHex(
        openingPackage.opening_request_hex,
        256,
        'opening_request_hex',
    );
    const request = parseOpeningRequestV1(requestBytes);
    const requestHash = openingRequestHash(requestBytes);
    if (openingPackage.opening_request_hash !== requestHash.toString('hex') ||
        privateState.opening_request_hex !== requestBytes.toString('hex') ||
        privateState.opening_request_hash !== requestHash.toString('hex')) {
        throw new Error('opening package does not match persisted outstanding request');
    }
    const clientAuthorizationPrivateKey = p256FromPrivateHex(requiredString(
        privateState.client_authorization_private_key,
        'client authorization private key',
    ));
    if (!Buffer.concat([
        clientAuthorizationPrivateKey.pubkeyX,
        clientAuthorizationPrivateKey.pubkeyY,
    ]).equals(request.clientAuthorizationPublicKey)) {
        throw new Error('persisted authorization key does not match OpeningRequestV1');
    }

    const registryAddress = AztecAddress.fromStringUnsafe(requiredString(
        manifest.deployed?.registry_address,
        'registry address',
    ));
    if (!request.registryAddress.equals(registryAddress.toField())) {
        throw new Error('OpeningRequestV1 Registry address mismatch');
    }
    const registeredCellLeaf = request.registeredCellLeaf;
    const availabilityEpochSnapshot = frFromHex(
        openingPackage.availability_epoch_snapshot,
        'availability_epoch_snapshot',
    );
    const statementBytes = exactHex(
        openingPackage.cell_commitment_statement_hex,
        266,
        'cell_commitment_statement_hex',
    );
    const statementSignature = exactHex(
        openingPackage.cell_commitment_statement_signature_hex,
        64,
        'cell_commitment_statement_signature_hex',
    );
    const statement = parseCellCommitmentStatement(statementBytes);
    const evidenceBytes = exactHex(
        openingPackage.platform_attestation_evidence_hex,
        442,
        'platform_attestation_evidence_hex',
    );
    const evidence = parseAndVerifyPlatformAttestationEvidence(evidenceBytes, {
        purpose: 'opening',
        challenge: computeOpeningPlatformChallenge(requestHash, statement.statementHash),
    });
    verifyCellCommitmentStatementSignature(
        statementBytes,
        statementSignature,
        evidence.receiptPublicKey,
    );
    const receiptKeyHashBytes = sha256Bytes(evidence.receiptPublicKey);

    const authorityKeyHash = frFromHex(
        manifest.registry?.admission_authority_key_hash,
        'admission_authority_key_hash',
    );
    const firmwareProfileId = await poseidon2Hash([
        Fr.fromBufferReduce(evidence.taSignedHeaderMeasurement),
        Fr.fromBufferReduce(evidence.taRuntimeMeasurement),
        Fr.fromBufferReduce(evidence.teeRuntimeMeasurement),
        POLICY_EPOCH,
    ]);
    assertFrEquals(
        firmwareProfileId,
        frFromHex(manifest.registry?.firmware_profile_id, 'firmware_profile_id'),
        'firmware_profile_id',
    );
    for (const [actual, expected, label] of [
        [HARDWARE_PROFILE_ID, manifest.registry?.hardware_profile_id, 'hardware_profile_id'],
        [ATTESTATION_PROFILE_ID, manifest.registry?.attestation_profile_id, 'attestation_profile_id'],
        [VERIFICATION_POLICY_ID, manifest.registry?.verification_policy_id, 'verification_policy_id'],
    ] as const) assertFrEquals(actual, frFromHex(expected, label), label);
    const admissionProfileCommitment = await poseidon2Hash([
        HARDWARE_PROFILE_ID,
        firmwareProfileId,
        ATTESTATION_PROFILE_ID,
        VERIFICATION_POLICY_ID,
    ]);
    const registrationAuthorityId = Fr.fromBufferReduce(sha256Bytes(Buffer.concat([
        Buffer.from('MFG_REGISTRATION_AUTHORITY_V1', 'ascii'),
        authorityKeyHash.toBuffer(),
    ])));
    const hardwareLeaf = await poseidon2Hash([
        Fr.fromBufferReduce(evidence.deviceId),
        Fr.fromBufferReduce(evidence.attestationKeyId),
        authorityKeyHash,
        registrationAuthorityId,
        HARDWARE_PROFILE_ID,
    ]);
    const reconstructedLeaf = await poseidon2Hash([
        hardwareLeaf,
        firmwareProfileId,
        ATTESTATION_PROFILE_ID,
        VERIFICATION_POLICY_ID,
    ]);
    assertFrEquals(reconstructedLeaf, registeredCellLeaf, 'registered_cell_leaf');

    const sessionReceiptKeyHash = Fr.fromBufferReduce(receiptKeyHashBytes);
    const deviceBindingCommitment = await poseidon2Hash([
        registeredCellLeaf,
        sessionReceiptKeyHash,
    ]);
    assertCellCommitmentFields(statement, {
        purpose: 'opening',
        chainContext: request.chainContext,
        registryAddress: request.registryAddress,
        registeredCellLeaf,
        cellCommitment: frFromHex(openingPackage.cell_commitment, 'cell_commitment'),
        commitmentEpoch: BigInt(requiredString(openingPackage.commitment_epoch, 'commitment_epoch')),
        challenge: computeOpeningCommitmentChallenge(requestHash, availabilityEpochSnapshot),
        receiptPublicKeyHash: receiptKeyHashBytes,
        policyContext: admissionProfileCommitment,
    });
    assertFrEquals(
        deviceBindingCommitment,
        frFromHex(openingPackage.device_binding_commitment, 'device_binding_commitment'),
        'device_binding_commitment',
    );

    const node = createAztecNodeClient(args.nodeUrl);
    const indexer = await RegistryIndexer.attach(node, registryAddress, {
        cachePath: args.registryCache,
        verbose: false,
    });
    const firstRoot = await indexer.syncOnce();
    if (!firstRoot.equals(request.registryRoot)) {
        throw new Error('current Registry root differs from OpeningRequestV1');
    }
    if (indexer.getLeafOccurrenceCount(registeredCellLeaf) !== 1) {
        throw new Error('registered Cell leaf must occur exactly once in Registry mirror');
    }
    const merkleProof = await indexer.getMerkleProof(registeredCellLeaf);
    if (!merkleProof.root.equals(request.registryRoot)) {
        throw new Error('local Registry membership proof root mismatch');
    }

    const authorizationBytes = buildOpeningAuthorizationV1({
        dealId: request.dealId,
        registryRoot: request.registryRoot,
        admissionProfileCommitment,
        deviceBindingCommitment,
        cellCommitment: statement.cellCommitment,
        availabilityEpochSnapshot,
        sessionReceiptKeyHash: receiptKeyHashBytes,
        openingRequestHash: requestHash,
        openingStatementHash: statement.statementHash,
        platformEvidenceHash: evidence.evidenceHash,
    });
    // Re-read immediately before the one protocol signature.
    const finalRoot = await indexer.syncOnce();
    if (!finalRoot.equals(request.registryRoot)) {
        throw new Error('Registry root changed before authorization signing');
    }
    const authorizationSignature = signOpeningAuthorizationV1(
        authorizationBytes,
        clientAuthorizationPrivateKey.privateKey,
    );
    const authorizationCommitment = openingAuthorizationCommitment(authorizationSignature);

    const cellAddress = AztecAddress.fromStringUnsafe(requiredString(
        manifest.parties?.cell_address,
        'cell address',
    ));
    const clientAddress = AztecAddress.fromStringUnsafe(requiredString(
        manifest.parties?.client_address,
        'client address',
    ));
    const tokenAddress = AztecAddress.fromStringUnsafe(requiredString(
        manifest.deployed?.token_address,
        'token address',
    ));
    const originalRulesCid = fieldOrDefault(manifest.deal_terms?.rules_cid, args.rulesCid, Fr.ZERO);
    const hasPrcArg = args.prcSignedAgreement !== undefined || args.prcPolicyFingerprint !== undefined || args.prcScopeMask !== undefined;
    if (manifest.execution_profile !== undefined && manifest.execution_profile !== 'prc_lease_v1') throw new Error('unsupported execution profile');
    if (privateState.prc_lease !== undefined) throw new Error('opening request already has PRC lease terms');
    if (manifest.execution_profile === 'prc_lease_v1' && !hasPrcArg) throw new Error('PRC agreement required');
    let rulesCid = originalRulesCid;
    if (hasPrcArg) {
        if (!args.prcSignedAgreement || !args.prcPolicyFingerprint || !args.prcScopeMask || !/^[0-9a-f]{64}$/.test(args.prcPolicyFingerprint) || !/^[123]$/.test(args.prcScopeMask))
            throw new Error('PRC opening requires agreement, selected policy fingerprint and scope');
        const signed = readFileSync(resolve(args.prcSignedAgreement));
        const selectedPolicy = Buffer.from(args.prcPolicyFingerprint, 'hex');
        const scope = Number(args.prcScopeMask);
        const body = validateSignedAgreement(signed, request.dealId.toBuffer(), request.clientAuthorizationPublicKey, selectedPolicy, scope);
        rulesCid = Fr.fromBuffer(prcRulesCid(originalRulesCid.toBuffer(), body));
        privateState.prc_lease = {schema_version: 'prc_lease_terms_v1', signed_agreement_hex: signed.toString('hex'),
            policy_fingerprint_hex: selectedPolicy.toString('hex'), scope_mask: scope,
            original_rules_cid: frHex(originalRulesCid), rules_cid: frHex(rulesCid)};
        manifest.execution_profile = 'prc_lease_v1';
    }
    const maxTransitions = fieldOrDefault(
        manifest.deal_terms?.max_transitions,
        args.maxTransitions,
        new Fr(100n),
    );
    const dealTermsCommitment = await computeDealTermsCommitment({
        dealId: request.dealId,
        rulesCid,
        escrowAmount: Fr.fromString(requiredString(manifest.deal_terms?.escrow_amount, 'escrow amount')),
        maxTransitions,
        registryRoot: request.registryRoot,
        admissionProfileCommitment,
        deviceBindingCommitment,
        cellCommitment: statement.cellCommitment,
        availabilityEpochSnapshot,
        openingAuthorizationHash: authorizationCommitment,
        cellAddress,
        clientAddress,
        tokenAddress,
    });

    const comms = p256FromPrivateHex(readPrivateKeyHex(args.commsPrivateKey!));
    const registryMembership = registryMembershipArtifactFields(merkleProof);
    const authorization = signCommsMessage({
        schema_version: SCHEMA_VERSION,
        message_type: 'OpeningAuthorization',
        run_id: openingPackage.run_id,
        deal_id: frHex(request.dealId),
        from_role: 'client',
        generated_at: nowZ(),
        sender_pubkey: Buffer.concat([comms.pubkeyX, comms.pubkeyY]).toString('hex'),
        opening_authorization_digest: openingAuthorizationDigest(authorizationBytes).toString('hex'),
        opening_authorization_commitment: frHex(authorizationCommitment),
        opening_authorization_hex: authorizationBytes.toString('hex'),
        client_authorization_signature: authorizationSignature.toString('hex'),
        deal_terms_commitment: frHex(dealTermsCommitment),
        ...(manifest.execution_profile === 'prc_lease_v1' ? {
            execution_profile: 'prc_lease_v1',
            execution_profile_signature: normalizeP256LowS(Buffer.from(sign('sha256',
                prcProfileTranscript(request.dealId.toBuffer(), dealTermsCommitment.toBuffer()),
                {key: clientAuthorizationPrivateKey.privateKey, dsaEncoding: 'ieee-p1363'}))).toString('hex'),
        } : {}),
        ...registryMembership,
    }, comms.privateKey);
    mkdirSync(dirname(outputPath), { recursive: true });
    writeFileSync(outputPath, `${JSON.stringify(authorization, null, 2)}\n`);

    privateState.opening_request_status = 'AUTHORIZED';
    privateState.opening_authorization_hash = frHex(authorizationCommitment);
    privateState.opening_authorization_path = outputPath;
    writeFileSync(privateStatePath, `${JSON.stringify(privateState, null, 2)}\n`);
    chmodSync(privateStatePath, 0o600);
    manifest.generated_at = nowZ();
    manifest.run.opening_request_status = 'AUTHORIZED';
    manifest.deal_terms = {
        ...(manifest.deal_terms ?? {}),
        rules_cid: frHex(rulesCid),
        max_transitions: frHex(maxTransitions),
        device_binding_commitment: frHex(deviceBindingCommitment),
        opening_authorization_hash: frHex(authorizationCommitment),
        deal_terms_commitment: frHex(dealTermsCommitment),
    };
    manifest.artifact_paths = {
        ...(manifest.artifact_paths ?? {}),
        opening_package: packagePath,
        opening_authorization: outputPath,
    };
    writeFileSync(manifestOutPath, `${JSON.stringify(manifest, null, 2)}\n`);

    console.log('ATOMIC_OPENING_AUTHORIZATION_READY');
    console.log(`OPENING_AUTHORIZATION=${outputPath}`);
    console.log(`OPENING_AUTHORIZATION_COMMITMENT=${frHex(authorizationCommitment)}`);
    console.log(`DEAL_TERMS_COMMITMENT=${frHex(dealTermsCommitment)}`);
}

function p256FromPrivateHex(value: string) {
    const clean = value.replace(/^0x/, '');
    if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error('P-256 private key must be 32-byte lowercase hex');
    const ecdh = createECDH('prime256v1');
    ecdh.setPrivateKey(Buffer.from(clean, 'hex'));
    const point = ecdh.getPublicKey(undefined, 'uncompressed').subarray(1);
    const pubkeyX = Buffer.from(point.subarray(0, 32));
    const pubkeyY = Buffer.from(point.subarray(32));
    return {
        privateKey: createPrivateKey({
            key: {
                kty: 'EC',
                crv: 'P-256',
                d: Buffer.from(clean, 'hex').toString('base64url'),
                x: pubkeyX.toString('base64url'),
                y: pubkeyY.toString('base64url'),
            },
            format: 'jwk',
        }),
        pubkeyX,
        pubkeyY,
    };
}

function signCommsMessage(message: Record<string, string>, privateKey: ReturnType<typeof createPrivateKey>) {
    const signature = normalizeP256LowS(Buffer.from(sign(
        'sha256',
        Buffer.from(canonicalJson(message)),
        { key: privateKey, dsaEncoding: 'ieee-p1363' },
    )));
    return { ...message, signature: signature.toString('hex') };
}

function verifyCommsSignature(
    message: Record<string, any>,
    expectedType: string,
    expectedRole: string,
    expectedPubkey?: string,
) {
    if (message.schema_version !== SCHEMA_VERSION || message.message_type !== expectedType ||
        message.from_role !== expectedRole) throw new Error('opening package envelope mismatch');
    const sender = exactHex(message.sender_pubkey, 64, 'sender_pubkey');
    if (expectedPubkey !== undefined && sender.toString('hex') !== expectedPubkey.replace(/^0x/, '')) {
        throw new Error('opening package sender key mismatch');
    }
    const key = createPublicKey({
        key: {
            kty: 'EC',
            crv: 'P-256',
            x: sender.subarray(0, 32).toString('base64url'),
            y: sender.subarray(32).toString('base64url'),
        },
        format: 'jwk',
    });
    if (!verify('sha256', Buffer.from(canonicalJson(message, true)), {
        key,
        dsaEncoding: 'ieee-p1363',
    }, exactHex(message.signature, 64, 'comms signature'))) {
        throw new Error('opening package comms signature invalid');
    }
}

function canonicalJson(message: Record<string, any>, omitSignature = false): string {
    const sorted: Record<string, string> = {};
    for (const key of Object.keys(message).sort()) {
        if (!omitSignature || key !== 'signature') sorted[key] = requiredString(message[key], key);
    }
    return JSON.stringify(sorted);
}

function validateCoordinatorTlsBinding(message: Record<string, any>) {
    const host = requiredString(message.coordinator_tls_host, 'coordinator TLS host');
    const port = requiredString(message.coordinator_tls_port, 'coordinator TLS port');
    const certificate = requiredString(message.coordinator_tls_cert_pem, 'coordinator TLS certificate');
    if (!/^[A-Za-z0-9_.:-]{1,253}$/.test(host) || !/^[0-9]+$/.test(port) ||
        Number(port) < 1 || Number(port) > 65535 ||
        !certificate.includes('-----BEGIN CERTIFICATE-----')) {
        throw new Error('opening package coordinator TLS binding invalid');
    }
}

function fieldOrDefault(manifestValue: unknown, argValue: string | undefined, fallback: Fr): Fr {
    const value = argValue ?? (typeof manifestValue === 'string' &&
        !manifestValue.startsWith('PENDING_') ? manifestValue : undefined);
    return value === undefined ? fallback : Fr.fromString(value);
}

function readPrivateKeyHex(valueOrPath: string): string {
    if (!existsSync(valueOrPath)) return valueOrPath;
    const value = readJson(valueOrPath);
    return requiredString(value.private_key ?? value.privateKey, 'comms private key');
}

function readJson(path: string): Record<string, any> {
    if (!existsSync(path)) throw new Error(`file not found: ${path}`);
    return JSON.parse(readFileSync(path, 'utf8'));
}

function requiredString(value: unknown, label: string): string {
    if (typeof value !== 'string' || value.length === 0) throw new Error(`${label} is missing`);
    return value;
}

function exactHex(value: unknown, size: number, label: string): Buffer {
    const clean = requiredString(value, label).replace(/^0x/, '');
    if (!new RegExp(`^[0-9a-f]{${size * 2}}$`).test(clean)) {
        throw new Error(`${label} must be ${size} bytes of lowercase hex`);
    }
    return Buffer.from(clean, 'hex');
}

function frFromHex(value: unknown, label: string): Fr {
    const clean = requiredString(value, label);
    return Fr.fromString(clean.startsWith('0x') ? clean : `0x${clean}`);
}

function frHex(value: Fr): string {
    return value.toBuffer().toString('hex');
}

function assertFrEquals(actual: Fr, expected: Fr, label: string) {
    if (!actual.equals(expected)) throw new Error(`${label} mismatch`);
}

function nowZ(): string {
    return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch(error => {
        console.error('Error:', error);
        exit(1);
    });
}
