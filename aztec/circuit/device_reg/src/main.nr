// Atomic PlatformAttestationV1 device-registration circuit.
//
// Public outputs, in frozen order:
//   [0] registered_cell_leaf
//   [1] registration_nullifier
//   [2] admission_authority_key_hash
//   [3] admission_profile_commitment
//   [4] cell_commitment
//   [5] chain_context
//   [6] registry_address
//   [7] cell_operator_address

use receipt_lib::attest;
use receipt_lib::cell_commitment_statement;
use receipt_lib::ecdsa_low_s::assert_low_s;
use receipt_lib::receipt::bytes32_to_field;
use receipt_lib::sha256::sha256;
use poseidon::poseidon2::Poseidon2;
use std::ecdsa_secp256r1;

global CERTIFICATE_PAYLOAD_SIZE: u32 = 364;
global POLICY_EPOCH: Field = 1;
global HARDWARE_PROFILE_ID: Field =
    0x125be43d2d011be427a3f940bd2ea39c732c05fd6243e339d60ce885ee348883;
global ATTESTATION_PROFILE_ID: Field =
    0x155dca40d52ef3500d7d4473932c65426fe1ae95e21364ead77cc2c5eee09e93;
global VERIFICATION_POLICY_ID: Field =
    0x036e516605a674f940136c8c823b97e16ce6f666e8c68d56cb6181b9b40a3831;

global CERTIFICATE_DOMAIN: [u8; 28] = [
    0x4d, 0x46, 0x47, 0x5f, 0x41, 0x44, 0x4d, 0x49,
    0x53, 0x53, 0x49, 0x4f, 0x4e, 0x5f, 0x43, 0x45,
    0x52, 0x54, 0x49, 0x46, 0x49, 0x43, 0x41, 0x54,
    0x45, 0x5f, 0x56, 0x31,
];
global REGISTRATION_AUTHORITY_DOMAIN: [u8; 29] = [
    0x4d, 0x46, 0x47, 0x5f, 0x52, 0x45, 0x47, 0x49,
    0x53, 0x54, 0x52, 0x41, 0x54, 0x49, 0x4f, 0x4e,
    0x5f, 0x41, 0x55, 0x54, 0x48, 0x4f, 0x52, 0x49,
    0x54, 0x59, 0x5f, 0x56, 0x31,
];
global REGISTRATION_CONTEXT_DOMAIN: [u8; 27] = [
    0x4d, 0x46, 0x47, 0x5f, 0x52, 0x45, 0x47, 0x49,
    0x53, 0x54, 0x52, 0x41, 0x54, 0x49, 0x4f, 0x4e,
    0x5f, 0x43, 0x4f, 0x4e, 0x54, 0x45, 0x58, 0x54,
    0x5f, 0x56, 0x31,
];

fn extract32(payload: [u8; CERTIFICATE_PAYLOAD_SIZE], offset: u32) -> [u8; 32] {
    let mut out: [u8; 32] = [0; 32];
    for i in 0..32 {
        out[i] = payload[offset + i];
    }
    out
}

fn canonical_field(bytes: [u8; 32]) -> Field {
    let value = bytes32_to_field(bytes);
    assert(value.to_be_bytes() == bytes, "certificate field is not canonical");
    value
}

fn compute_registration_authority_id(authority_key_hash: Field) -> Field {
    let mut input: [u8; 61] = [0; 61];
    for i in 0..29 {
        input[i] = REGISTRATION_AUTHORITY_DOMAIN[i];
    }
    let hash_be: [u8; 32] = authority_key_hash.to_be_bytes();
    for i in 0..32 {
        input[29 + i] = hash_be[i];
    }
    bytes32_to_field(sha256(input))
}

fn registration_context_hash(
    chain_context: Field,
    registry_address: Field,
    registered_cell_leaf: Field,
    registration_nullifier: Field,
    cell_operator_address: Field,
    authority_key_hash: Field,
    hardware_profile_id: Field,
    firmware_profile_id: Field,
    attestation_profile_id: Field,
    verification_policy_id: Field,
) -> [u8; 32] {
    let mut context: [u8; 356] = [0; 356];
    for i in 0..27 {
        context[i] = REGISTRATION_CONTEXT_DOMAIN[i];
    }
    context[27] = 0;
    context[28] = 1;
    context[29] = 0;
    context[30] = 0;
    context[31] = 1;
    context[32] = 100;
    let fields: [Field; 10] = [
        chain_context,
        registry_address,
        registered_cell_leaf,
        registration_nullifier,
        cell_operator_address,
        authority_key_hash,
        hardware_profile_id,
        firmware_profile_id,
        attestation_profile_id,
        verification_policy_id,
    ];
    for field_index in 0..10 {
        let encoded: [u8; 32] = fields[field_index].to_be_bytes();
        for byte_index in 0..32 {
            context[36 + field_index * 32 + byte_index] = encoded[byte_index];
        }
    }
    sha256(context)
}

fn main(
    certificate_payload: [u8; CERTIFICATE_PAYLOAD_SIZE],
    oem_registration_blind: [u8; 32],
    authority_signature: [u8; 64],
    authority_pubkey_x: [u8; 32],
    authority_pubkey_y: [u8; 32],
    commitment_statement: [u8; cell_commitment_statement::CELL_COMMITMENT_STATEMENT_SIZE],
    commitment_statement_signature: [u8; cell_commitment_statement::CELL_COMMITMENT_SIGNATURE_SIZE],
    platform_attestation_evidence: [u8; attest::EVIDENCE_SIZE],
    cell_operator_address: Field,
) -> pub (Field, Field, Field, Field, Field, Field, Field, Field) {
    for i in 0..28 {
        assert(certificate_payload[i] == CERTIFICATE_DOMAIN[i], "certificate domain mismatch");
    }
    assert(
        (certificate_payload[28] == 0) & (certificate_payload[29] == 1),
        "certificate schema mismatch",
    );
    assert(
        (certificate_payload[30] == 0) & (certificate_payload[31] == 1),
        "certificate version mismatch",
    );
    assert(
        (certificate_payload[32] == 0) & (certificate_payload[33] == 0) &
        (certificate_payload[34] == 1) & (certificate_payload[35] == 108),
        "certificate length mismatch",
    );
    assert(
        (certificate_payload[36] == 0) & (certificate_payload[37] == 2),
        "certificate attestation algorithm mismatch",
    );
    assert(
        (certificate_payload[38] == 0) & (certificate_payload[39] == 2),
        "certificate authority algorithm mismatch",
    );
    for i in 40..44 {
        assert(certificate_payload[i] == 0, "certificate reserved bytes nonzero");
    }

    assert_low_s(authority_signature);
    assert(
        ecdsa_secp256r1::verify_signature(
            authority_pubkey_x,
            authority_pubkey_y,
            authority_signature,
            sha256(certificate_payload),
        ),
        "admission authority signature verification failed",
    );

    let certificate_device_id = extract32(certificate_payload, 44);
    let certificate_attestation_key_id = extract32(certificate_payload, 76);
    let certificate_hardware_profile_id = canonical_field(extract32(certificate_payload, 108));
    let certificate_firmware_profile_id = canonical_field(extract32(certificate_payload, 140));
    let certificate_attestation_profile_id = canonical_field(extract32(certificate_payload, 172));
    let certificate_verification_policy_id = canonical_field(extract32(certificate_payload, 204));
    let certificate_ta_shdr_measurement = extract32(certificate_payload, 236);
    let certificate_ta_runtime_measurement = extract32(certificate_payload, 268);
    let certificate_tee_runtime_measurement = extract32(certificate_payload, 300);
    let certificate_blind_commitment = extract32(certificate_payload, 332);

    assert(
        certificate_hardware_profile_id == HARDWARE_PROFILE_ID,
        "certificate hardware profile mismatch",
    );
    assert(
        certificate_attestation_profile_id == ATTESTATION_PROFILE_ID,
        "certificate attestation profile mismatch",
    );
    assert(
        certificate_verification_policy_id == VERIFICATION_POLICY_ID,
        "certificate verification policy mismatch",
    );
    assert(
        sha256(oem_registration_blind) == certificate_blind_commitment,
        "registration blind commitment mismatch",
    );

    let mut authority_key_bytes: [u8; 64] = [0; 64];
    for i in 0..32 {
        authority_key_bytes[i] = authority_pubkey_x[i];
        authority_key_bytes[32 + i] = authority_pubkey_y[i];
    }
    let authority_key_hash = bytes32_to_field(sha256(authority_key_bytes));
    let registration_authority_id = compute_registration_authority_id(authority_key_hash);

    let firmware_profile_id = Poseidon2::hash(
        [
            bytes32_to_field(certificate_ta_shdr_measurement),
            bytes32_to_field(certificate_ta_runtime_measurement),
            bytes32_to_field(certificate_tee_runtime_measurement),
            POLICY_EPOCH,
        ],
        4,
    );
    assert(
        firmware_profile_id == certificate_firmware_profile_id,
        "certificate firmware profile mismatch",
    );
    let admission_profile_commitment = Poseidon2::hash(
        [
            HARDWARE_PROFILE_ID,
            firmware_profile_id,
            ATTESTATION_PROFILE_ID,
            VERIFICATION_POLICY_ID,
        ],
        4,
    );
    let hardware_leaf = Poseidon2::hash(
        [
            bytes32_to_field(certificate_device_id),
            bytes32_to_field(certificate_attestation_key_id),
            authority_key_hash,
            registration_authority_id,
            HARDWARE_PROFILE_ID,
        ],
        5,
    );
    let registered_cell_leaf = Poseidon2::hash(
        [
            hardware_leaf,
            firmware_profile_id,
            ATTESTATION_PROFILE_ID,
            VERIFICATION_POLICY_ID,
        ],
        4,
    );
    let registration_nullifier = Poseidon2::hash(
        [registered_cell_leaf, bytes32_to_field(oem_registration_blind)],
        2,
    );
    assert(registration_nullifier != 0, "registration nullifier is zero");
    assert(cell_operator_address != 0, "cell operator address is zero");

    let statement_pubkey_x = attest::extract_pubkey_x(platform_attestation_evidence);
    let statement_pubkey_y = attest::extract_pubkey_y(platform_attestation_evidence);
    let statement = cell_commitment_statement::parse_and_verify(
        commitment_statement,
        commitment_statement_signature,
        statement_pubkey_x,
        statement_pubkey_y,
        cell_commitment_statement::CELL_COMMITMENT_PURPOSE_REGISTRATION,
    );
    let context_hash = registration_context_hash(
        statement.chain_context,
        statement.registry_address,
        registered_cell_leaf,
        registration_nullifier,
        cell_operator_address,
        authority_key_hash,
        HARDWARE_PROFILE_ID,
        firmware_profile_id,
        ATTESTATION_PROFILE_ID,
        VERIFICATION_POLICY_ID,
    );
    assert(
        statement.challenge ==
            cell_commitment_statement::registration_commitment_challenge(context_hash),
        "registration commitment challenge mismatch",
    );
    assert(
        statement.registered_cell_leaf == registered_cell_leaf,
        "commitment statement registered Cell leaf mismatch",
    );
    assert(
        statement.policy_context == admission_profile_commitment,
        "commitment statement admission profile mismatch",
    );
    let mut receipt_key_bytes: [u8; 64] = [0; 64];
    for i in 0..32 {
        receipt_key_bytes[i] = statement_pubkey_x[i];
        receipt_key_bytes[32 + i] = statement_pubkey_y[i];
    }
    assert(
        statement.receipt_public_key_hash == sha256(receipt_key_bytes),
        "commitment statement receipt key hash mismatch",
    );

    let platform_challenge = cell_commitment_statement::registration_platform_challenge(
        context_hash,
        commitment_statement,
    );
    attest::verify_attestation(
        platform_attestation_evidence,
        attest::PURPOSE_REGISTRATION,
        platform_challenge,
    );
    assert(
        attest::extract_device_id(platform_attestation_evidence) == certificate_device_id,
        "platform device ID does not match certificate",
    );
    assert(
        attest::extract_attestation_key_id(platform_attestation_evidence) ==
            certificate_attestation_key_id,
        "platform attestation key ID does not match certificate",
    );
    assert(
        attest::extract_ta_shdr_measurement(platform_attestation_evidence) ==
            certificate_ta_shdr_measurement,
        "platform TA signed-header measurement mismatch",
    );
    assert(
        attest::extract_ta_runtime_measurement(platform_attestation_evidence) ==
            certificate_ta_runtime_measurement,
        "platform TA runtime measurement mismatch",
    );
    assert(
        attest::extract_tee_runtime_measurement(platform_attestation_evidence) ==
            certificate_tee_runtime_measurement,
        "platform TEE runtime measurement mismatch",
    );

    (
        registered_cell_leaf,
        registration_nullifier,
        authority_key_hash,
        admission_profile_commitment,
        statement.cell_commitment,
        statement.chain_context,
        statement.registry_address,
        cell_operator_address,
    )
}
