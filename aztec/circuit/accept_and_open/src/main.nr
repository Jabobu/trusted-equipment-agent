// Atomic PlatformAttestationV1 heavy-open circuit.
//
// Public outputs, in the existing ManufacturingChannel ABI order:
//   [0] receipt_0_hash
//   [1] deal_id
//   [2] sequence (constant 0)
//   [3] registry_root
//   [4] device_binding_commitment
//   [5] cell_commitment
//   [6] opening_authorization_commitment
//   [7] availability_epoch_snapshot
//   [8] session_receipt_key_hash
//   [9] admission_profile_commitment
//   [10] client_authorization_key_commitment
//   [11] session_receipt_key_commitment
//   [12] chain_context
//   [13] registry_address

use receipt_lib::atomic_attestation_protocol;
use receipt_lib::attest;
use receipt_lib::cell_commitment_statement;
use receipt_lib::ecdsa_low_s::assert_low_s;
use receipt_lib::receipt::{
    RECEIPT_SIZE,
    OFF_PREV_HASH, OFF_CMD_DIGEST, OFF_SENSOR_DIGEST,
    OFF_JOB_ID, OFF_VERDICT, OFF_POST_FK,
    OFF_JETSON_SIG, OFF_CLIENT_COSIG, OFF_SEQUENCE,
    extract_bytes_32, extract_bytes_64, extract_signable,
    extract_u32_le, bytes32_to_field, job_id_to_field,
    assert_receipt_v2_domain, assert_origin_zero,
    compute_client_authorization_key_commitment,
    compute_session_receipt_key_commitment,
};
use receipt_lib::sha256::sha256;
use poseidon::poseidon2::Poseidon2;
use std::ecdsa_secp256r1;

global REGISTRY_TREE_DEPTH: u32 = 8;
global POLICY_EPOCH: Field = 1;
global HARDWARE_PROFILE_ID: Field =
    0x125be43d2d011be427a3f940bd2ea39c732c05fd6243e339d60ce885ee348883;
global ATTESTATION_PROFILE_ID: Field =
    0x155dca40d52ef3500d7d4473932c65426fe1ae95e21364ead77cc2c5eee09e93;
global VERIFICATION_POLICY_ID: Field =
    0x036e516605a674f940136c8c823b97e16ce6f666e8c68d56cb6181b9b40a3831;
global REGISTRATION_AUTHORITY_DOMAIN: [u8; 29] = [
    0x4d, 0x46, 0x47, 0x5f, 0x52, 0x45, 0x47, 0x49,
    0x53, 0x54, 0x52, 0x41, 0x54, 0x49, 0x4f, 0x4e,
    0x5f, 0x41, 0x55, 0x54, 0x48, 0x4f, 0x52, 0x49,
    0x54, 0x59, 0x5f, 0x56, 0x31,
];

fn registration_authority_id(authority_key_hash: Field) -> Field {
    let mut input: [u8; 61] = [0; 61];
    for i in 0..29 {
        input[i] = REGISTRATION_AUTHORITY_DOMAIN[i];
    }
    let encoded: [u8; 32] = authority_key_hash.to_be_bytes();
    for i in 0..32 {
        input[29 + i] = encoded[i];
    }
    bytes32_to_field(sha256(input))
}

fn main(
    receipt_0_bytes: [u8; RECEIPT_SIZE],
    prev_receipt_bytes_zero: [u8; RECEIPT_SIZE],
    opening_request: [u8; atomic_attestation_protocol::OPENING_REQUEST_SIZE],
    platform_attestation_evidence: [u8; attest::EVIDENCE_SIZE],
    opening_auth_signature: [u8; 64],
    admission_authority_key_hash: Field,
    commitment_statement: [u8; cell_commitment_statement::CELL_COMMITMENT_STATEMENT_SIZE],
    commitment_statement_signature: [u8; cell_commitment_statement::CELL_COMMITMENT_SIGNATURE_SIZE],
    registry_merkle_path: [Field; REGISTRY_TREE_DEPTH],
    registry_merkle_index_bits: [bool; REGISTRY_TREE_DEPTH],
    availability_epoch_snapshot: Field,
) -> pub [Field; 14] {
    // C1-C3: receipt_0 is the first canonical receipt.
    for i in 0..RECEIPT_SIZE {
        assert(prev_receipt_bytes_zero[i] == 0, "C1: prev_receipt must be all zero");
    }
    let prev_hash = extract_bytes_32(receipt_0_bytes, OFF_PREV_HASH);
    for i in 0..32 {
        assert(prev_hash[i] == 0, "C2: receipt_0.prev_hash must be zero");
    }
    let sequence = extract_u32_le(receipt_0_bytes, OFF_SEQUENCE);
    assert(sequence == 0, "C3: receipt_0.sequence must be 0");
    assert_receipt_v2_domain(receipt_0_bytes);
    assert_origin_zero(receipt_0_bytes);

    // C4-C5: the persisted request is the sole deal/context/client-key source.
    let request = atomic_attestation_protocol::parse_opening_request_v1(opening_request);
    let opening_request_hash = sha256(opening_request);
    let deal_id = job_id_to_field(receipt_0_bytes);
    assert(deal_id == request.deal_id, "C4: receipt deal ID != opening request");
    let canonical_job_id: [u8; 32] = deal_id.to_be_bytes();
    for i in 0..32 {
        assert(
            receipt_0_bytes[OFF_JOB_ID + i] == canonical_job_id[i],
            "C4: receipt_0.job_id must be field32(deal_id)",
        );
    }
    let receipt_0_hash = bytes32_to_field(sha256(receipt_0_bytes));

    // C6-C7: both receipt signatures use keys fixed by the atomic package.
    let receipt_pubkey_x = attest::extract_pubkey_x(platform_attestation_evidence);
    let receipt_pubkey_y = attest::extract_pubkey_y(platform_attestation_evidence);
    let jetson_signature = extract_bytes_64(receipt_0_bytes, OFF_JETSON_SIG);
    assert(
        ecdsa_secp256r1::verify_signature(
            receipt_pubkey_x,
            receipt_pubkey_y,
            jetson_signature,
            sha256(extract_signable(receipt_0_bytes)),
        ),
        "C6: receipt-key ECDSA verify failed",
    );
    let mut receipt_for_cosig: [u8; RECEIPT_SIZE] = receipt_0_bytes;
    for i in 0..64 {
        receipt_for_cosig[OFF_CLIENT_COSIG + i] = 0;
    }
    assert(
        ecdsa_secp256r1::verify_signature(
            request.client_pubkey_x,
            request.client_pubkey_y,
            extract_bytes_64(receipt_0_bytes, OFF_CLIENT_COSIG),
            sha256(receipt_for_cosig),
        ),
        "C7: client cosig verify failed",
    );

    // C8-C13: exact opening statement, platform challenge, and atomic evidence.
    let statement = cell_commitment_statement::parse_and_verify(
        commitment_statement,
        commitment_statement_signature,
        receipt_pubkey_x,
        receipt_pubkey_y,
        cell_commitment_statement::CELL_COMMITMENT_PURPOSE_OPENING,
    );
    assert(
        statement.challenge == cell_commitment_statement::opening_commitment_challenge(
            opening_request_hash,
            availability_epoch_snapshot,
        ),
        "C8: opening commitment challenge mismatch",
    );
    let opening_statement_hash = sha256(commitment_statement);
    let platform_challenge = cell_commitment_statement::opening_platform_challenge(
        opening_request_hash,
        commitment_statement,
    );
    attest::verify_attestation(
        platform_attestation_evidence,
        attest::PURPOSE_OPENING,
        platform_challenge,
    );
    let mut receipt_key_bytes: [u8; 64] = [0; 64];
    for i in 0..32 {
        receipt_key_bytes[i] = receipt_pubkey_x[i];
        receipt_key_bytes[32 + i] = receipt_pubkey_y[i];
    }
    let session_receipt_key_hash_bytes = sha256(receipt_key_bytes);
    let session_receipt_key_hash = bytes32_to_field(session_receipt_key_hash_bytes);
    assert(
        statement.receipt_public_key_hash == session_receipt_key_hash_bytes,
        "C13: statement receipt-key hash mismatch",
    );

    // C14: reconstruct the certificate-derived registered leaf from evidence.
    let firmware_profile_id = Poseidon2::hash(
        [
            bytes32_to_field(attest::extract_ta_shdr_measurement(platform_attestation_evidence)),
            bytes32_to_field(attest::extract_ta_runtime_measurement(platform_attestation_evidence)),
            bytes32_to_field(attest::extract_tee_runtime_measurement(platform_attestation_evidence)),
            POLICY_EPOCH,
        ],
        4,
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
            bytes32_to_field(attest::extract_device_id(platform_attestation_evidence)),
            bytes32_to_field(attest::extract_attestation_key_id(platform_attestation_evidence)),
            admission_authority_key_hash,
            registration_authority_id(admission_authority_key_hash),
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

    // C15-C16: membership and every cross-object context binding.
    let mut node = registered_cell_leaf;
    for i in 0..REGISTRY_TREE_DEPTH {
        let sibling = registry_merkle_path[i];
        node = if !registry_merkle_index_bits[i] {
            Poseidon2::hash([node, sibling], 2)
        } else {
            Poseidon2::hash([sibling, node], 2)
        };
    }
    let registry_root = node;
    assert(request.registry_root == registry_root, "C15: request Registry root mismatch");
    assert(
        request.registered_cell_leaf == registered_cell_leaf,
        "C16: request registered Cell leaf mismatch",
    );
    assert(
        statement.registered_cell_leaf == registered_cell_leaf,
        "C16: statement registered Cell leaf mismatch",
    );
    assert(statement.chain_context == request.chain_context, "C16: chain context mismatch");
    assert(statement.registry_address == request.registry_address, "C16: Registry address mismatch");
    assert(
        statement.policy_context == admission_profile_commitment,
        "C16: admission profile mismatch",
    );

    // C17-C21: exact 356-byte authorization body and canonical signature.
    let cell_commitment = statement.cell_commitment;
    let device_binding_commitment = Poseidon2::hash(
        [registered_cell_leaf, session_receipt_key_hash],
        2,
    );
    let opening_authorization_digest =
        atomic_attestation_protocol::opening_authorization_digest_v1(
            deal_id,
            registry_root,
            admission_profile_commitment,
            device_binding_commitment,
            cell_commitment,
            availability_epoch_snapshot,
            session_receipt_key_hash_bytes,
            opening_request_hash,
            opening_statement_hash,
            attest::evidence_hash(platform_attestation_evidence),
        );
    assert_low_s(opening_auth_signature);
    assert(
        ecdsa_secp256r1::verify_signature(
            request.client_pubkey_x,
            request.client_pubkey_y,
            opening_auth_signature,
            opening_authorization_digest,
        ),
        "C19: opening authorization ECDSA verify failed",
    );
    let opening_authorization_commitment =
        bytes32_to_field(sha256(opening_auth_signature));
    let client_authorization_key_commitment =
        compute_client_authorization_key_commitment(
            canonical_job_id,
            request.client_pubkey_x,
            request.client_pubkey_y,
        );
    let session_receipt_key_commitment =
        compute_session_receipt_key_commitment(
            canonical_job_id,
            session_receipt_key_hash_bytes,
        );

    // C22-C24: receipt_0 is an accepted begin-job anchor.
    assert(receipt_0_bytes[OFF_VERDICT] == 0, "C22: receipt_0 verdict must be ACCEPT");
    assert(receipt_0_bytes[OFF_POST_FK] == 0, "C22: receipt_0 post_fk_ok must be 0");
    let mut begin_job_command: [u8; 96] = [0; 96];
    for i in 0..32 {
        begin_job_command[i] = receipt_0_bytes[OFF_JOB_ID + i];
        begin_job_command[32 + i] = request.client_pubkey_x[i];
        begin_job_command[64 + i] = request.client_pubkey_y[i];
    }
    assert(
        extract_bytes_32(receipt_0_bytes, OFF_CMD_DIGEST) == sha256(begin_job_command),
        "C23: command_digest mismatch",
    );
    let sensor_digest = extract_bytes_32(receipt_0_bytes, OFF_SENSOR_DIGEST);
    let mut sensor_digest_is_nonzero = false;
    for i in 0..32 {
        if sensor_digest[i] != 0 {
            sensor_digest_is_nonzero = true;
        }
    }
    assert(sensor_digest_is_nonzero, "C24: sensor_digest must be nonzero");

    [
        receipt_0_hash,
        deal_id,
        0,
        registry_root,
        device_binding_commitment,
        cell_commitment,
        opening_authorization_commitment,
        availability_epoch_snapshot,
        session_receipt_key_hash,
        admission_profile_commitment,
        client_authorization_key_commitment,
        session_receipt_key_commitment,
        request.chain_context,
        request.registry_address,
    ]
}
