// Receipt Verifier -- Receipt-only Base + Client Co-signature
//
// Proof components:
//   1. Jetson ECDSA signature over ReceiptV2 signable bytes
//   2. Client co-signature over the full receipt with the co-sign field zeroed
//   3. Receipt-v2 origin binding to the opened channel
//   4. ACCEPT-only earning settlement policy
//   5. Public outputs (receipt hash, job ID, sequence, open anchor, key commitments)

use receipt_lib::sha256::sha256;
use receipt_lib::receipt::{
    RECEIPT_SIZE,
    OFF_JOB_ID, OFF_JETSON_SIG, OFF_CLIENT_COSIG, OFF_SEQUENCE,
    OFF_VERDICT, OFF_CMD_DIGEST,
    extract_bytes_32, extract_bytes_64, extract_signable,
    extract_u32_le, bytes32_to_field, job_id_to_field,
    assert_receipt_v2_domain, assert_origin_nonzero, extract_origin_hash,
    compute_client_authorization_key_commitment,
    compute_session_receipt_key_commitment,
};
use std::ecdsa_secp256r1;

fn main(
    receipt_bytes: [u8; RECEIPT_SIZE],
    jetson_pubkey_x: [u8; 32],
    jetson_pubkey_y: [u8; 32],
    client_pubkey_x: [u8; 32],
    client_pubkey_y: [u8; 32],
) -> pub [Field; 6] {
    assert_receipt_v2_domain(receipt_bytes);

    // ---- 1. Verify Jetson ECDSA secp256r1 signature ----
    let signable = extract_signable(receipt_bytes);
    let msg_hash: [u8; 32] = sha256(signable);
    let jetson_sig = extract_bytes_64(receipt_bytes, OFF_JETSON_SIG);
    let jetson_sig_valid = ecdsa_secp256r1::verify_signature(
        jetson_pubkey_x, jetson_pubkey_y, jetson_sig, msg_hash,
    );
    assert(jetson_sig_valid, "Jetson ECDSA signature verification failed");

    // ---- 2. Verify client co-signature (mutual agreement) ----
    let mut receipt_for_cosig: [u8; RECEIPT_SIZE] = receipt_bytes;
    for i in 0..64 {
        receipt_for_cosig[OFF_CLIENT_COSIG + i] = 0;
    }
    let cosig_msg_hash: [u8; 32] = sha256(receipt_for_cosig);
    let client_cosig = extract_bytes_64(receipt_bytes, OFF_CLIENT_COSIG);
    let client_sig_valid = ecdsa_secp256r1::verify_signature(
        client_pubkey_x, client_pubkey_y, client_cosig, cosig_msg_hash,
    );
    assert(client_sig_valid, "Client co-signature verification failed");

    // ---- 3. Verify receipt-v2 origin binding ----
    let sequence_u32 = extract_u32_le(receipt_bytes, OFF_SEQUENCE);
    assert(sequence_u32 != 0, "Settlement receipt sequence must be nonzero");
    assert_origin_nonzero(receipt_bytes);
    let origin_hash = extract_origin_hash(receipt_bytes);

    // ---- 4. Enforce default earning settlement policy ----
    assert(
        receipt_bytes[OFF_VERDICT] == 0,
        "Receipt-only settlement requires ACCEPT verdict",
    );
    // A zero command digest is reserved for terminal / non-work receipts.
    // Even a customer signature cannot turn that sentinel into paid work.
    assert(
        extract_bytes_32(receipt_bytes, OFF_CMD_DIGEST) != [0; 32],
        "Receipt-only settlement requires a work command digest",
    );

    // ---- 5. Compute public outputs ----
    let full_receipt_hash: [u8; 32] = sha256(receipt_bytes);
    let receipt_hash_field = bytes32_to_field(full_receipt_hash);
    let job_id_field = job_id_to_field(receipt_bytes);
    let canonical_job_id: [u8; 32] = job_id_field.to_be_bytes();
    for i in 0..32 {
        assert(
            receipt_bytes[OFF_JOB_ID + i] == canonical_job_id[i],
            "Settlement job_id must be canonical field32",
        );
    }
    let sequence = sequence_u32 as Field;
    let open_chain_anchor_field = bytes32_to_field(origin_hash);

    let mut session_key_bytes: [u8; 64] = [0; 64];
    for i in 0..32 {
        session_key_bytes[i] = jetson_pubkey_x[i];
        session_key_bytes[32 + i] = jetson_pubkey_y[i];
    }
    let session_receipt_key_hash_bytes: [u8; 32] = sha256(session_key_bytes);
    let client_authorization_key_commitment =
        compute_client_authorization_key_commitment(
            canonical_job_id,
            client_pubkey_x,
            client_pubkey_y,
        );
    let session_receipt_key_commitment =
        compute_session_receipt_key_commitment(
            canonical_job_id,
            session_receipt_key_hash_bytes,
        );

    [
        receipt_hash_field,
        job_id_field,
        sequence,
        open_chain_anchor_field,
        client_authorization_key_commitment,
        session_receipt_key_commitment,
    ]
}
