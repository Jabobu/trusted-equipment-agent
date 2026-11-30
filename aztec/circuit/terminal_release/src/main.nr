// B4f / B9-pre terminal-release circuit.
//
// Implements AZTEC_SPEC section 16.12: a TA-unilateral CMD_CLOSE_JOB receipt
// that drives the OCCUPIED -> AVAILABLE release bridge. This circuit is
// *stricter* than the settlement surface: the terminal receipt class must be
// a "clean close" (no command, no sensor, no policy rejection, no client
// cosig) signed by the same TA that attested at accept_and_open time.
//
// Public-input vector (length 6):
//   [0] terminal_receipt_hash
//   [1] deal_id
//   [2] sequence
//   [3] prev_receipt_hash    (chains to the opened or settled baseline;
//                             the contract asserts membership in
//                             { latest_receipt_hash, final_receipt_hash })
//   [4] session_receipt_key_hash  (matches SessionKeyNote pinned at
//                                  accept_and_open; binds release to the
//                                  TA key the client attested)
//   [5] open_chain_anchor    (bytes32_to_field(receipt.origin_hash); must
//                             equal the receipt_0 anchor stored at open)
//
// Constraints T1..T11 are labelled to match section 16.15 labelled-revert
// tests. T4..T8 encode the "terminal class" definition: command_digest zero,
// policy ACCEPT, sensor_digest zero, post_fk_ok zero, client_cosig zero.

use receipt_lib::sha256::sha256;
use receipt_lib::receipt::{
    RECEIPT_SIZE,
    OFF_PREV_HASH, OFF_CMD_DIGEST, OFF_VERDICT, OFF_SENSOR_DIGEST,
    OFF_POST_FK, OFF_JETSON_SIG, OFF_CLIENT_COSIG, OFF_SEQUENCE,
	    extract_bytes_32, extract_bytes_64, extract_origin_hash, extract_signable,
	    extract_u32_le, bytes32_to_field, job_id_to_field,
	    assert_receipt_v2_domain, assert_origin_nonzero,
	};
use receipt_lib::ecdsa_low_s::assert_low_s;
use std::ecdsa_secp256r1;

fn main(
    terminal_receipt_bytes: [u8; RECEIPT_SIZE],
    jetson_pubkey_x: [u8; 32],
    jetson_pubkey_y: [u8; 32],
	) -> pub [Field; 6] {
    assert_receipt_v2_domain(terminal_receipt_bytes);

    // ---- T1: terminal_receipt_hash = bytes32_to_field(sha256(bytes)) ----
    let terminal_receipt_full: [u8; 32] = sha256(terminal_receipt_bytes);
    let terminal_receipt_hash = bytes32_to_field(terminal_receipt_full);

    // ---- T2: deal_id from receipt.job_id ----
    let deal_id = job_id_to_field(terminal_receipt_bytes);

    // ---- T3: sequence (witness-free; extracted straight from bytes) ----
    let sequence_u32 = extract_u32_le(terminal_receipt_bytes, OFF_SEQUENCE);
    assert(sequence_u32 != 0, "T3: terminal sequence must be nonzero");
    assert_origin_nonzero(terminal_receipt_bytes);
    let sequence = sequence_u32 as Field;

    // ---- T4: command_digest (bytes 68..100) must be all zero ----
    let cmd_digest = extract_bytes_32(terminal_receipt_bytes, OFF_CMD_DIGEST);
    for i in 0..32 {
        assert(cmd_digest[i] == 0, "T4: command_digest not zero (not terminal class)");
    }

    // ---- T5: policy_verdict (byte 100) must be ACCEPT (0) ----
    assert(
        terminal_receipt_bytes[OFF_VERDICT] == 0,
        "T5: policy_verdict not ACCEPT",
    );

    // ---- T6: sensor_digest (bytes 101..133) must be all zero ----
    let sensor_digest = extract_bytes_32(terminal_receipt_bytes, OFF_SENSOR_DIGEST);
    for i in 0..32 {
        assert(sensor_digest[i] == 0, "T6: sensor_digest not zero (not terminal class)");
    }

    // ---- T7: post_fk_ok (byte 133) must be zero ----
    assert(
        terminal_receipt_bytes[OFF_POST_FK] == 0,
        "T7: post_fk_ok not zero",
    );

    // ---- T8: client_cosig (bytes 270..334) must be all zero (unilateral close) ----
    let client_cosig = extract_bytes_64(terminal_receipt_bytes, OFF_CLIENT_COSIG);
    for i in 0..64 {
        assert(client_cosig[i] == 0, "T8: client_cosig non-zero (not unilateral)");
    }

    // ---- T9: ECDSA P-256 over sha256(signable[0..206]) + low-s guard ----
    let signable = extract_signable(terminal_receipt_bytes);
    let msg_hash: [u8; 32] = sha256(signable);
    let jetson_sig = extract_bytes_64(terminal_receipt_bytes, OFF_JETSON_SIG);
    assert_low_s(jetson_sig);
    assert(
        ecdsa_secp256r1::verify_signature(
            jetson_pubkey_x, jetson_pubkey_y, jetson_sig, msg_hash,
        ),
        "T9: jetson ECDSA verify failed",
    );

    // ---- T10: prev_receipt_hash (bytes 36..68) exposed as public input ----
    let prev_hash_bytes = extract_bytes_32(terminal_receipt_bytes, OFF_PREV_HASH);
    let prev_receipt_hash = bytes32_to_field(prev_hash_bytes);

	    // ---- T11: session_receipt_key_hash = bytes32_to_field(sha256(jpx || jpy)) ----
	    let mut session_key_bytes: [u8; 64] = [0; 64];
    for i in 0..32 {
        session_key_bytes[i] = jetson_pubkey_x[i];
        session_key_bytes[32 + i] = jetson_pubkey_y[i];
	    }
	    let session_receipt_key_hash = bytes32_to_field(sha256(session_key_bytes));

	    // ---- T12: open_chain_anchor from signed receipt-v2 origin_hash ----
	    let origin_hash = extract_origin_hash(terminal_receipt_bytes);
	    let open_chain_anchor = bytes32_to_field(origin_hash);

	    [
	        terminal_receipt_hash,      // [0]
	        deal_id,                    // [1]
	        sequence,                   // [2]
	        prev_receipt_hash,          // [3]
	        session_receipt_key_hash,   // [4]
	        open_chain_anchor,          // [5]
	    ]
	}
