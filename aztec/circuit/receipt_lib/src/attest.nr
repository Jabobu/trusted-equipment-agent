// Canonical atomic PlatformAttestationV1 verification.
//
// Evidence is exactly 442 bytes:
//   transcript[308] || algorithm_u16be(0x0002) || key_len_u16be(64) ||
//   attestation_public_key_x_y[64] || signature_len_u16be(64) ||
//   canonical_low_s_signature_r_s[64].
//
// The P-256 signature verifies SHA256(transcript) exactly once. There is no
// RSA, split-measurement, legacy, or algorithm-negotiation path.

use crate::ecdsa_low_s::assert_low_s;
use crate::sha256::sha256;
use std::ecdsa_secp256r1;

pub global TRANSCRIPT_SIZE: u32 = 308;
pub global EVIDENCE_SIZE: u32 = 442;

pub global PURPOSE_ENROLLMENT: u8 = 1;
pub global PURPOSE_REGISTRATION: u8 = 2;
pub global PURPOSE_OPENING: u8 = 3;

global OFF_PURPOSE: u32 = 33;
global OFF_RESERVED: u32 = 34;
global OFF_CHALLENGE: u32 = 36;
global OFF_DEVICE_ID: u32 = 68;
global OFF_ATTESTATION_KEY_ID: u32 = 100;
global OFF_RECEIPT_PUBKEY: u32 = 132;
global OFF_TA_UUID: u32 = 196;
global OFF_TA_SHDR_MEAS: u32 = 212;
global OFF_TA_RUNTIME_MEAS: u32 = 244;
global OFF_TEE_RUNTIME_MEAS: u32 = 276;

global OFF_ALGORITHM: u32 = 308;
global OFF_KEY_LENGTH: u32 = 310;
global OFF_ATTESTATION_PUBKEY: u32 = 312;
global OFF_SIGNATURE_LENGTH: u32 = 376;
global OFF_SIGNATURE: u32 = 378;

global TRANSCRIPT_DOMAIN: [u8; 27] = [
    0x4d, 0x46, 0x47, 0x5f, 0x50, 0x4c, 0x41, 0x54,
    0x46, 0x4f, 0x52, 0x4d, 0x5f, 0x41, 0x54, 0x54,
    0x45, 0x53, 0x54, 0x41, 0x54, 0x49, 0x4f, 0x4e,
    0x5f, 0x56, 0x31,
];

global ATTESTATION_KEY_DOMAIN: [u8; 22] = [
    0x4d, 0x46, 0x47, 0x5f, 0x41, 0x54, 0x54, 0x45,
    0x53, 0x54, 0x41, 0x54, 0x49, 0x4f, 0x4e, 0x5f,
    0x4b, 0x45, 0x59, 0x5f, 0x56, 0x31,
];

global LEASE_EXECUTION_TA_UUID: [u8; 16] = [
    0x87, 0x76, 0x63, 0xa7, 0xe7, 0xd8, 0x4e, 0x3d,
    0x82, 0xf9, 0x0c, 0x1b, 0x07, 0x8f, 0x30, 0x75,
];

fn extract32(evidence: [u8; EVIDENCE_SIZE], offset: u32) -> [u8; 32] {
    let mut out: [u8; 32] = [0; 32];
    for i in 0..32 {
        out[i] = evidence[offset + i];
    }
    out
}

pub fn extract_challenge(evidence: [u8; EVIDENCE_SIZE]) -> [u8; 32] {
    extract32(evidence, OFF_CHALLENGE)
}

pub fn extract_device_id(evidence: [u8; EVIDENCE_SIZE]) -> [u8; 32] {
    extract32(evidence, OFF_DEVICE_ID)
}

pub fn extract_attestation_key_id(evidence: [u8; EVIDENCE_SIZE]) -> [u8; 32] {
    extract32(evidence, OFF_ATTESTATION_KEY_ID)
}

pub fn extract_pubkey_x(evidence: [u8; EVIDENCE_SIZE]) -> [u8; 32] {
    extract32(evidence, OFF_RECEIPT_PUBKEY)
}

pub fn extract_pubkey_y(evidence: [u8; EVIDENCE_SIZE]) -> [u8; 32] {
    extract32(evidence, OFF_RECEIPT_PUBKEY + 32)
}

pub fn extract_attestation_pubkey_x(evidence: [u8; EVIDENCE_SIZE]) -> [u8; 32] {
    extract32(evidence, OFF_ATTESTATION_PUBKEY)
}

pub fn extract_attestation_pubkey_y(evidence: [u8; EVIDENCE_SIZE]) -> [u8; 32] {
    extract32(evidence, OFF_ATTESTATION_PUBKEY + 32)
}

pub fn extract_ta_shdr_measurement(evidence: [u8; EVIDENCE_SIZE]) -> [u8; 32] {
    extract32(evidence, OFF_TA_SHDR_MEAS)
}

pub fn extract_ta_runtime_measurement(evidence: [u8; EVIDENCE_SIZE]) -> [u8; 32] {
    extract32(evidence, OFF_TA_RUNTIME_MEAS)
}

pub fn extract_tee_runtime_measurement(evidence: [u8; EVIDENCE_SIZE]) -> [u8; 32] {
    extract32(evidence, OFF_TEE_RUNTIME_MEAS)
}

pub fn extract_signature(evidence: [u8; EVIDENCE_SIZE]) -> [u8; 64] {
    let mut out: [u8; 64] = [0; 64];
    for i in 0..64 {
        out[i] = evidence[OFF_SIGNATURE + i];
    }
    out
}

pub fn transcript_hash(evidence: [u8; EVIDENCE_SIZE]) -> [u8; 32] {
    let mut transcript: [u8; TRANSCRIPT_SIZE] = [0; TRANSCRIPT_SIZE];
    for i in 0..TRANSCRIPT_SIZE {
        transcript[i] = evidence[i];
    }
    sha256(transcript)
}

pub fn evidence_hash(evidence: [u8; EVIDENCE_SIZE]) -> [u8; 32] {
    sha256(evidence)
}

pub fn verify_attestation(
    evidence: [u8; EVIDENCE_SIZE],
    expected_purpose: u8,
    expected_challenge: [u8; 32],
) {
    for i in 0..27 {
        assert(
            evidence[i] == TRANSCRIPT_DOMAIN[i],
            "platform attestation domain mismatch",
        );
    }
    assert(
        (evidence[27] == 0) & (evidence[28] == 1),
        "platform attestation version mismatch",
    );
    assert(
        (evidence[29] == 0) & (evidence[30] == 0) &
        (evidence[31] == 1) & (evidence[32] == 52),
        "platform attestation length mismatch",
    );
    assert(
        (expected_purpose == PURPOSE_ENROLLMENT) |
        (expected_purpose == PURPOSE_REGISTRATION) |
        (expected_purpose == PURPOSE_OPENING),
        "invalid expected platform attestation purpose",
    );
    assert(evidence[OFF_PURPOSE] == expected_purpose, "platform attestation purpose mismatch");
    assert(
        (evidence[OFF_RESERVED] == 0) & (evidence[OFF_RESERVED + 1] == 0),
        "platform attestation reserved bytes nonzero",
    );
    for i in 0..32 {
        assert(
            evidence[OFF_CHALLENGE + i] == expected_challenge[i],
            "platform attestation challenge mismatch",
        );
    }
    for i in 0..16 {
        assert(
            evidence[OFF_TA_UUID + i] == LEASE_EXECUTION_TA_UUID[i],
            "platform attestation Lease Execution TA UUID mismatch",
        );
    }
    assert(
        (evidence[OFF_ALGORITHM] == 0) & (evidence[OFF_ALGORITHM + 1] == 2),
        "platform attestation algorithm mismatch",
    );
    assert(
        (evidence[OFF_KEY_LENGTH] == 0) & (evidence[OFF_KEY_LENGTH + 1] == 64),
        "platform attestation public key length mismatch",
    );
    assert(
        (evidence[OFF_SIGNATURE_LENGTH] == 0) &
        (evidence[OFF_SIGNATURE_LENGTH + 1] == 64),
        "platform attestation signature length mismatch",
    );

    let mut key_preimage: [u8; 90] = [0; 90];
    for i in 0..22 {
        key_preimage[i] = ATTESTATION_KEY_DOMAIN[i];
    }
    key_preimage[22] = 0;
    key_preimage[23] = 2;
    key_preimage[24] = 0;
    key_preimage[25] = 64;
    for i in 0..64 {
        key_preimage[26 + i] = evidence[OFF_ATTESTATION_PUBKEY + i];
    }
    let computed_key_id = sha256(key_preimage);
    for i in 0..32 {
        assert(
            evidence[OFF_ATTESTATION_KEY_ID + i] == computed_key_id[i],
            "platform attestation key ID mismatch",
        );
    }

    let signature = extract_signature(evidence);
    assert_low_s(signature);
    let digest = transcript_hash(evidence);
    assert(
        ecdsa_secp256r1::verify_signature(
            extract_attestation_pubkey_x(evidence),
            extract_attestation_pubkey_y(evidence),
            signature,
            digest,
        ),
        "platform attestation P-256 verification failed",
    );
}
