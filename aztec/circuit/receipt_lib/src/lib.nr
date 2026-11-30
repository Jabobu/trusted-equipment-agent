// Receipt Verifier Shared Library
//
// Common types, constants, and functions used by all circuit variants.
// Separated into modules for clarity:
//   - sha256:   SHA-256 of a fixed-size byte array
//   - receipt:  Receipt wire format constants and extraction helpers
//   - attest:   Atomic P-256 platform-attestation verification

pub mod sha256;
pub mod receipt;
pub mod attest;
pub mod poseidon2_parity;
pub mod ecdsa_low_s;
pub mod deal_terms_commitment;
pub mod cell_commitment_statement;
pub mod atomic_attestation_protocol;
