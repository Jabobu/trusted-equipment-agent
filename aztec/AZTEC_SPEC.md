# Aztec System Specification

The source targets Aztec `6.0.0` and Noir/Nargo `1.0.0-rc.3`.
The byte-exact atomic profile is implemented in
`aztec/scripts/lib/platform_attestation.ts`,
`protocol/receipts/platform_attestation.py`, and the TA/PTA headers under
`runtime/cell/tee/`. This document describes the actor and contract interfaces.

## 1. Incompatible profile

The only platform evidence is `MFG_PLATFORM_ATTESTATION_V1`: an exact
442-byte envelope containing a fixed 308-byte transcript, algorithm/length
fields, one canonical P-256 public key, and one canonical-low-s P-256/SHA-256
signature. Registration and opening have distinct purposes and exact
challenge equations.

The secure-world device ID derives from the complete 128-bit ECID encoded as
`u32be(ecid[3]) || u32be(ecid[2]) || u32be(ecid[1]) || u32be(ecid[0])`.
Raw ECID is never a host input, artifact, certificate field, log field, or
contract value.

There is no alternate parser, algorithm negotiation, split signature, generic
signing command, or compatibility Registry.

## 2. Admission equations

Fields use canonical 32-byte big-endian BN254 encoding. SHA-256 digests are
reduced as unsigned big-endian integers modulo the BN254 scalar field when
converted to `Fr`.

```text
admission_authority_key_hash = Fr(SHA256(authority_public_key[64]))

registration_authority_id = Fr(SHA256(
  "MFG_REGISTRATION_AUTHORITY_V1" ||
  field32(admission_authority_key_hash)
))

firmware_profile_id = Poseidon2(
  Fr(ta_signed_header_measurement),
  Fr(ta_runtime_measurement),
  Fr(optee_runtime_measurement),
  policy_epoch
)

admission_profile_commitment = Poseidon2(
  hardware_profile_id,
  firmware_profile_id,
  attestation_profile_id,
  verification_policy_id
)

hardware_leaf = Poseidon2(
  Fr(device_id),
  Fr(attestation_key_id),
  admission_authority_key_hash,
  registration_authority_id,
  hardware_profile_id
)

registered_cell_leaf = Poseidon2(
  hardware_leaf,
  firmware_profile_id,
  attestation_profile_id,
  verification_policy_id
)

registration_nullifier = Poseidon2(
  registered_cell_leaf,
  Fr(oem_registration_blind[32])
)
```

The complete private blind is used in the last equation. Its SHA-256
commitment in the certificate proves witness binding; the commitment itself is
not substituted into the nullifier equation.

## 3. Chain replay boundary

```text
chain_context_preimage =
  "MFG_AZTEC_CHAIN_CONTEXT_V1" ||
  u64be(l1_chain_id) ||
  u64be(rollup_version) ||
  ethereum_address20(rollup_address)

chain_context = Fr(SHA256(chain_context_preimage))
```

The domain is 26 ASCII bytes. The L1 identifiers are unsigned 64-bit values.
The rollup address is exactly 20 raw network-order bytes, preserving leading
zeroes; no text prefix, ABI padding, Registry address, or Aztec-address
encoding is included. Zero context is rejected.

## 4. Cell commitment statement

`CellCommitmentStatementV2` is exactly 266 bytes and binds purpose, challenge,
chain context, exact Registry address, registered leaf, Cell commitment,
commitment epoch, receipt-key hash, and admission profile.

```text
cell_commitment = Poseidon2(registered_cell_leaf, cell_secret_salt)
```

The nonzero canonical salt remains inside the Lease Execution TA. Explicit
authority-controlled commissioning creates epoch 1 exclusively. Registration
and opening statements are load-only; not-found or corruption fails closed.

The active REE-FS backend cannot distinguish never-created state from deletion
of the record and any colocated marker, and cannot detect restoration of an
older valid record. This profile claims confidentiality and record integrity,
not deletion attribution or rollback resistance. V1 has no in-place rotation;
recovery is an authority-governed fresh-lineage and fresh-registration event.

## 5. Certificate and registration proof

The public certificate is `mfg_admission_certificate/v1` with one fixed
364-byte payload and one low-s authority signature. The private witness is
`mfg_admission_private_witness/v1`. Neither contains raw ECID.

`device_reg` verifies certificate, witness, atomic evidence, statement,
purpose/challenges, profile equations, chain/Registry binding, and the Cell
operator. It emits exactly:

```text
[0] registered_cell_leaf
[1] registration_nullifier
[2] admission_authority_key_hash
[3] admission_profile_commitment
[4] cell_commitment
[5] chain_context
[6] registry_address
[7] cell_operator_address
```

`DeviceRegistry.register_device` checks the pinned VK/authority/profile,
rejects zero or reused nullifiers, requires output 5/6 to match its deployment,
and requires output 7 to equal both the private-call argument and
`msg_sender`. Only the registered leaf/root bookkeeping is public.

## 6. Availability lifecycle

Registration creates:

```text
AvailabilityNote(cell_commitment, 0, AVAILABLE, 0, operator)
```

OPEN consumes that exact AVAILABLE note and requires:

```text
consumed.availability_epoch = availability_epoch_snapshot
availability_epoch_snapshot != MAX_FIELD_ELEMENT
occupied_epoch = availability_epoch_snapshot + 1
```

It creates OCCUPIED with the current deal. Terminal release consumes that exact
OCCUPIED note and requires:

```text
consumed.availability_epoch = occupied_epoch
consumed.current_deal_commitment = deal_terms_commitment
occupied_epoch != MAX_FIELD_ELEMENT
released_available_epoch = occupied_epoch + 1
```

It creates AVAILABLE with zero current deal. Both maximum-field cases reject
before arithmetic. The normal lifecycle is therefore epoch `0 -> 1 -> 2`.

## 7. Opening protocol

The Client creates and persists a nonzero deal ID, its authorization key, and
the exact 256-byte `OpeningRequestV1`. The Cell validates it, produces the
purpose-opening statement and atomic evidence, and publishes
`OpeningPackage`.

The Client reconstructs the profile and registered leaf, verifies the depth-8
Registry path against the accepted root, rereads that root, and signs one exact
356-byte `OpeningAuthorizationV1`. The authorization binds request,
statement/evidence, root, commitment, snapshot, Client key, receipt key, chain
context, and Registry.

Deployment and `init_and_deposit` remain the economic authorization. The
order is request, package/evidence, authorization, deploy/init/deposit,
instance/deadline preflight, receipt 0, then canonical OPEN. Registration never
creates a deal ID.

## 8. Opening and terminal proof surfaces

`accept_and_open` has private inputs for the 256-byte request, 442-byte atomic
evidence, 356-byte authorization, statement/signature, receipt 0, and Registry
path. It exposes 14 fields:

```text
receipt_0_hash, deal_id, sequence=0, registry_root,
device_binding_commitment, cell_commitment,
opening_authorization_hash, availability_epoch_snapshot,
session_receipt_key_hash, admission_profile_commitment,
client_authorization_key_commitment, session_receipt_key_commitment,
chain_context, registry_address
```

The Registry and channel execute OPEN in one batch:
`occupy_for_open || accept_and_open_channel`.

`terminal_release` retains six fields: terminal receipt hash, deal ID,
sequence, previous receipt hash, session receipt-key hash, and open-chain
anchor. The canonical release batches ticket mint and Registry consumption.

## 9. Generated lineage and validation

The current VK whitelist has four leaves: receipt verifier,
receipt-only co-signature settlement, accept/open, and terminal release. The
source-derived artifacts are under `aztec/data/`; Registry and channel
artifacts are generated by `yarn ccc:reg` and `yarn ccc`.

Required gates are:

- strict C/TypeScript/Python/Noir format and negative tests;
- `nargo compile` and Registry maximum-epoch unit tests;
- Docker-backed contract codegen and proof generation;
- sandbox eight-output registration and mined-effect privacy inspection;
- sandbox registration through OPEN and terminal release;
- zero unexplained active legacy consumers.

Mined registration inspection with the actual eighth output must show neither
operator bytes nor Cell-commitment bytes in the public effect. Target
activation is outside this source specification.
