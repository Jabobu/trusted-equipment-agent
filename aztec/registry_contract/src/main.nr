// DeviceRegistry - On-chain device registration for trust-minimized manufacturing
//
// Maintains an append-only Poseidon2 Merkle commitment over registered
// `registered_cell_leaf`s, plus a `registration_nullifier_seen` set used for
// duplicate-suppression. Registration is verified by an UltraHonk
// `device_reg` proof emitting (registered_cell_leaf, registration_nullifier,
// admission_authority_key_hash, admission_profile_commitment, cell_commitment,
// chain_context, registry_address, cell_operator_address).
//
// Trust model:
//   - Admission-authority P-256 key hash is set at construction (trusted root).
//   - register_device() verifies the device_reg proof (private), enqueues
//     public state updates, mints the initial private AvailabilityNote.
//   - Duplicate registration is rejected via the per-device-blinded
//     `registration_nullifier`; the contract no longer needs plaintext
//     device identity, attestation-key ID, or measurements to enforce uniqueness.
//   - "Code-is-law": published TA source + deterministic build -> ta_measurement.
//
// Atomic admission status (this revision):
//   - Public per-device plaintext maps (`device_ta_measurement`,
//     `device_id`) are removed. Duplicate suppression now uses
//     `registration_nullifier_seen[registration_nullifier]`.
//   - Per-index `device_leaf[i]` storage is retained as a one-way compatibility
//     alias for `registered_cell_leaf[i]`, the non-plaintext mirror surface
//     used by the local witness indexer (`aztec/scripts/registry_indexer.ts`).
//   - Atomic admission v1 is a fresh-deployment migration event: the new
//     VK + public-input arity make mixed-mode registries unsafe. A registry
//     instance admits exactly one static admission tuple.
//
// Ref: AZTEC_SPEC section 16.9 / 16.14 Admission Objects v0.

use aztec::macros::aztec;

#[aztec]
pub contract DeviceRegistry {
    global MAX_FIELD_ELEMENT: Field =
        0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000;

    global REGISTRY_TREE_DEPTH: u32 = 8; // Supports up to 256 registered devices in this PoC

    // AvailabilityNote.mode values (non-zero to distinguish from uninitialized).
    global AVAILABILITY_AVAILABLE: Field = 1;
    global AVAILABILITY_OCCUPIED: Field = 2;

    // Domain separator for the partial-open nullifier (ASCII "MFG_PO_V1").
    // B9.accept_and_open_channel must use the same constant to re-derive.
    global MFG_PARTIAL_OPEN_DOMAIN: Field = 0x4d46475f504f5f5631;

    #[contract_library_method]
    fn occupied_successor_epoch(availability_epoch_snapshot: Field) -> Field {
        assert(
            availability_epoch_snapshot != MAX_FIELD_ELEMENT,
            "O5: availability epoch overflow",
        );
        availability_epoch_snapshot + 1
    }

    #[contract_library_method]
    fn available_successor_epoch(occupied_epoch: Field) -> Field {
        assert(occupied_epoch != MAX_FIELD_ELEMENT, "O15: availability epoch overflow");
        occupied_epoch + 1
    }

    #[test]
    fn availability_successor_epochs_increment_exactly_once() {
        assert(occupied_successor_epoch(0) == 1);
        assert(available_successor_epoch(1) == 2);
    }

    #[test(should_fail_with = "O5: availability epoch overflow")]
    fn occupy_rejects_maximum_field_epoch() {
        let _ = occupied_successor_epoch(MAX_FIELD_ELEMENT);
    }

    #[test(should_fail_with = "O15: availability epoch overflow")]
    fn release_rejects_maximum_field_epoch() {
        let _ = available_successor_epoch(MAX_FIELD_ELEMENT);
    }

    use aztec::{
        macros::{
            functions::{external, initializer, only_self, view},
            notes::note,
            storage::storage,
        },
        messages::delivery::MessageDelivery,
        note::note_getter_options::{NoteGetterOptions, PropertySelector},
        oracle::random::random,
        protocol::{
            address::AztecAddress,
            traits::{Deserialize, Packable, Serialize, ToField},
        },
        state_vars::{Map, Owned, PrivateSet, PublicImmutable, PublicMutable},
        utils::comparison::Comparator,
    };
    use aztec::protocol::hash::poseidon2_hash;
    use bb_proof_verification::{UltraHonkVerificationKey, UltraHonkZKProof, verify_honk_proof};
    use receipt_lib::sha256::sha256;
    use receipt_lib::receipt::bytes32_to_field;
    // B4f: cross-contract nested call into the channel's spend_release_ticket.
    // Keeps ticket provenance -- the channel is the only contract that can
    // nullify its own AvailabilityReleaseTicket notes.
    use manufacturing_channel::ManufacturingChannel;

    #[contract_library_method]
    fn compute_registration_authority_id(admission_authority_key_hash: Field) -> Field {
        let domain: [u8; 29] = [
            0x4d, 0x46, 0x47, 0x5f, 0x52, 0x45, 0x47, 0x49,
            0x53, 0x54, 0x52, 0x41, 0x54, 0x49, 0x4f, 0x4e,
            0x5f, 0x41, 0x55, 0x54, 0x48, 0x4f, 0x52, 0x49,
            0x54, 0x59, 0x5f, 0x56, 0x31,
        ];
        let authority_be: [u8; 32] = admission_authority_key_hash.to_be_bytes();
        let mut input: [u8; 61] = [0; 61];
        for i in 0..29 {
            input[i] = domain[i];
        }
        for i in 0..32 {
            input[29 + i] = authority_be[i];
        }
        bytes32_to_field(sha256(input))
    }

    #[contract_library_method]
    fn compute_admission_profile_commitment(
        hardware_profile_id: Field,
        firmware_profile_id: Field,
        attestation_profile_id: Field,
        verification_policy_id: Field,
    ) -> Field {
        poseidon2_hash([
            hardware_profile_id,
            firmware_profile_id,
            attestation_profile_id,
            verification_policy_id,
        ])
    }

    // -----------------------------------------------------------------------
    // Note: AvailabilityNote - private availability state for each registered cell
    // -----------------------------------------------------------------------

    #[derive(Eq, Serialize, Deserialize, Packable)]
    #[note]
    pub struct AvailabilityNote {
        cell_commitment: Field,
        availability_epoch: Field,
        mode: Field,                    // AVAILABILITY_AVAILABLE or AVAILABILITY_OCCUPIED
        current_deal_commitment: Field, // 0 iff AVAILABLE
        randomness: Field,
        owner: AztecAddress,
    }

    impl AvailabilityNote {
        pub fn new(
            cell_commitment: Field,
            availability_epoch: Field,
            mode: Field,
            current_deal_commitment: Field,
            owner: AztecAddress,
        ) -> Self {
            // Safety: randomness preserves note privacy. The issuer already knows
            // the note pre-image, so this does not create a new trust assumption.
            let randomness = unsafe { random() };
            AvailabilityNote {
                cell_commitment,
                availability_epoch,
                mode,
                current_deal_commitment,
                randomness,
                owner,
            }
        }
    }

    // -----------------------------------------------------------------------
    // PartialOpenHandle - transient value returned by occupy_for_open(...)
    // carried as private call-argument data into the same-tx consumer
    // (B9 ManufacturingChannel.accept_and_open_channel). The linkage proof
    // itself is the dedicated partial-open nullifier emitted in occupy_for_open.
    // -----------------------------------------------------------------------

    #[derive(Eq, Serialize, Deserialize, Packable)]
    pub struct PartialOpenHandle {
        pub deal_terms_commitment: Field,
        pub cell_commitment: Field,
        pub occupied_epoch: Field,
    }

    #[contract_library_method]
    fn compute_partial_open_nullifier(
        deal_terms_commitment: Field,
        cell_commitment: Field,
        occupied_epoch: Field,
    ) -> Field {
        poseidon2_hash([
            MFG_PARTIAL_OPEN_DOMAIN,
            deal_terms_commitment,
            cell_commitment,
            occupied_epoch,
        ])
    }

    #[contract_library_method]
    fn empty_registry_root() -> Field {
        let mut root = 0;
        for _level in 0..REGISTRY_TREE_DEPTH {
            root = poseidon2_hash([root, root]);
        }
        root
    }

    #[storage]
    struct Storage<Context> {
        admission_authority_key_hash: PublicImmutable<Field, Context>,
        device_reg_vk_hash: PublicImmutable<Field, Context>,
        hardware_profile_id: PublicImmutable<Field, Context>,
        firmware_profile_id: PublicImmutable<Field, Context>,
        attestation_profile_id: PublicImmutable<Field, Context>,
        verification_policy_id: PublicImmutable<Field, Context>,
        registration_authority_id: PublicImmutable<Field, Context>,
        admission_profile_commitment: PublicImmutable<Field, Context>,
        chain_context: PublicImmutable<Field, Context>,
        // R2 duplicate-prevention surface: registration_nullifier_seen[n] != 0
        // iff a registration with that nullifier has already been admitted.
        // Replaces the R1 plaintext `device_ta_measurement` / `device_id` maps.
        registration_nullifier_seen: Map<Field, PublicMutable<Field, Context>, Context>,
        // device_leaf[i] is retained as a one-way compatibility alias for
        // registered_cell_leaf[i]. This gives the off-chain witness indexer
        // non-plaintext append material for membership paths without restoring
        // the R1 plaintext leak.
        device_leaf: Map<Field, PublicMutable<Field, Context>, Context>,
        tree_frontier: Map<Field, PublicMutable<Field, Context>, Context>,
        registry_root: PublicMutable<Field, Context>,
        device_count: PublicMutable<Field, Context>,
        // Private per-cell availability state (AVAILABLE / OCCUPIED).
        // Owner-addressed: operator pops notes from their own slot.
        availability_notes: Owned<PrivateSet<AvailabilityNote, Context>, Context>,
    }

    #[initializer]
    #[external("public")]
    fn constructor(
        admission_authority_key_hash: Field,
        device_reg_vk_hash: Field,
        hardware_profile_id: Field,
        firmware_profile_id: Field,
        attestation_profile_id: Field,
        verification_policy_id: Field,
        chain_context: Field,
    ) {
        self.storage.admission_authority_key_hash.initialize(admission_authority_key_hash);
        self.storage.device_reg_vk_hash.initialize(device_reg_vk_hash);
        self.storage.hardware_profile_id.initialize(hardware_profile_id);
        self.storage.firmware_profile_id.initialize(firmware_profile_id);
        self.storage.attestation_profile_id.initialize(attestation_profile_id);
        self.storage.verification_policy_id.initialize(verification_policy_id);
        self.storage.registration_authority_id.initialize(
            compute_registration_authority_id(admission_authority_key_hash),
        );
        self.storage.admission_profile_commitment.initialize(
            compute_admission_profile_commitment(
                hardware_profile_id,
                firmware_profile_id,
                attestation_profile_id,
                verification_policy_id,
            ),
        );
        assert(chain_context != 0, "chain_context cannot be zero");
        self.storage.chain_context.initialize(chain_context);
        self.storage.registry_root.write(empty_registry_root());
        self.storage.device_count.write(0);
    }

    // Private: verify proof (recursive aggregation only works in private/ACIR)
    // then enqueue public state update and mint the initial AvailabilityNote.
    //
    // Atomic-attestation public-input shape (8 fields):
    //   public_inputs[0] = registered_cell_leaf
    //   public_inputs[1] = registration_nullifier
    //   public_inputs[2] = admission_authority_key_hash
    //   public_inputs[3] = admission_profile_commitment
    //   public_inputs[4] = cell_commitment
    //   public_inputs[5] = chain_context
    //   public_inputs[6] = registry_address
    //   public_inputs[7] = cell_operator_address
    //
    // The proof verifies the attested TA commitment statement and exposes the
    // derived commitment. No raw commitment secret reaches this contract.
    #[external("private")]
    fn register_device(
        verification_key: UltraHonkVerificationKey,
        proof: UltraHonkZKProof,
        public_inputs: [Field; 8],
        operator: AztecAddress,
    ) {
        // 1. VK pinning -- only the device_reg circuit is accepted
        let expected_vk_hash = self.storage.device_reg_vk_hash.read();
        let actual_vk_hash = poseidon2_hash(verification_key);
        assert(actual_vk_hash == expected_vk_hash, "Unauthorized circuit: VK mismatch");

        // 2. Verify the device_reg proof
        verify_honk_proof(verification_key, proof, public_inputs, actual_vk_hash);

        // 3. Extract R2 public outputs
        let registered_cell_leaf = public_inputs[0];
        let registration_nullifier = public_inputs[1];
        let admission_authority_key_hash = public_inputs[2];
        let admission_profile_commitment = public_inputs[3];
        let cell_commitment = public_inputs[4];
        let chain_context = public_inputs[5];
        let registry_address = public_inputs[6];
        let proof_operator_address = public_inputs[7];

        // 4. Bind the proof to this deployment and mint initial availability.
        assert(operator != AztecAddress::zero(), "Operator address cannot be zero");
        let caller = self.msg_sender();
        assert(operator == caller, "R3: operator must equal caller");
        assert(proof_operator_address != 0, "R3: proof operator address is zero");
        assert(
            proof_operator_address == operator.to_field(),
            "R3: proof operator must equal operator argument",
        );
        assert(cell_commitment != 0, "cell_commitment cannot be zero");
        assert(
            chain_context == self.storage.chain_context.read(),
            "device registration chain_context mismatch",
        );
        assert(
            registry_address == self.context.this_address().to_field(),
            "device registration registry_address mismatch",
        );
        let initial_note = AvailabilityNote::new(
            cell_commitment,
            0, // availability_epoch starts at 0
            AVAILABILITY_AVAILABLE,
            0, // current_deal_commitment = 0 when AVAILABLE
            operator,
        );
        self.storage.availability_notes
            .at(operator)
            .insert(initial_note)
            .deliver(MessageDelivery::onchain_constrained());

        // 5. Enqueue public storage update
        self.enqueue_self._register_device_public(
            registered_cell_leaf,
            registration_nullifier,
            admission_authority_key_hash,
            admission_profile_commitment,
        );
    }

    // Public: store the binding (only callable by self)
    #[only_self]
    #[external("public")]
    fn _register_device_public(
        registered_cell_leaf: Field,
        registration_nullifier: Field,
        admission_authority_key_hash: Field,
        admission_profile_commitment: Field,
    ) {
        // Assert the admission authority matches the trusted root.
        let stored_authority_hash = self.storage.admission_authority_key_hash.read();
        assert(
            admission_authority_key_hash == stored_authority_hash,
            "admission authority key hash mismatch",
        );
        let stored_admission = self.storage.admission_profile_commitment.read();
        assert(
            admission_profile_commitment == stored_admission,
            "admission_profile_commitment mismatch",
        );
        assert(registered_cell_leaf != 0, "registered_cell_leaf cannot be zero");
        assert(registration_nullifier != 0, "registration_nullifier cannot be zero");

        // R2 duplicate suppression: reject if this nullifier has already been
        // admitted. Replaces the R1 plaintext `device_ta_measurement` lookup.
        let seen = self.storage.registration_nullifier_seen.at(registration_nullifier).read();
        assert(seen == 0, "Device already registered");
        self.storage.registration_nullifier_seen.at(registration_nullifier).write(1);

        // Update append-only registry commitment so later proofs can show
        // membership without revealing which device was selected.
        let leaf_index = self.storage.device_count.read();
        let leaf_index_u32 = leaf_index as u32;
        assert(leaf_index_u32 < 256, "Registry full");
        self.storage.device_leaf.at(leaf_index).write(registered_cell_leaf);

        let mut current = registered_cell_leaf;
        let mut node_index = leaf_index_u32;
        let mut zero = 0;
        for level in 0..REGISTRY_TREE_DEPTH {
            let level_key = level as Field;
            if node_index % 2 == 0 {
                self.storage.tree_frontier.at(level_key).write(current);
                current = poseidon2_hash([current, zero]);
            } else {
                let left = self.storage.tree_frontier.at(level_key).read();
                current = poseidon2_hash([left, current]);
            }
            node_index = node_index / 2;
            zero = poseidon2_hash([zero, zero]);
        }

        self.storage.registry_root.write(current);

        // Increment device count
        self.storage.device_count.write(leaf_index + 1);
    }

    // -----------------------------------------------------------------------
    // occupy_for_open - consume AVAILABLE note, mint OCCUPIED successor,
    // emit the partial-open nullifier, return the handle to the caller.
    //
    // Caller = operator = note owner. Follow-on consumer (B9
    // ManufacturingChannel.accept_and_open_channel) receives the handle,
    // re-derives the same partial-open nullifier, and uses an in-tx
    // nullifier-existence check to prove atomic linkage.
    //
    // Revert reasons use the "O#: ..." labels defined in AZTEC_SPEC section 16.11
    // so tests can match specific failure sites.
    // -----------------------------------------------------------------------
    #[external("private")]
    fn occupy_for_open(
        cell_commitment: Field,
        availability_epoch_snapshot: Field,
        deal_terms_commitment: Field,
    ) -> PartialOpenHandle {
        let caller = self.msg_sender();
        assert(deal_terms_commitment != 0, "deal_terms_commitment cannot be zero");

        // O1. Consume an unspent AvailabilityNote whose cell_commitment matches.
        // PropertySelector index 0 targets the first packed field = cell_commitment.
        let mut options = NoteGetterOptions::new();
        options = options.select(
            PropertySelector { index: 0, offset: 0, length: 32 },
            Comparator.EQ,
            cell_commitment,
        );
        let notes = self.storage.availability_notes
            .at(caller)
            .pop_notes(options.set_limit(1));
        assert(notes.len() >= 1, "O1: no availability note for cell");
        let note = notes.get(0);

        // O2. Epoch must match the off-chain snapshot (stale-proof rejection).
        assert(
            note.availability_epoch == availability_epoch_snapshot,
            "O2: stale availability epoch",
        );

        // O3. Note must be AVAILABLE.
        assert(note.mode == AVAILABILITY_AVAILABLE, "O3: availability mode not AVAILABLE");

        // O4. An AVAILABLE note must have current_deal_commitment == 0.
        assert(note.current_deal_commitment == 0, "O4: current_deal non-zero");

        // O5. Mint successor OCCUPIED note bound to this deal.
        let occupied_epoch = occupied_successor_epoch(availability_epoch_snapshot);
        let successor = AvailabilityNote::new(
            cell_commitment,
            occupied_epoch,
            AVAILABILITY_OCCUPIED,
            deal_terms_commitment,
            caller,
        );
        self.storage.availability_notes
            .at(caller)
            .insert(successor)
            .deliver(MessageDelivery::onchain_constrained());

        // O6/O7. Prepare the one-shot partial-open handle and emit its
        // dedicated nullifier. Pushing the same nullifier twice in one tx
        // reverts at the protocol level (duplicate-nullifier), so calling
        // occupy_for_open twice with the same (deal, cell, epoch) is blocked.
        // O8 (no persisted handle past tx boundary) is satisfied by
        // construction: the handle is only returned as call-argument data.
        let partial_open_nullifier = compute_partial_open_nullifier(
            deal_terms_commitment,
            cell_commitment,
            occupied_epoch,
        );
        self.context.push_nullifier_unsafe(partial_open_nullifier);

        PartialOpenHandle {
            deal_terms_commitment,
            cell_commitment,
            occupied_epoch,
        }
    }

    // -----------------------------------------------------------------------
    // release_after_terminal_receipt - B4f release bridge (AZTEC_SPEC 16.12)
    //
    // Operator call-path that transitions an OCCUPIED cell back to AVAILABLE.
    // Precondition: the channel has already minted an AvailabilityReleaseTicket
    // owned by operator = msg_sender (see ManufacturingChannel.terminal_release,
    // R6). The ticket fields are forwarded here in plain form; the registry
    // recomputes the Poseidon2 ticket commitment and nests a private call
    // into the channel's spend_release_ticket so provenance is preserved:
    // only the originating channel can nullify its own release tickets
    // (channel enforces S1/S3/S4; registry enforces O10..O15).
    //
    // The ticket is duplicated across contracts as plain fields rather than
    // as a cross-contract note type -- matching the PartialOpenHandle pattern
    // used for the partial-open path. Keeping the struct local to the
    // channel avoids leaking the note layout into the registry's ABI.
    // -----------------------------------------------------------------------
    #[external("private")]
    fn release_after_terminal_receipt(
        deal_terms_commitment: Field,
        cell_commitment: Field,
        occupied_epoch: Field,
        ticket_randomness: Field,
        channel_address: AztecAddress,
    ) {
        let operator = self.msg_sender();

        // O10. Nested private call into the minting channel's
        //      spend_release_ticket. Channel recomputes the ticket commitment
        //      off the popped note and asserts match (S3); if the ticket was
        //      never minted, already spent, or the fields drift, the nested
        //      call reverts and the whole tx fails. The channel also enforces
        //      S1 (the immediate caller is its pinned registry), so operator
        //      cannot redirect this call to an imposter channel.
        let ticket_commitment = poseidon2_hash([
            deal_terms_commitment,
            cell_commitment,
            occupied_epoch,
            ticket_randomness,
            operator.to_field(),
        ]);
        self.call(
            ManufacturingChannel::at(channel_address)
                .spend_release_ticket(operator, ticket_commitment),
        );

        // O11. Pop the OCCUPIED AvailabilityNote for this cell. Same
        //      PropertySelector pattern as occupy_for_open -- packed index 0
        //      targets cell_commitment.
        let mut options = NoteGetterOptions::new();
        options = options.select(
            PropertySelector { index: 0, offset: 0, length: 32 },
            Comparator.EQ,
            cell_commitment,
        );
        let notes = self.storage.availability_notes
            .at(operator)
            .pop_notes(options.set_limit(1));
        assert(notes.len() >= 1, "O11: no availability note for cell");
        let note = notes.get(0);

        // O12. Mode must be OCCUPIED.
        assert(note.mode == AVAILABILITY_OCCUPIED, "O12: availability mode not OCCUPIED");

        // O13. Epoch equality -- the ticket must match the currently OCCUPIED
        //      note; a stale ticket is rejected.
        assert(note.availability_epoch == occupied_epoch, "O13: occupied_epoch mismatch");

        // O14. Deal-terms binding -- the OCCUPIED note's deal must match the
        //      ticket's deal (cell cannot be released on behalf of a deal
        //      other than the one that OCCUPIED it).
        assert(
            note.current_deal_commitment == deal_terms_commitment,
            "O14: current_deal_commitment mismatch",
        );

        // O15. Mint AVAILABLE successor at occupied_epoch + 1.
        let available_epoch = available_successor_epoch(occupied_epoch);
        let successor = AvailabilityNote::new(
            cell_commitment,
            available_epoch,
            AVAILABILITY_AVAILABLE,
            0,
            operator,
        );
        self.storage.availability_notes
            .at(operator)
            .insert(successor)
            .deliver(MessageDelivery::onchain_constrained());
    }

    // -----------------------------------------------------------------------
    // View functions
    //
    // R2 keeps the same aggregate views as R1 -- `get_device_count`,
    // `get_registry_root`, `get_admission_authority_key_hash`,
    // `get_device_reg_vk_hash`. The
    // R1 per-device-keyed plaintext lookups (`get_ta_measurement`,
    // `get_device_id`, `is_registered`, `get_device_leaf`) stay removed,
    // and the underlying plaintext maps have been retired entirely.
    //
    // `device_leaf[i]` storage is retained but exposed only via direct
    // public-storage slot reads (no contract method); the local witness
    // indexer (`aztec/scripts/registry_indexer.ts`) consumes it that way.
    // The leaves are Poseidon2 hashes -- not plaintext -- so this does
    // not restore the R1 leak.
    // -----------------------------------------------------------------------

    #[view]
    #[external("public")]
    fn get_device_count() -> Field {
        self.storage.device_count.read()
    }

    #[view]
    #[external("public")]
    fn get_registry_root() -> Field {
        self.storage.registry_root.read()
    }

    #[view]
    #[external("public")]
    fn get_admission_authority_key_hash() -> Field {
        self.storage.admission_authority_key_hash.read()
    }

    #[view]
    #[external("public")]
    fn get_device_reg_vk_hash() -> Field {
        self.storage.device_reg_vk_hash.read()
    }

    #[view]
    #[external("public")]
    fn get_hardware_profile_id() -> Field {
        self.storage.hardware_profile_id.read()
    }

    #[view]
    #[external("public")]
    fn get_firmware_profile_id() -> Field {
        self.storage.firmware_profile_id.read()
    }

    #[view]
    #[external("public")]
    fn get_attestation_profile_id() -> Field {
        self.storage.attestation_profile_id.read()
    }

    #[view]
    #[external("public")]
    fn get_verification_policy_id() -> Field {
        self.storage.verification_policy_id.read()
    }

    #[view]
    #[external("public")]
    fn get_registration_authority_id() -> Field {
        self.storage.registration_authority_id.read()
    }

    #[view]
    #[external("public")]
    fn get_admission_profile_commitment() -> Field {
        self.storage.admission_profile_commitment.read()
    }
}
