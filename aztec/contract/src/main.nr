// ManufacturingChannel - State channel for trust-minimized manufacturing settlement
//                        (Privacy-v3 / contract revision 3 surface; see
//                         aztec/docs/privacy_refactor_v3.md).
//
// State channel lifecycle:
//   1. DEPLOY:           Deploy contract with minimal public commitments only
//   2. INIT_AND_DEPOSIT: Client merges deal-terms init + escrow deposit in one
//                        private call; mints DealTermsNotes, SettlementTickets,
//                        and bilateral SettlementRoutingNotes; emits per-instance
//                        MFG_INIT_DOMAIN nullifier (one-shot guard).
//   3. OPEN:             BatchCall([occupy_for_open, accept_and_open_channel])
//                        (B9 canonical heavy open). Cell-side; gated by
//                        CELL_ROLE SettlementRoutingNote.
//   4. CLOSE:            Submit final proof + consume settlement ticket
//   5. ZERO_WORK_CLOSE:  Close an opened receipt0-only channel with zero
//                        completed work + consume settlement ticket.
//   6. DISPUTE:          Submit proof of last co-signed receipt + consume settlement ticket
//   7. FINALIZE:         After challenge window expires, cell or client (only)
//                        calls finalize. Bilateral; routing data sourced from
//                        SettlementRoutingNote owned by the caller.
//   8. RELEASE:          terminal_release + release_after_terminal_receipt
//                        (B4f OCCUPIED -> AVAILABLE)
//
// Off-chain: receipts exchanged at manufacturing speed (Jetson signs, client co-signs)
// On-chain:  proofs only at canonical open / settlement / dispute / terminal release
//
// Authorization model:
//   - init_and_deposit:         client-authorized (msg_sender is the client)
//   - accept_and_open_channel:  proof-authorized (B9 heavy-open via VK leaf 1 +
//                               partial-open handle) AND CELL_ROLE routing note
//   - close_channel:            ticket-authorized + deal-note-authorized
//   - zero_work_close:          ticket-authorized + deal-note-authorized
//   - dispute:                  ticket-authorized + deal-note-authorized
//   - terminal_release:         proof-authorized (B4f terminal-class via VK leaf 2)
//   - finalize:                 bilateral (cell or client only) via SettlementRoutingNote
//   - cancel/refund_unopened_deal: client-authorized via CLIENT_ROLE routing note
//
// Challenge window:
//   After close, a dispute can be filed within challenge_window blocks.
//   After the window expires, finalize() locks the state permanently.
//
// Settlement:
//   Proportional to proven sequence: (settled_sequence / max_transitions) * escrow_amount.
//   escrow_amount and max_transitions live in the SettlementRoutingNote private
//   to each party.
//
// Privacy (v3 + transcript-v4):
//   Public storage is limited to protocol-global / timing-global / proof-global
//   fields: vk_merkle_root, registry_root, registry_address, deal_terms_commitment,
//   challenge_window, acceptance_deadline_block, plus dynamic lifecycle fields
//   (status, latest_receipt_hash, final_receipt_hash, settled_sequence,
//   close_block) and per-session P0b key commitments.
//
//   cell_address, client_address, escrow_amount, max_transitions, token_address
//   are PRIVATE (held in SettlementRoutingNote owned by each party). The v3
//   PublicImmutable token_address pin is retired: deal_terms_commitment_v5
//   binds token_address into the public commitment, so D4 enforcement folds
//   into the v5 D1 commitment recompute (wrong token => mismatch).

use aztec::macros::aztec;

#[aztec]
pub contract ManufacturingChannel {

    // -----------------------------------------------------------------------
    // Constants
    // -----------------------------------------------------------------------

    global MERKLE_TREE_DEPTH: u32 = 4;   // Supports up to 16 VKs (2^4)
    global VK_LEAF_SETTLEMENT: Field = 0;
    global VK_LEAF_ACCEPT_AND_OPEN: Field = 1;
    global VK_LEAF_TERMINAL_RELEASE: Field = 2;

    // Channel status. UNINITIALIZED = 0 is the pre-open sentinel checked by
    // accept_and_open_channel (A1). accept_and_open_channel is now the only
    // route from UNINITIALIZED -> OPEN (CP-7: legacy update_state removed);
    // close_channel / zero_work_close establish CLOSE_PENDING; dispute is a
    // counterparty-only higher-receipt transition during that provisional
    // close window; finalize is the terminal payout transition.
    global STATUS_UNINITIALIZED: Field = 0;
    global STATUS_OPEN: Field = 1;
    global STATUS_CLOSE_PENDING: Field = 2;
    global STATUS_DISPUTED: Field = 3;
    global STATUS_FINALIZED: Field = 4;

    // Domain separator for the partial-open nullifier. MUST match
    // DeviceRegistry::MFG_PARTIAL_OPEN_DOMAIN and the TS
    // MFG_PARTIAL_OPEN_DOMAIN constant in scripts/lib/utils.ts.
    global MFG_PARTIAL_OPEN_DOMAIN: Field = 0x4d46475f504f5f5631;

    // Privacy-v3 / Q11: domain separator for the per-instance one-shot init
    // nullifier emitted by `init_and_deposit`. ASCII "MFG_INIT_V1". The
    // nullifier preimage is (MFG_INIT_DOMAIN, this_address, deal_terms_commitment)
    // -- the per-instance discriminator (this_address) is critical because the
    // dominant test fixture deploys multiple channels sharing one
    // deal_terms_commitment. See aztec/docs/privacy_refactor_v3.md section 6.2.
    global MFG_INIT_DOMAIN: Field = 0x4d46475f494e49545f5631;

    // Privacy-v3: SettlementRoutingNote.owner_role values. CELL_ROLE notes
    // route cell payments at finalize and authorize cell-side accept; CLIENT_ROLE
    // notes route client refunds at finalize and authorize client-side
    // cancel/refund. See aztec/docs/privacy_refactor_v3.md section 5.
    global CELL_ROLE: Field = 1;
    global CLIENT_ROLE: Field = 2;

    // Domain separator for the terminal-release mint nullifier (ASCII "MFG_TM_V1"
    // -- "manufacturing terminal-mint v1"). Emitted inside terminal_release so
    // a second call on the same (deal_terms_commitment, cell_commitment,
    // occupied_epoch) tuple is rejected at the protocol layer with a
    // duplicate-nullifier error. This tuple is a per-channel invariant (the
    // channel pins a single deal, the deal pins a single cell_commitment, and
    // the occupied_epoch is derived from the deal's availability_epoch_snapshot),
    // so the nullifier reduces the release-ticket multiplicity to exactly one
    // in-flight ticket per channel and prevents the "wrong ticket popped first"
    // hazard in spend_release_ticket. Must match the TS constant
    // MFG_TERMINAL_MINT_DOMAIN in scripts/lib/utils.ts.
    global MFG_TERMINAL_MINT_DOMAIN: Field = 0x4d46475f544d5f5631;

    // -----------------------------------------------------------------------
    // Imports
    // -----------------------------------------------------------------------

    use aztec::{
        context::NullifierExistenceRequest,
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
        state_vars::{Owned, PrivateSet, PublicImmutable, PublicMutable},
        utils::comparison::Comparator,
    };
    use aztec::protocol::hash::poseidon2_hash;
    use bb_proof_verification::{UltraHonkVerificationKey, UltraHonkZKProof, verify_honk_proof};
    // Privacy-v3: standard aztec-nr Token contract.
    //
    // Privacy model: the channel holds escrow as a private UintNote owned by
    // self.address (the channel's own AztecAddress) under Token's
    // `balances.at(channel_addr)` storage slot. Tokens flow privately end to
    // end:
    //   - init_and_deposit: Token.transfer_in_private(client, self.address, amount, 0)
    //                       moves the client's private UintNote balance to a
    //                       channel-owned UintNote balance. Aztec contracts
    //                       have npk_m public keys, so contract-owned
    //                       UintNotes can be nullified by the contract's own
    //                       private functions later. The crowdfunding_contract
    //                       example uses the same pattern at
    //                       noir-contracts/contracts/app/crowdfunding_contract/src/main.nr.
    //   - finalize:         Token.transfer(cell_addr, cell_payment) and
    //                       Token.transfer(client_addr, client_refund) called
    //                       from the channel's own private context. cell_addr
    //                       and client_addr are derived from the caller's
    //                       SettlementRoutingNote (caller + counterparty_address
    //                       branched on owner_role). Token's `transfer` reads
    //                       msg_sender as `from`; here msg_sender == self.address,
    //                       so the channel's own UintNote balance is the source.
    //                       Recipients land in their respective private balances.
    //                       No `transfer_in_public` anywhere.
    use token::Token;

    // -----------------------------------------------------------------------
    // Note: DealTermsNote - private deal configuration for each party
    // -----------------------------------------------------------------------

    // Note: with the v3 transcript, DealTermsNote carries only the fields the
    // contract reads on-chain plus the device/cell/epoch binding needed by the
    // later heavy-open circuit. rules_cid, escrow_amount, and max_transitions
    // remain bound to the deal via deal_terms_commitment (public immutable) and
    // are held by both parties from the opening package - storing them on-note
    // as well would exceed the Aztec-nr 8-field packed-note limit.
    #[derive(Eq, Serialize, Deserialize, Packable)]
    #[note]
    pub struct DealTermsNote {
        deal_id: Field,
        admission_profile_commitment: Field,
        device_binding_commitment: Field,
        cell_commitment: Field,
        availability_epoch_snapshot: Field,
        opening_authorization_hash: Field,
        randomness: Field,
        owner: AztecAddress,
    }

    // -----------------------------------------------------------------------
    // Privacy-v3 escrow bookkeeping: bilateral private routing notes; no
    // address / amount / cap fields in public storage.
    // -----------------------------------------------------------------------
    //
    // The Stage 1 EscrowNote type was retired in CP-D3 Stage 2; the Stage 2
    // PublicImmutable address / economic pins (cell_address, client_address,
    // escrow_amount_pub, max_transitions_pub) were retired here in
    // Privacy-v3. See aztec/docs/privacy_refactor_v3.md.
    //
    // Reasoning chain:
    //
    //   1. The actual privacy-load-bearing token movement happens via the
    //      UintNote balance at Token.balances.at(channel_address) -- that
    //      balance IS contract-owned and discoverable thanks to Token's
    //      use of complete_from_private's public-tag log mechanism (see
    //      noir-projects/aztec-nr/uint-note/src/uint_note.nr line 234:
    //      emit_private_log_unsafe with a tag derived from the partial
    //      note's commitment). Token.transfer at finalize time pops from
    //      this balance via the standard PXE note-tag discovery path.
    //
    //   2. Stage 2 kept finalize *permissionless* and therefore needed
    //      the routing data (escrow_amount, max_transitions, cell_address,
    //      client_address, token_address) reachable from public storage so
    //      any third-party caller could compute the split. Privacy-v3 drops
    //      that property -- finalize is bilateral (cell or client only) --
    //      because routing now lives in a SettlementRoutingNote owned by
    //      one of the two parties. Liveness-when-both-vanish is moved to
    //      a different layer (sponsored fees) and is not a contract feature.
    //
    //   3. With routing data in private notes, the public storage surface
    //      shrinks to fields that are genuinely protocol-global, timing-
    //      global, or proof-global: vk_merkle_root, registry_root,
    //      registry_address, deal_terms_commitment, challenge_window,
    //      acceptance_deadline_block, plus the dynamic lifecycle fields
    //      status / latest_receipt_hash / final_receipt_hash /
    //      settled_sequence / close_block. The escrow_deposited /
    //      tickets_issued one-shot flags collapse into the per-instance
    //      MFG_INIT_DOMAIN nullifier emitted by `init_and_deposit`.
    //
    //   4. transcript-v4 (this revision) adds token_address to the deal
    //      terms commitment and moves it onto SettlementRoutingNote. The
    //      v3 PublicImmutable token pin is gone; D4 (token-denomination
    //      enforcement) collapses into the v4 D1 commitment recompute --
    //      a wrong token_address arg drives the recompute away from the
    //      channel's pinned commitment and aborts before any token movement.
    //
    // Storage shape (in the Storage struct below):
    //   acceptance_deadline_block   PublicImmutable<Field>          -- kept (low-entropy timing)
    //   settlement_routing          Owned<PrivateSet<SettlementRoutingNote>>
    //
    // Removed in Privacy-v3:
    //   tickets_issued, escrow_deposited (replaced by init nullifier),
    //   cell_address, client_address (private via routing note),
    //   escrow_amount_pub, max_transitions_pub (private via routing note).
    //
    // Removed in transcript-v4:
    //   token_address (private via routing note + commitment-bound).
    //
    // No EscrowNote type is defined or referenced in the contract any more.

    // -----------------------------------------------------------------------
    // Note: SessionKeyNote - private session-key binding for B4f terminal release
    // -----------------------------------------------------------------------
    //
    // Minted by accept_and_open_channel (post A12) for the caller. Holds the
    // C13-derived session_receipt_key_hash so terminal_release can later
    // assert that the unilateral CMD_CLOSE_JOB receipt was signed by the
    // same TA key the client attested to at open time. Kept OFF public
    // state per AZTEC_SPEC section 16.12: publishing session_receipt_key_hash
    // per channel would upgrade known counterparty-side linkability
    // (sections 16.9 / 16.12) into chain-observable cross-deal correlation.
    #[derive(Eq, Serialize, Deserialize, Packable)]
    #[note]
    pub struct SessionKeyNote {
        deal_id: Field,
        session_receipt_key_hash: Field,
        randomness: Field,
        owner: AztecAddress,
    }

    impl SessionKeyNote {
        pub fn new(
            deal_id: Field,
            session_receipt_key_hash: Field,
            owner: AztecAddress,
        ) -> Self {
            // Safety: randomness preserves note privacy. The issuer already knows
            // the note pre-image, so this does not create a new trust assumption.
            let randomness = unsafe { random() };
            SessionKeyNote { deal_id, session_receipt_key_hash, randomness, owner }
        }
    }

    // -----------------------------------------------------------------------
    // Note: AvailabilityReleaseTicket - private ticket bridging terminal_release
    //       on the channel to release_after_terminal_receipt on DeviceRegistry.
    // -----------------------------------------------------------------------
    //
    // Minted by ManufacturingChannel.terminal_release (R6) addressed to
    // `owner = operator`. Registry's release_after_terminal_receipt nests
    // back into ManufacturingChannel.spend_release_ticket(operator,
    // ticket_commitment) to nullify the ticket, proving provenance: only
    // the channel that minted the ticket can consume it. The ticket's
    // (deal_terms_commitment, cell_commitment, occupied_epoch) tuple is
    // cross-checked in registry against the OCCUPIED AvailabilityNote it
    // is about to release.
    #[derive(Eq, Serialize, Deserialize, Packable)]
    #[note]
    pub struct AvailabilityReleaseTicket {
        deal_terms_commitment: Field,
        cell_commitment: Field,
        occupied_epoch: Field,
        randomness: Field,
        owner: AztecAddress,
    }

    impl AvailabilityReleaseTicket {
        pub fn new(
            deal_terms_commitment: Field,
            cell_commitment: Field,
            occupied_epoch: Field,
            randomness: Field,
            owner: AztecAddress,
        ) -> Self {
            // Randomness is supplied by the caller (operator) rather than drawn
            // inside the contract so both same-tx (BatchCall) and two-tx release
            // flows can reconstruct the ticket commitment without waiting for
            // PXE to sync a contract-generated random field. The issuer already
            // knows the note pre-image, so pushing the draw outside the contract
            // does not create a new trust assumption; the caller is responsible
            // for picking a fresh, non-zero value per mint. terminal_release
            // additionally asserts `randomness != 0` so a silent zero default
            // cannot make two distinct release tickets collide to the same
            // commitment.
            AvailabilityReleaseTicket {
                deal_terms_commitment,
                cell_commitment,
                occupied_epoch,
                randomness,
                owner,
            }
        }
    }

    impl DealTermsNote {
        pub fn new(
            deal_id: Field,
            admission_profile_commitment: Field,
            device_binding_commitment: Field,
            cell_commitment: Field,
            availability_epoch_snapshot: Field,
            opening_authorization_hash: Field,
            owner: AztecAddress,
        ) -> Self {
            // Safety: randomness preserves note privacy. The issuer already knows
            // the note pre-image, so this does not create a new trust assumption.
            let randomness = unsafe { random() };
            DealTermsNote {
                deal_id,
                admission_profile_commitment,
                device_binding_commitment,
                cell_commitment,
                availability_epoch_snapshot,
                opening_authorization_hash,
                randomness,
                owner,
            }
        }
    }

    // -----------------------------------------------------------------------
    // Note: SettlementRoutingNote - bilateral private mirror of the routing
    //                                data finalize / cancel / refund need.
    //                                Privacy-v3 (aztec/docs/privacy_refactor_v3.md
    //                                section 5).
    //
    // Minted twice by `init_and_deposit` -- one to cell (owner_role=CELL_ROLE)
    // and one to client (owner_role=CLIENT_ROLE) -- and read at every
    // settlement / cancel / refund site so the contract no longer needs the
    // cell_address / client_address / escrow_amount_pub / max_transitions_pub
    // PublicImmutables. The two notes carry counterparty_address (instead of
    // a named pair) to keep the packed-note width inside the 8-field ceiling.
    //
        // transcript-v5 delta: token_address is carried per-note (and bound
        // into deal_terms_commitment_v5) so finalize / cancel / refund recover
    // the token denomination from private data instead of a public pin. The
    // note packs to 8 fields, exactly hitting the framework ceiling -- any
    // future addition that would push past 8 needs a second note type.
    //
    // Same-address fixtures (cell == client): both notes land in the same
    // owner bucket. Role-sensitive read sites MUST disambiguate with a
    // PropertySelector on owner_role; see section 5.2 of the design doc.
    // -----------------------------------------------------------------------
    #[derive(Eq, Serialize, Deserialize, Packable)]
    #[note]
    pub struct SettlementRoutingNote {
        deal_terms_commitment: Field,
        counterparty_address: AztecAddress,
        escrow_amount: Field,
        max_transitions: Field,
        owner_role: Field,                  // CELL_ROLE or CLIENT_ROLE
        token_address: AztecAddress,        // transcript-v4: private token routing
        randomness: Field,
        owner: AztecAddress,
    }

    impl SettlementRoutingNote {
        pub fn new(
            deal_terms_commitment: Field,
            counterparty_address: AztecAddress,
            escrow_amount: Field,
            max_transitions: Field,
            owner_role: Field,
            token_address: AztecAddress,
            owner: AztecAddress,
        ) -> Self {
            // Safety: randomness preserves note privacy. The issuer already knows
            // the note pre-image, so this does not create a new trust assumption.
            let randomness = unsafe { random() };
            SettlementRoutingNote {
                deal_terms_commitment,
                counterparty_address,
                escrow_amount,
                max_transitions,
                owner_role,
                token_address,
                randomness,
                owner,
            }
        }
    }

    // -----------------------------------------------------------------------
    // Note: SettlementTicket - private authorization for close/dispute
    // -----------------------------------------------------------------------

    #[derive(Eq, Serialize, Deserialize, Packable)]
    #[note]
    pub struct SettlementTicket {
        deal_id: Field,
        randomness: Field,
        owner: AztecAddress,
    }

    impl SettlementTicket {
        pub fn new(deal_id: Field, owner: AztecAddress) -> Self {
            // Safety: randomness preserves note privacy. A malicious issuer could use
            // non-random values to reduce privacy, but the issuer already knows the
            // note pre-image, so the recipient already trusts them.
            let randomness = unsafe { random() };
            SettlementTicket { deal_id, randomness, owner }
        }
    }

    // -----------------------------------------------------------------------
    // Storage
    // -----------------------------------------------------------------------

    #[storage]
    struct Storage<Context> {
        // Public deal commitments (immutable after deploy)
        vk_merkle_root: PublicImmutable<Field, Context>,
        registry_root: PublicImmutable<Field, Context>,
        deal_terms_commitment: PublicImmutable<Field, Context>,

        // B9: address of the DeviceRegistry instance whose partial-open
        // nullifier must be present before accept_and_open_channel commits.
        // Pinned at deploy time so a malicious caller cannot point at a
        // forged registry to bypass A11.
        registry_address: PublicImmutable<AztecAddress, Context>,
        chain_context: PublicImmutable<Field, Context>,

        // Challenge window
        challenge_window: PublicImmutable<Field, Context>,
        close_block: PublicMutable<Field, Context>,

        // Channel state (mutable)
        status: PublicMutable<Field, Context>,
        latest_receipt_hash: PublicMutable<Field, Context>,
        client_authorization_key_commitment: PublicMutable<Field, Context>,
        session_receipt_key_commitment: PublicMutable<Field, Context>,

        // Settlement result
        final_receipt_hash: PublicMutable<Field, Context>,
        settled_sequence: PublicMutable<Field, Context>,

        // Private deal configuration
        deal_terms: Owned<PrivateSet<DealTermsNote, Context>, Context>,

        // Private authorization - unified settlement tickets
        settlement_tickets: Owned<PrivateSet<SettlementTicket, Context>, Context>,

        // Privacy-v3: per-party routing notes minted by `init_and_deposit`.
        // Owners: cell + client. Each note carries the counterparty's address
        // plus escrow_amount + max_transitions so finalize can compute the
        // split and pay both sides without any public storage of those
        // fields. Same-address fixtures (cell == client) put both notes in
        // the same owner bucket; role-sensitive read sites must filter on
        // owner_role via PropertySelector. See section 5.2 of
        // aztec/docs/privacy_refactor_v3.md.
        settlement_routing: Owned<PrivateSet<SettlementRoutingNote, Context>, Context>,

        // B4f: private session-key binding minted at accept_and_open.
        // Owner = caller of accept_and_open_channel (cell / operator).
        session_key: Owned<PrivateSet<SessionKeyNote, Context>, Context>,

        // B4f: private release tickets minted by terminal_release, consumed
        // by DeviceRegistry.release_after_terminal_receipt via nested call
        // into spend_release_ticket. Owner = operator.
        release_tickets: Owned<PrivateSet<AvailabilityReleaseTicket, Context>, Context>,

        // -- Privacy-v3 (escrow): kept-public timing pin.
        //
        // acceptance_deadline_block -- block_number_at_deploy +
        //                             acceptance_window. A16 / D5 / C3 / F5
        //                             gate against this. Low-entropy temporal
        //                             value (observers learn it from status
        //                             transitions anyway), kept public.
        //
        // transcript-v5: the v3 PublicImmutable token_address pin is gone.
        // token_address is bound into deal_terms_commitment_v5 and lives in
        // SettlementRoutingNote per party; D4 enforcement folds into the v5
        // D1 commitment recompute inside init_and_deposit. finalize / cancel /
        // refund recover the token contract from the caller's routing note.
        acceptance_deadline_block: PublicImmutable<Field, Context>,
    }

    // -----------------------------------------------------------------------
    // PartialOpenHandle - call-argument data returned by
    // DeviceRegistry.occupy_for_open(...) and consumed here in the same
    // transaction. Field layout MUST match the registry's definition at
    // registry_contract/src/main.nr PartialOpenHandle.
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

    /// Terminal-release mint nullifier: Poseidon2 over the MFG_TM_V1 domain +
    /// the (deal_terms_commitment, cell_commitment, occupied_epoch) tuple that
    /// the channel's terminal_release call would mint against. Emitted at
    /// mint-time so two terminal_release calls for the same (deal, cell, epoch)
    /// -- either in the same tx or across txs -- collide at the nullifier tree
    /// and the second one reverts with the protocol-level duplicate-nullifier
    /// error class. The channel's (deal_terms_commitment, cell_commitment,
    /// occupied_epoch) tuple is a per-channel invariant, so this reduces the
    /// in-flight release ticket multiplicity to exactly one per channel and
    /// makes spend_release_ticket's unfiltered pop_notes deterministic.
    #[contract_library_method]
    fn compute_terminal_mint_nullifier(
        deal_terms_commitment: Field,
        cell_commitment: Field,
        occupied_epoch: Field,
    ) -> Field {
        poseidon2_hash([
            MFG_TERMINAL_MINT_DOMAIN,
            deal_terms_commitment,
            cell_commitment,
            occupied_epoch,
        ])
    }

    // -----------------------------------------------------------------------
    // VK Merkle whitelist helpers (ported from colabProtocol)
    // -----------------------------------------------------------------------

    /// Compute Merkle root from leaf, index, and sibling path.
    /// Index encoding: LSB-first bit ordering (bit 0 = 1 means leaf is RIGHT child at level 0).
    #[contract_library_method]
    fn compute_merkle_root(
        leaf: Field,
        index: Field,
        path: [Field; MERKLE_TREE_DEPTH],
    ) -> Field {
        let index_bits: [bool; MERKLE_TREE_DEPTH] = index.to_be_bits();
        let mut current = leaf;
        for i in 0..MERKLE_TREE_DEPTH {
            let sibling = path[i];
            // LSB first: access bits in reverse order
            let bit = index_bits[MERKLE_TREE_DEPTH - 1 - i];
            if !bit {
                current = poseidon2_hash([current, sibling]);
            } else {
                current = poseidon2_hash([sibling, current]);
            }
        }
        current
    }

    #[contract_library_method]
    fn compute_deal_terms_commitment(
        deal_id: Field,
        rules_cid: Field,
        escrow_amount: Field,
        max_transitions: Field,
        registry_root: Field,
        admission_profile_commitment: Field,
        device_binding_commitment: Field,
        cell_commitment: Field,
        availability_epoch_snapshot: Field,
        opening_authorization_hash: Field,
        cell_address: AztecAddress,
        client_address: AztecAddress,
        token_address: AztecAddress,
    ) -> Field {
        // deal_terms_commitment_v5: 13-field Poseidon2 absorption. Field
        // ordering is load-bearing -- identical in Noir, scripts/lib/utils.ts,
        // and tests.
        poseidon2_hash([
            deal_id,
            rules_cid,
            escrow_amount,
            max_transitions,
            registry_root,
            admission_profile_commitment,
            device_binding_commitment,
            cell_commitment,
            availability_epoch_snapshot,
            opening_authorization_hash,
            cell_address.to_field(),
            client_address.to_field(),
            token_address.to_field(),
        ])
    }

    // -----------------------------------------------------------------------
    // Constructor (deploy = open channel)
    // -----------------------------------------------------------------------

    #[initializer]
    #[external("public")]
    fn constructor(
        vk_merkle_root: Field,
        challenge_window: Field,
        registry_root: Field,
        deal_terms_commitment: Field,
        registry_address: AztecAddress,
        chain_context: Field,
        // Privacy-v3 / transcript-v4: paper-PoC channel-side escrow surface.
        // acceptance_window is the delta-blocks from deploy; deadline is
        // computed here so callers don't have to know the deploy block.
        // cell_address / client_address / escrow_amount / max_transitions /
        // token_address are NOT constructor args -- they flow through
        // `init_and_deposit` and land in the bilateral SettlementRoutingNote
        // (see aztec/docs/privacy_refactor_v3.md sections 5 + 6.1; transcript-v5
        // additionally privatizes token_address by binding it into
        // deal_terms_commitment_v5).
        acceptance_window: Field,
    ) {
        self.storage.vk_merkle_root.initialize(vk_merkle_root);
        self.storage.challenge_window.initialize(challenge_window);
        self.storage.registry_root.initialize(registry_root);
        self.storage.deal_terms_commitment.initialize(deal_terms_commitment);
        self.storage.registry_address.initialize(registry_address);
        assert(chain_context != 0, "chain_context cannot be zero");
        self.storage.chain_context.initialize(chain_context);
        self.storage.close_block.write(0);
        // Pre-open sentinel: accept_and_open_channel (A1) requires
        // UNINITIALIZED. CP-7 removed the legacy update_state(...) path, so
        // accept_and_open_channel is now the only transition out of
        // UNINITIALIZED.
        self.storage.status.write(STATUS_UNINITIALIZED);
        self.storage.latest_receipt_hash.write(0);
        self.storage.client_authorization_key_commitment.write(0);
        self.storage.session_receipt_key_commitment.write(0);
        self.storage.final_receipt_hash.write(0);
        self.storage.settled_sequence.write(0);

        // Privacy-v3 / transcript-v4 escrow surface init: only
        // acceptance_deadline_block remains in public storage. token_address
        // is bound by deal_terms_commitment and lives in SettlementRoutingNote.
        // acceptance_deadline_block = block_number_at_deploy + acceptance_window.
        // CP-D3 section 10 Q2 RESOLVED: clock starts at deploy, not at deposit,
        // to match challenge_window's semantics and to avoid letting the client
        // stretch the deadline by deferring init_and_deposit.
        let deploy_block = self.context.block_number() as Field;
        self.storage.acceptance_deadline_block.initialize(deploy_block + acceptance_window);
    }

    // -----------------------------------------------------------------------
    // init_and_deposit -- Privacy-v3 / Q11 merged client-side initialization +
    //                     escrow deposit (one private function call).
    //
    // Single tx, client-driven. In one call:
    //   1. Auth: caller == client (msg_sender IS the client; no separate
    //      cell-arg-versus-msg_sender split since Q11).
    //   2. D1: recompute deal_terms_commitment from full plaintext (v4
    //      includes token_address); assert == self.storage.deal_terms_commitment.
    //      This single recompute now also enforces D4 (token-denomination):
    //      a wrong token_address arg drives the recompute away from the pin.
    //   3. D5: deadline gate (in public half).
    //   4. Mint 6 notes:
    //        DealTermsNote.at(cell) + DealTermsNote.at(client)
    //        SettlementRoutingNote.at(cell)  with owner_role=CELL_ROLE
    //        SettlementRoutingNote.at(client) with owner_role=CLIENT_ROLE
    //        SettlementTicket.at(cell) + SettlementTicket.at(client)
    //   5. Token.transfer_in_private(client, channel, escrow_amount, 0).
    //
    // D2 one-shot enforcement is the per-instance MFG_INIT_DOMAIN nullifier
    // emitted from this function. The nullifier preimage is
    //
    //     poseidon2_hash([MFG_INIT_DOMAIN, this_address, deal_terms_commitment])
    //
    // The this_address discriminator is critical: the dominant test fixture
    // deploys multiple channels sharing one deal_terms_commitment. Without
    // the per-instance term, the nullifier-tree would collide on the second
    // channel's first init. See Privacy-v3 doc section 6.2.
    //
    // Note-existence (the SettlementRoutingNote landing in the cell's bucket)
    // replaces the public escrow_deposited flag: if Token.transfer_in_private
    // reverted (insufficient client balance, wrong token denomination, etc.),
    // the tx rolls back atomically and no routing note ever lands. Therefore
    // accept_and_open_channel reading SettlementRoutingNote.at(cell) is a
    // structurally equivalent proof that the deposit landed.
    //
    // Labels (D = "deposit"):
    //   D1  deal_terms_commitment recompute mismatch (also catches D4 under v4)
    //   D2  duplicate init -- replaced by MFG_INIT_DOMAIN nullifier collision
    //       (protocol-level revert). No labelled assert in this function.
    //   D3  msg_sender != client (caller-keyed auth)
    //   D4  removed under transcript-v4 -- folded into D1. The v4 commitment
    //       binds token_address, so the D1 recompute fails first whenever the
    //       caller passes a token address that diverges from the one the
    //       commitment was minted with. No separate D4 assert remains; the
    //       label is preserved here for grep-ability against legacy tests.
    //   D5  block_number > acceptance_deadline_block (in public half)
    // -----------------------------------------------------------------------
    #[external("private")]
    fn init_and_deposit(
        deal_id: Field,
        rules_cid: Field,
        escrow_amount: Field,
        max_transitions: Field,
        admission_profile_commitment: Field,
        device_binding_commitment: Field,
        cell_commitment: Field,
        availability_epoch_snapshot: Field,
        opening_authorization_hash: Field,
        cell: AztecAddress,
        token_address: AztecAddress,
    ) {
        let caller = self.msg_sender();
        let client = caller;

        // Sanity (kept from initialize_deal_terms; Privacy-v3 does not
        // weaken these basic non-zero asserts).
        assert(deal_id != 0, "Deal ID cannot be zero");
        assert(max_transitions != 0, "Max transitions cannot be zero");
        assert(
            (max_transitions as u128) <= 4294967295 as u128,
            "Max transitions exceeds u32",
        );
        assert(admission_profile_commitment != 0, "Admission profile commitment cannot be zero");
        assert(device_binding_commitment != 0, "Device binding commitment cannot be zero");
        assert(opening_authorization_hash != 0, "Opening authorization hash cannot be zero");
        assert(cell != AztecAddress::zero(), "Cell address cannot be zero");
        // transcript-v4: token_address must be non-zero. Without this a
        // caller could supply zero and have the v4 D1 recompute pass against
        // a commitment minted with a zero token, then later have finalize
        // try to transfer through a zero contract address.
        assert(token_address != AztecAddress::zero(), "Token address cannot be zero");

        // D1. Recompute deal_terms_commitment_v5 from full plaintext and
        // assert against the constructor pin. With cell_address /
        // client_address / escrow_amount / max_transitions / token_address
        // all flowing through this function, this single recompute proves
        // the routing economics AND the token denomination match what was
        // bound at deploy time. (D4 from v3 is folded in here.)
        let registry_root = self.storage.registry_root.read();
        let recomputed = compute_deal_terms_commitment(
            deal_id,
            rules_cid,
            escrow_amount,
            max_transitions,
            registry_root,
            admission_profile_commitment,
            device_binding_commitment,
            cell_commitment,
            availability_epoch_snapshot,
            opening_authorization_hash,
            cell,
            client,
            token_address,
        );
        let expected = self.storage.deal_terms_commitment.read();
        assert(recomputed == expected, "D1: deal_terms_commitment mismatch");

        // D2. Per-instance one-shot init nullifier. Collides at the protocol
        // nullifier tree if a second init_and_deposit call lands for this
        // (channel, deal_terms_commitment) pair, atomically across private
        // and public phases. The this_address discriminator is critical
        // because the dominant test fixture deploys multiple channels
        // sharing one deal_terms_commitment.
        let init_nullifier = poseidon2_hash([
            MFG_INIT_DOMAIN,
            self.context.this_address().to_field(),
            expected,
        ]);
        self.context.push_nullifier_unsafe(init_nullifier);

        // D5. Deadline gate (block_number is a public-context concept).
        self.enqueue_self._init_deadline_gate();

        // ----- Mint DealTermsNotes (cell + client). -----
        let cell_terms = DealTermsNote::new(
            deal_id,
            admission_profile_commitment,
            device_binding_commitment,
            cell_commitment,
            availability_epoch_snapshot,
            opening_authorization_hash,
            cell,
        );
        self.storage.deal_terms
            .at(cell)
            .insert(cell_terms)
            .deliver(MessageDelivery::onchain_constrained());

        if client != cell {
            let client_terms = DealTermsNote::new(
                deal_id,
                admission_profile_commitment,
                device_binding_commitment,
                cell_commitment,
                availability_epoch_snapshot,
                opening_authorization_hash,
                client,
            );
            self.storage.deal_terms
                .at(client)
                .insert(client_terms)
                .deliver(MessageDelivery::onchain_constrained());
        }

        // ----- Mint SettlementRoutingNotes (cell + client). -----
        // counterparty_address is the *other* party so finalize can pay both
        // sides. owner_role disambiguates which note is which in the
        // same-address fixture (both notes land in the same owner bucket).
        // transcript-v4: token_address rides on each note so finalize /
        // cancel / refund can recover the token contract from private data.
        let cell_routing = SettlementRoutingNote::new(
            expected,                       // deal_terms_commitment (defensive cross-check)
            client,                         // counterparty_address
            escrow_amount,
            max_transitions,
            CELL_ROLE,
            token_address,
            cell,
        );
        self.storage.settlement_routing
            .at(cell)
            .insert(cell_routing)
            .deliver(MessageDelivery::onchain_constrained());

        let client_routing = SettlementRoutingNote::new(
            expected,                       // deal_terms_commitment
            cell,                           // counterparty_address
            escrow_amount,
            max_transitions,
            CLIENT_ROLE,
            token_address,
            client,
        );
        self.storage.settlement_routing
            .at(client)
            .insert(client_routing)
            .deliver(MessageDelivery::onchain_constrained());

        // ----- Mint SettlementTickets (cell + client). -----
        let cell_ticket = SettlementTicket::new(deal_id, cell);
        self.storage.settlement_tickets
            .at(cell)
            .insert(cell_ticket)
            .deliver(MessageDelivery::onchain_constrained());

        let client_ticket = SettlementTicket::new(deal_id, client);
        self.storage.settlement_tickets
            .at(client)
            .insert(client_ticket)
            .deliver(MessageDelivery::onchain_constrained());

        // ----- Token movement: client's private balance -> channel's private
        // balance via Token.transfer_in_private. Same canonical aztec-nr
        // pattern as the retired deposit_escrow function (mirrors
        // crowdfunding_contract.donate). The channel's UintNote at
        // balances.at(channel) becomes the single source for the
        // finalize-time payouts; on-chain footprint is the standard pair
        // of nullifier + new note hash + ONCHAIN_CONSTRAINED note delivery
        // logs.
        //
        // Authwit semantics: from = caller (== client), msg_sender (Token's
        // POV) = channel. from != msg_sender, so the authwit-private path
        // is taken; the EmbeddedWallet auto-supplies the authwit since the
        // top-level tx signer is also the client.
        let token_amount = escrow_amount as u128;
        self.call(
            Token::at(token_address)
                .transfer_in_private(caller, self.context.this_address(), token_amount, 0),
        );
    }

    #[only_self]
    #[external("public")]
    fn _init_deadline_gate() {
        // D5. Deadline gate (CP-D3 section 5A.4 / Privacy-v3 section 6.2).
        // A late init cannot be accepted (A16 fails) and cannot be cancelled
        // (C3 fails); the only escape would be the post-deadline refund path.
        // Reject up front to avoid the awkward "init-then-immediately-refund"
        // state.
        let deadline = self.storage.acceptance_deadline_block.read();
        assert(
            (self.context.block_number() as u32) <= (deadline as u32),
            "D5: acceptance deadline passed",
        );
    }

    // -----------------------------------------------------------------------
    // accept_and_open_channel - B9 canonical open (AZTEC_SPEC section 16.14.3)
    //
    // Called by the cell (operator) in the same transaction as
    // DeviceRegistry.occupy_for_open(...); the handle returned by that call
    // must be supplied here so A11 can prove same-tx linkage via the
    // registry's partial-open nullifier.
    //
    // Assertions are labelled A0..A12 to match the spec's labelled-revert
    // mechanism (section 16.15 test implementation rules).
    //
    // CP-7 note: accept_and_open_channel is the only transition from
    // UNINITIALIZED -> OPEN. The legacy update_state(...) path has been
    // removed (AZTEC_SPEC section 11 gap 1 closed).
    //
    // Privacy-v3: caller authorization is now "caller has a CELL_ROLE
    // SettlementRoutingNote", which subsumes the prior "caller has a
    // DealTermsNote" check (today's auth is accidentally loose -- both
    // parties hold a DealTermsNote). The CELL_ROLE PropertySelector is
    // load-bearing for the same-address fixture (cell == client) where
    // both routing notes land in one owner bucket. A15 (escrow_deposited)
    // is removed: the routing note's existence proves the deposit landed
    // atomically with init_and_deposit. See sections 5.2 + 6.3 of
    // aztec/docs/privacy_refactor_v3.md.
    // -----------------------------------------------------------------------
    #[external("private")]
    fn accept_and_open_channel(
        verification_key: UltraHonkVerificationKey,
        proof: UltraHonkZKProof,
        public_inputs: [Field; 14],
        vk_merkle_path: [Field; MERKLE_TREE_DEPTH],
        vk_leaf_index: Field,
        handle: PartialOpenHandle,
    ) {
        // A0. Public-input arity. [Field; 14] in the signature makes this
        // compile-enforced; the explicit assert keeps the "A0:" label token
        // in source so section 16.15 N11 tests can grep for it.
        assert(public_inputs.len() == 14, "A0: public_inputs length != 14");

        let caller = self.msg_sender();

        // Privacy-v3 cell-role gate: caller must hold the CELL_ROLE routing
        // note. PropertySelector on owner_role disambiguates the same-address
        // fixture (cell == client) where both notes share an owner bucket.
        // Field index 4 = owner_role in the SettlementRoutingNote packed
        // layout (see section 5.2 of the design doc).
        let mut routing_opts = NoteGetterOptions::new();
        routing_opts = routing_opts.select(
            PropertySelector { index: 4, offset: 0, length: 32 },
            Comparator.EQ,
            CELL_ROLE,
        );
        let routing_notes = self.storage.settlement_routing
            .at(caller)
            .get_notes(routing_opts.set_limit(1));
        assert(routing_notes.len() >= 1, "A15: no CELL_ROLE routing note for caller");
        let routing = routing_notes.get(0).note;
        // Defensive cross-check (section 5.1): the routing note's
        // deal_terms_commitment must match the channel's pin so a stray
        // note from a parallel deal never satisfies this auth gate.
        let public_deal_terms_commitment = self.storage.deal_terms_commitment.read();
        assert(
            routing.deal_terms_commitment == public_deal_terms_commitment,
            "A15: routing note deal_terms_commitment mismatch",
        );

        let mut options = NoteGetterOptions::new();
        let terms = self.storage.deal_terms
            .at(caller)
            .get_notes(options.set_limit(1));
        assert(terms.len() >= 1, "No deal terms found");
        let deal_terms = terms.get(0).note;

        // A3. VK whitelist + proof verification.
        // verify_honk_proof binds the computed vk_hash to the supplied VK
        // internally; only proofs for whitelisted circuits will pass.
        let vk_root = self.storage.vk_merkle_root.read();
        let vk_hash = poseidon2_hash(verification_key);
        assert(vk_leaf_index == VK_LEAF_ACCEPT_AND_OPEN, "A3: wrong VK leaf index");
        let computed_root = compute_merkle_root(vk_hash, vk_leaf_index, vk_merkle_path);
        assert(computed_root == vk_root, "A3: unauthorized circuit - VK not in whitelist");
        verify_honk_proof(verification_key, proof, public_inputs, vk_hash);

        // A4. sequence == 0 (receipt_0 is the begin-job receipt).
        assert(public_inputs[2] == 0, "A4: sequence != 0");

        // A5. deal_id equality.
        assert(public_inputs[1] == deal_terms.deal_id, "A5: deal_id mismatch");

        // A6. registry_root equality against the contract-public immutable.
        // (The equality to deal_terms.registry_root is bound implicitly:
        // initialize_deal_terms asserted registry_root into the commitment.)
        let registry_root = self.storage.registry_root.read();
        assert(public_inputs[3] == registry_root, "A6: registry_root mismatch");
        let registry_address = self.storage.registry_address.read();
        assert(
            public_inputs[12] == self.storage.chain_context.read(),
            "A6b: chain_context mismatch",
        );
        assert(
            public_inputs[13] == registry_address.to_field(),
            "A6c: registry_address mismatch",
        );

        // A7-A10. Public-input equalities against the deal terms note.
        assert(
            public_inputs[4] == deal_terms.device_binding_commitment,
            "A7: device_binding_commitment mismatch",
        );
        assert(
            public_inputs[5] == deal_terms.cell_commitment,
            "A8: cell_commitment mismatch",
        );
        assert(
            public_inputs[6] == deal_terms.opening_authorization_hash,
            "A9: opening_authorization_hash mismatch",
        );
        assert(
            public_inputs[7] == deal_terms.availability_epoch_snapshot,
            "A10: availability_epoch_snapshot mismatch",
        );
        assert(
            public_inputs[9] == deal_terms.admission_profile_commitment,
            "A10b: admission_profile_commitment mismatch",
        );

        // A11. Consume the partial-open handle.
        //
        // Step 1: handle fields must align with this deal's state. The
        // public_deal_terms_commitment local was already read above for the
        // A15 routing-note cross-check; reuse it.
        assert(
            handle.deal_terms_commitment == public_deal_terms_commitment,
            "A11: handle deal_terms_commitment mismatch",
        );
        assert(
            handle.cell_commitment == deal_terms.cell_commitment,
            "A11: handle cell_commitment mismatch",
        );
        assert(
            handle.occupied_epoch == deal_terms.availability_epoch_snapshot + 1,
            "A11: handle occupied_epoch mismatch",
        );
        // Step 2: the partial-open nullifier derived from the handle fields
        // must already be pending in the pinned DeviceRegistry instance.
        // This path verifies pending-nullifier existence directly against the
        // pinned registry silo, avoiding a separate registry ABI entrypoint.
        let partial_open_nullifier = compute_partial_open_nullifier(
            handle.deal_terms_commitment,
            handle.cell_commitment,
            handle.occupied_epoch,
        );
        let req = NullifierExistenceRequest::for_pending(
            partial_open_nullifier,
            registry_address,
        );
        self.context.assert_nullifier_exists(req);

        // A13. session_receipt_key_hash non-zero sanity.
        let session_receipt_key_hash = public_inputs[8];
        assert(session_receipt_key_hash != 0, "A13: session_receipt_key_hash is zero");
        let client_authorization_key_commitment = public_inputs[10];
        let session_receipt_key_commitment = public_inputs[11];
        assert(
            client_authorization_key_commitment != 0,
            "A13b: client_authorization_key_commitment is zero",
        );
        assert(
            session_receipt_key_commitment != 0,
            "A13c: session_receipt_key_commitment is zero",
        );

        // A14. Mint private SessionKeyNote addressed to the caller so
        //      terminal_release can later bind the unilateral close receipt
        //      to the TA key the client attested at open time. Kept OFF
        //      public state per AZTEC_SPEC section 16.12 privacy notes.
        let session_note = SessionKeyNote::new(
            deal_terms.deal_id,
            session_receipt_key_hash,
            caller,
        );
        self.storage.session_key
            .at(caller)
            .insert(session_note)
            .deliver(MessageDelivery::onchain_constrained());

        // A12. Commit the opened state.
        let receipt_0_hash = public_inputs[0];
        self.enqueue_self._accept_and_open_public(
            receipt_0_hash,
            client_authorization_key_commitment,
            session_receipt_key_commitment,
        );
    }

    #[only_self]
    #[external("public")]
    fn _accept_and_open_public(
        receipt_0_hash: Field,
        client_authorization_key_commitment: Field,
        session_receipt_key_commitment: Field,
    ) {
        // A1. Pre-open status sentinel.
        let status = self.storage.status.read();
        assert(status == STATUS_UNINITIALIZED, "A1: channel already opened");
        // A2. No prior anchor.
        let anchor = self.storage.latest_receipt_hash.read();
        assert(anchor == 0, "A2: anchor already established");
        assert(
            self.storage.client_authorization_key_commitment.read() == 0,
            "A2: client key commitment already established",
        );
        assert(
            self.storage.session_receipt_key_commitment.read() == 0,
            "A2: receipt key commitment already established",
        );

        // Privacy-v3 A15: removed from the public half. The CELL_ROLE
        // SettlementRoutingNote read in the private half proves the deposit
        // landed atomically with init_and_deposit (note-existence == deposit
        // landed; see Privacy-v3 doc section 6.3). The label name is reused
        // for the routing-note assertions in the private half so existing
        // greps still find the auth-class revert.

        // CP-D3 A16. Acceptance deadline gate. Once the deadline passes the
        // client is free to invoke the post-deadline refund path; accept
        // therefore cannot land or the protocol cannot adjudicate which
        // side wins. See escrow_design.md section 5A.2.
        let deadline = self.storage.acceptance_deadline_block.read();
        assert(
            (self.context.block_number() as u32) <= (deadline as u32),
            "A16: acceptance deadline passed",
        );

        self.storage.latest_receipt_hash.write(receipt_0_hash);
        self.storage.client_authorization_key_commitment
            .write(client_authorization_key_commitment);
        self.storage.session_receipt_key_commitment
            .write(session_receipt_key_commitment);
        self.storage.status.write(STATUS_OPEN);
    }

    // -----------------------------------------------------------------------
    // terminal_release - B4f / B9-pre OCCUPIED->AVAILABLE release bridge
    //                    (AZTEC_SPEC section 16.12)
    //
    // Verifies a terminal_release proof (TA-unilateral CMD_CLOSE_JOB receipt
    // signed by the same TA key the client attested at open time) and mints
    // an AvailabilityReleaseTicket owned by the operator. The ticket is
    // consumed by DeviceRegistry.release_after_terminal_receipt in the same
    // or a later tx via a nested private call back into spend_release_ticket.
    //
    // Assertions R0..R6 match the section 16.12 labelled-revert rules.
    //
    // public_inputs layout (must match terminal_release circuit):
    //   [0] terminal_receipt_hash
    //   [1] deal_id
    //   [2] sequence
    //   [3] prev_receipt_hash
    //   [4] session_receipt_key_hash
    //   [5] open_chain_anchor
    // -----------------------------------------------------------------------
    #[external("private")]
    fn terminal_release(
        verification_key: UltraHonkVerificationKey,
        proof: UltraHonkZKProof,
        public_inputs: [Field; 6],
        vk_merkle_path: [Field; MERKLE_TREE_DEPTH],
        vk_leaf_index: Field,
        operator: AztecAddress,
        ticket_randomness: Field,
    ) {
        // R0. Public-input arity.
        assert(public_inputs.len() == 6, "R0: public_inputs length != 6");

        let caller = self.msg_sender();
        let mut options = NoteGetterOptions::new();
        let terms = self.storage.deal_terms
            .at(caller)
            .get_notes(options.set_limit(1));
        assert(terms.len() >= 1, "No deal terms found");
        let deal_terms = terms.get(0).note;

        // R1 + R2. VK whitelist + proof verification. The terminal_release
        // circuit lives at VK leaf 2 of the whitelist tree (see AZTEC_SPEC
        // section 16.12 VK-tree layout). The Merkle path caller-supplies
        // is checked against storage.vk_merkle_root, and verify_honk_proof
        // binds the computed vk_hash to the supplied VK internally.
        let vk_root = self.storage.vk_merkle_root.read();
        let vk_hash = poseidon2_hash(verification_key);
        assert(vk_leaf_index == VK_LEAF_TERMINAL_RELEASE, "R1: wrong VK leaf index");
        let computed_root = compute_merkle_root(vk_hash, vk_leaf_index, vk_merkle_path);
        assert(computed_root == vk_root, "R1: unauthorized circuit - VK not in whitelist");
        verify_honk_proof(verification_key, proof, public_inputs, vk_hash);

        // R3. deal_id equality (same job-id-binding rule as
        //     accept_and_open_channel A5).
        assert(public_inputs[1] == deal_terms.deal_id, "R3: deal_id mismatch");

        // R5. session_receipt_key_hash must match the SessionKeyNote minted
        //     at accept_and_open time. Together with R3 this pins the
        //     terminal receipt to the same (deal, TA key) pair the client
        //     attested at open; a cooperating party on a different channel
        //     cannot forge a release for this one, even with their own
        //     attested key.
        let mut opts_sk = NoteGetterOptions::new();
        let session_notes = self.storage.session_key
            .at(caller)
            .get_notes(opts_sk.set_limit(1));
        assert(session_notes.len() >= 1, "R5: no session_key note found");
        let session_note = session_notes.get(0).note;
        assert(
            session_note.deal_id == deal_terms.deal_id,
            "R5: session_key.deal_id mismatch",
        );
        assert(
            public_inputs[4] == session_note.session_receipt_key_hash,
            "R5: session_receipt_key_hash mismatch",
        );

        // R4. prev_receipt_hash must link to the channel's opened or settled
        //     baseline, and the signed receipt-v2 origin must equal the opened
        //     receipt_0 anchor. These checks read public state, so they live in
        //     the enqueued public half.
        self.enqueue_self._terminal_release_public(public_inputs[3], public_inputs[5]);

        // R7. Non-zero randomness. Operator supplies a fresh Fr per mint.
        //     Asserting non-zero locks out a silent "forgot to randomize"
        //     regression where two distinct terminal_release calls would
        //     collide to the same note commitment, and also prevents the
        //     degenerate case where a ticket commitment collides with the
        //     zero-field sentinel some PrivateSet implementations use for
        //     empty slots.
        assert(ticket_randomness != 0, "R7: ticket_randomness is zero");

        // R8. Terminal-mint nullifier -- blocks a second terminal_release on
        //     the same (deal_terms_commitment, cell_commitment, occupied_epoch)
        //     tuple. Because that tuple is constant per channel, at most one
        //     AvailabilityReleaseTicket can ever land in the channel's
        //     release_tickets set, which makes the unfiltered pop_notes in
        //     spend_release_ticket deterministic without a PropertySelector.
        let occupied_epoch = deal_terms.availability_epoch_snapshot + 1;
        let deal_terms_commitment = self.storage.deal_terms_commitment.read();
        let terminal_mint_nullifier = compute_terminal_mint_nullifier(
            deal_terms_commitment,
            deal_terms.cell_commitment,
            occupied_epoch,
        );
        self.context.push_nullifier_unsafe(terminal_mint_nullifier);

        // R6. Mint AvailabilityReleaseTicket bound to this deal's occupied
        //     epoch. Owner = operator; registry pops from the operator's
        //     PrivateSet bucket on release. Randomness is caller-supplied
        //     (see R7) so both BatchCall (same-tx) and two-tx release flows
        //     can reconstruct the ticket commitment off-chain.
        let ticket = AvailabilityReleaseTicket::new(
            deal_terms_commitment,
            deal_terms.cell_commitment,
            occupied_epoch,
            ticket_randomness,
            operator,
        );
        self.storage.release_tickets
            .at(operator)
            .insert(ticket)
            .deliver(MessageDelivery::onchain_constrained());
    }

    #[only_self]
    #[external("public")]
    fn _terminal_release_public(prev_receipt_hash: Field, open_chain_anchor: Field) {
        // R4. The terminal receipt's predecessor must chain from either the
        //     opened baseline (receipt_0, written at _accept_and_open_public)
        //     or the settled baseline (final receipt, written at
        //     _close_channel_public / _dispute_public). One hop, no
        //     unbounded chain verification.
        let latest = self.storage.latest_receipt_hash.read();
        let final_hash = self.storage.final_receipt_hash.read();
        assert(open_chain_anchor == latest, "R4: open anchor mismatch");
        let linked_to_latest = prev_receipt_hash == latest;
        let linked_to_final = (final_hash != 0) & (prev_receipt_hash == final_hash);
        assert(
            linked_to_latest | linked_to_final,
            "R4: prev_receipt_hash not linked to baseline",
        );
    }

    // -----------------------------------------------------------------------
    // spend_release_ticket - nested private entry consumed by
    //   DeviceRegistry.release_after_terminal_receipt (O10)
    //
    // Preserves provenance: the channel is the only contract that can
    // nullify its own release tickets. Caller pinning (S1) requires the
    // immediate caller to be the registry pinned at deploy time; owner
    // pinning (S2..S4) spends from the operator-owned bucket and rebinds
    // the popped ticket to the commitment forwarded by the registry.
    // -----------------------------------------------------------------------
    #[external("private")]
    fn spend_release_ticket(
        operator: AztecAddress,
        ticket_commitment: Field,
    ) {
        // S1. Caller pinning: only the registry pinned at deploy time may
        //     nullify this channel's release tickets. Without this a
        //     malicious contract could nest into spend_release_ticket and
        //     burn a ticket out of band.
        let caller = self.msg_sender();
        let pinned_registry = self.storage.registry_address.read();
        assert(caller == pinned_registry, "S1: caller is not the pinned registry");

        // S2. Pop one ticket from the operator-owned bucket. Owner-addressed
        //     at(operator) -- NOT at(caller) -- because the registry forwards
        //     the operator it received as its own msg_sender. The channel
        //     cannot be tricked into nullifying someone else's ticket.
        let mut options = NoteGetterOptions::new();
        let tickets = self.storage.release_tickets
            .at(operator)
            .pop_notes(options.set_limit(1));
        assert(tickets.len() >= 1, "S2: no release ticket for operator");
        let ticket = tickets.get(0);

        // S3. Rebind the popped ticket to the commitment the registry
        //     forwarded. This is what keeps the channel honest: the registry
        //     cannot pop one ticket from the bucket while acting on a
        //     different ticket's fields.
        let recomputed = poseidon2_hash([
            ticket.deal_terms_commitment,
            ticket.cell_commitment,
            ticket.occupied_epoch,
            ticket.randomness,
            ticket.owner.to_field(),
        ]);
        assert(recomputed == ticket_commitment, "S3: ticket commitment mismatch");

        // S4. Owner-binding (defence in depth for S2). If a future refactor
        //     ever let a ticket land in a bucket addressed by a different
        //     key, this catches the mismatch.
        assert(ticket.owner == operator, "S4: ticket owner != forwarded operator");
    }

    // -----------------------------------------------------------------------
    // Close channel (ticket-authorized)
    // -----------------------------------------------------------------------

    /// Close the channel with a final receipt proof. Requires consuming a settlement ticket.
    /// Settlement is proportional: (settled_sequence / max_transitions) * escrow_amount.
    #[external("private")]
    fn close_channel(
        verification_key: UltraHonkVerificationKey,
        proof: UltraHonkZKProof,
        public_inputs: [Field; 6],
        vk_merkle_path: [Field; MERKLE_TREE_DEPTH],
        vk_leaf_index: Field,
    ) {
        assert(public_inputs.len() == 6, "SM0: settlement public_inputs length != 6");
        let caller = self.msg_sender();
        let mut options = NoteGetterOptions::new();
        let terms = self.storage.deal_terms
            .at(caller)
            .get_notes(options.set_limit(1));
        assert(terms.len() >= 1, "No deal terms found");
        let deal_terms = terms.get(0).note;
        let mut routing_opts = NoteGetterOptions::new();
        let routing_notes = self.storage.settlement_routing
            .at(caller)
            .get_notes(routing_opts.set_limit(1));
        assert(routing_notes.len() >= 1, "SM0: no routing note for caller");
        let routing = routing_notes.get(0).note;
        let public_dtc = self.storage.deal_terms_commitment.read();
        assert(
            routing.deal_terms_commitment == public_dtc,
            "SM0: routing note deal_terms_commitment mismatch",
        );

        // 1. Consume settlement ticket (nullifies note - single-use authorization)
        let deal_id = deal_terms.deal_id;
        let mut options = NoteGetterOptions::new();
        let tickets = self.storage.settlement_tickets
            .at(caller)
            .pop_notes(options.set_limit(1));
        assert(tickets.len() >= 1, "No settlement ticket found");
        let ticket = tickets.get(0);
        assert(ticket.deal_id == deal_id, "Ticket deal_id mismatch");

        // 2. VK whitelist check
        let vk_root = self.storage.vk_merkle_root.read();
        let vk_hash = poseidon2_hash(verification_key);
        assert(vk_leaf_index == VK_LEAF_SETTLEMENT, "SM1: wrong settlement VK leaf");
        let computed_root = compute_merkle_root(vk_hash, vk_leaf_index, vk_merkle_path);
        assert(computed_root == vk_root, "Unauthorized circuit: VK not in whitelist");

        // 3. Verify proof
        verify_honk_proof(verification_key, proof, public_inputs, vk_hash);

        // 4. Verify job_id matches deal
        assert(public_inputs[1] == deal_id, "Proof job_id does not match deal");

        // 5. Extract public outputs:
        // [receipt_hash, job_id, sequence, open_anchor, client_key_commitment,
        //  session_receipt_key_commitment]
        let final_receipt_hash = public_inputs[0];
        let settled_sequence = public_inputs[2];
        let open_chain_anchor = public_inputs[3];
        let client_authorization_key_commitment = public_inputs[4];
        let session_receipt_key_commitment = public_inputs[5];
        assert(
            (settled_sequence as u128) <= (routing.max_transitions as u128),
            "SM2: settled_sequence exceeds max_transitions",
        );

        // 6. Enqueue public state update
        self.enqueue_self._close_channel_public(
            final_receipt_hash,
            settled_sequence,
            open_chain_anchor,
            client_authorization_key_commitment,
            session_receipt_key_commitment,
        );
    }

    #[only_self]
    #[external("public")]
    fn _close_channel_public(
        final_receipt_hash: Field,
        settled_sequence: Field,
        open_chain_anchor: Field,
        client_authorization_key_commitment: Field,
        session_receipt_key_commitment: Field,
    ) {
        let status = self.storage.status.read();
        assert(status == STATUS_OPEN, "Channel not open");

        // State-0 anchor must exist (trust bridge established via accept_and_open_channel)
        let anchor = self.storage.latest_receipt_hash.read();
        assert(anchor != 0, "State-0 anchor not established");
        assert(open_chain_anchor == anchor, "SM3: settlement open anchor mismatch");
        assert(
            client_authorization_key_commitment ==
                self.storage.client_authorization_key_commitment.read(),
            "SM4: settlement client key commitment mismatch",
        );
        assert(
            session_receipt_key_commitment ==
                self.storage.session_receipt_key_commitment.read(),
            "SM5: settlement receipt key commitment mismatch",
        );

        self.storage.status.write(STATUS_CLOSE_PENDING);
        self.storage.close_block.write(self.context.block_number() as Field);
        self.storage.final_receipt_hash.write(final_receipt_hash);
        self.storage.settled_sequence.write(settled_sequence);
    }

    // -----------------------------------------------------------------------
    // Zero-work close (ticket-authorized, no settlement proof)
    // -----------------------------------------------------------------------

    /// Close an already-open channel at receipt0 with zero completed work.
    /// This is an abort/liveness path, not an earning settlement path.
    #[external("private")]
    fn zero_work_close() {
        let caller = self.msg_sender();

        let mut terms_opts = NoteGetterOptions::new();
        let terms = self.storage.deal_terms
            .at(caller)
            .get_notes(terms_opts.set_limit(1));
        assert(terms.len() >= 1, "ZW0: no deal terms found");
        let deal_terms = terms.get(0).note;

        let mut routing_opts = NoteGetterOptions::new();
        let routing_notes = self.storage.settlement_routing
            .at(caller)
            .get_notes(routing_opts.set_limit(1));
        assert(routing_notes.len() >= 1, "ZW0: no routing note for caller");
        let routing = routing_notes.get(0).note;
        let public_dtc = self.storage.deal_terms_commitment.read();
        assert(
            routing.deal_terms_commitment == public_dtc,
            "ZW0: routing note deal_terms_commitment mismatch",
        );

        // Consume exactly one caller-held settlement ticket. The counterparty's
        // ticket remains available to dispute with a valid higher receipt during
        // the normal challenge window.
        let deal_id = deal_terms.deal_id;
        let mut ticket_opts = NoteGetterOptions::new();
        let tickets = self.storage.settlement_tickets
            .at(caller)
            .pop_notes(ticket_opts.set_limit(1));
        assert(tickets.len() >= 1, "ZW1: no settlement ticket found");
        let ticket = tickets.get(0);
        assert(ticket.deal_id == deal_id, "ZW1: ticket deal_id mismatch");

        self.enqueue_self._zero_work_close_public();
    }

    #[only_self]
    #[external("public")]
    fn _zero_work_close_public() {
        let status = self.storage.status.read();
        assert(status == STATUS_OPEN, "ZW2: channel not open");

        let anchor = self.storage.latest_receipt_hash.read();
        assert(anchor != 0, "ZW2: state-0 anchor not established");

        self.storage.status.write(STATUS_CLOSE_PENDING);
        self.storage.close_block.write(self.context.block_number() as Field);
        self.storage.final_receipt_hash.write(anchor);
        self.storage.settled_sequence.write(0);
    }

    // -----------------------------------------------------------------------
    // Dispute (ticket-authorized)
    // -----------------------------------------------------------------------

    /// Dispute: submit a strictly higher mutually co-signed receipt to
    /// override a provisional close during its challenge window.
    #[external("private")]
    fn dispute(
        verification_key: UltraHonkVerificationKey,
        proof: UltraHonkZKProof,
        public_inputs: [Field; 6],
        vk_merkle_path: [Field; MERKLE_TREE_DEPTH],
        vk_leaf_index: Field,
    ) {
        assert(public_inputs.len() == 6, "SM0: settlement public_inputs length != 6");
        let caller = self.msg_sender();
        let mut options = NoteGetterOptions::new();
        let terms = self.storage.deal_terms
            .at(caller)
            .get_notes(options.set_limit(1));
        assert(terms.len() >= 1, "No deal terms found");
        let deal_terms = terms.get(0).note;
        let mut routing_opts = NoteGetterOptions::new();
        let routing_notes = self.storage.settlement_routing
            .at(caller)
            .get_notes(routing_opts.set_limit(1));
        assert(routing_notes.len() >= 1, "SM0: no routing note for caller");
        let routing = routing_notes.get(0).note;
        let public_dtc = self.storage.deal_terms_commitment.read();
        assert(
            routing.deal_terms_commitment == public_dtc,
            "SM0: routing note deal_terms_commitment mismatch",
        );

        // 1. Consume settlement ticket
        let deal_id = deal_terms.deal_id;
        let mut options = NoteGetterOptions::new();
        let tickets = self.storage.settlement_tickets
            .at(caller)
            .pop_notes(options.set_limit(1));
        assert(tickets.len() >= 1, "No settlement ticket found");
        let ticket = tickets.get(0);
        assert(ticket.deal_id == deal_id, "Ticket deal_id mismatch");

        // 2. VK whitelist check
        let vk_root = self.storage.vk_merkle_root.read();
        let vk_hash = poseidon2_hash(verification_key);
        assert(vk_leaf_index == VK_LEAF_SETTLEMENT, "SM1: wrong settlement VK leaf");
        let computed_root = compute_merkle_root(vk_hash, vk_leaf_index, vk_merkle_path);
        assert(computed_root == vk_root, "Unauthorized circuit: VK not in whitelist");

        // 3. Verify proof
        verify_honk_proof(verification_key, proof, public_inputs, vk_hash);

        // 4. Verify job_id matches deal
        assert(public_inputs[1] == deal_id, "Proof job_id does not match deal");

        // 5. Extract public outputs
        let evidence_hash = public_inputs[0];
        let evidence_sequence = public_inputs[2];
        let open_chain_anchor = public_inputs[3];
        let client_authorization_key_commitment = public_inputs[4];
        let session_receipt_key_commitment = public_inputs[5];
        assert(
            (evidence_sequence as u128) <= (routing.max_transitions as u128),
            "SM2: evidence_sequence exceeds max_transitions",
        );

        // 6. Enqueue public state update
        self.enqueue_self._dispute_public(
            evidence_hash,
            evidence_sequence,
            open_chain_anchor,
            client_authorization_key_commitment,
            session_receipt_key_commitment,
        );
    }

    #[only_self]
    #[external("public")]
    fn _dispute_public(
        evidence_hash: Field,
        evidence_sequence: Field,
        open_chain_anchor: Field,
        client_authorization_key_commitment: Field,
        session_receipt_key_commitment: Field,
    ) {
        let status = self.storage.status.read();
        assert(status == STATUS_CLOSE_PENDING, "Channel not close pending");

        // State-0 anchor must exist (trust bridge established via accept_and_open_channel)
        let anchor = self.storage.latest_receipt_hash.read();
        assert(anchor != 0, "State-0 anchor not established");
        assert(open_chain_anchor == anchor, "SM3: settlement open anchor mismatch");
        assert(
            client_authorization_key_commitment ==
                self.storage.client_authorization_key_commitment.read(),
            "SM4: settlement client key commitment mismatch",
        );
        assert(
            session_receipt_key_commitment ==
                self.storage.session_receipt_key_commitment.read(),
            "SM5: settlement receipt key commitment mismatch",
        );

        // Every valid dispute has a provisional close predecessor, so the
        // close-based challenge window applies unconditionally.
        let close_block = self.storage.close_block.read();
        let challenge_window = self.storage.challenge_window.read();
        assert(
            self.context.block_number() <= close_block as u32 + challenge_window as u32,
            "Challenge window expired"
        );

        // CP-D3 section 10 Q3: dispute monotonicity.
        // DM1. Evidence sequence must strictly exceed the currently-settled
        //      sequence. Without this, a counterparty can roll the settled
        //      sequence backward inside the challenge window (with escrow,
        //      this is a financial-loss vector: e.g. cell earns 10/10, a
        //      malicious client disputes with sequence=5, finalize would
        //      pay 5/10). Single-line assertion; no circuit changes, no VK
        //      regeneration.
        let current_settled = self.storage.settled_sequence.read();
        assert(
            (evidence_sequence as u32) > (current_settled as u32),
            "DM1: dispute sequence must exceed current settled sequence",
        );

        self.storage.status.write(STATUS_DISPUTED);
        self.storage.close_block.write(self.context.block_number() as Field);
        self.storage.final_receipt_hash.write(evidence_hash);
        self.storage.settled_sequence.write(evidence_sequence);
    }

    // -----------------------------------------------------------------------
    // Finalize (Privacy-v3: bilateral; cell or client only)
    //
    // Privacy-v3 rewrite. Stage 2 kept finalize permissionless by storing
    // the routing data (escrow_amount, max_transitions, cell_address,
    // client_address) in PublicImmutables; v3 drops that surface and moves
    // the routing data into a SettlementRoutingNote owned by each party,
    // so only cell and client can call.
    //
    // Auth model: "caller has SettlementRoutingNote" IS the gate. By
    // construction, only cell and client have one. No msg_sender check
    // beyond note ownership; note-bucketing is the check.
    //
    // PropertySelector usage: finalize is the *intentional exception* to
    // section 5.2's role-filter rule. Either routing note is sufficient to
    // recover both payout addresses (counterparty_address + caller cover
    // both sides). In the same-address fixture (cell == client) the note
    // returned by `set_limit(1)` may carry either role depending on
    // insertion order; the role-branched routing below handles both cases
    // identically because counterparty_address resolves to caller in
    // either branch and the same human gets both halves.
    //
    // FN labels (FN = "finalize"):
    //   FN0  no routing note for caller (caller is neither cell nor client)
    //   FN1  removed under v3 (escrow_deposited public flag is gone;
    //        note-existence proves the deposit landed)
    //   FN2  claimed_settled_sequence != public storage settled_sequence
    //   FN3  routing note's deal_terms_commitment != channel's pin (defensive)
    //
    // Token routing:
    //   cell_payment   = escrow_amount * min(settled, max_t) / max_t
    //   client_refund  = escrow_amount - cell_payment
    //   Token.transfer(cell, cell_payment)    if cell_payment > 0
    //   Token.transfer(client, client_refund) if client_refund > 0
    //
    //   Token.transfer reads msg_sender as `from`. When the channel calls
    //   Token.transfer from its own private context, msg_sender == channel,
    //   so the channel's own UintNote balance at balances.at(channel) is
    //   the source. The recipient UintNote lands privately at
    //   balances.at(cell or client).
    // -----------------------------------------------------------------------
    #[external("private")]
    fn finalize(claimed_settled_sequence: Field) {
        let caller = self.msg_sender();

        // FN0. Read the caller's routing note. No PropertySelector here --
        // either role's note carries enough to drive the split (see header
        // comment for the same-address-fixture rationale).
        let mut routing_opts = NoteGetterOptions::new();
        let routing_notes = self.storage.settlement_routing
            .at(caller)
            .get_notes(routing_opts.set_limit(1));
        assert(
            routing_notes.len() >= 1,
            "FN0: no routing note for caller (must be cell or client)",
        );
        let r = routing_notes.get(0).note;

        // FN3. Defensive cross-check: the routing note must be bound to
        // this channel's deal. (Aztec notes are siloed by contract storage
        // so a stray note from another contract wouldn't reach this read,
        // but the explicit binding hardens against future framework
        // evolution and is essentially free.)
        let public_dtc = self.storage.deal_terms_commitment.read();
        assert(
            r.deal_terms_commitment == public_dtc,
            "FN3: routing note deal_terms_commitment mismatch",
        );

        // Branch payouts by role. CELL_ROLE: caller IS the cell, so
        // cell_payment goes to caller and client_refund goes to
        // counterparty_address. CLIENT_ROLE: mirror.
        let (cell_addr, client_addr) = if r.owner_role == CELL_ROLE {
            (caller, r.counterparty_address)
        } else {
            (r.counterparty_address, caller)
        };

        // u128 split arithmetic. Underlying values are bounded by the
        // token's u128 balance, well below the bn254 modulus.
        let escrow_amount_u128 = r.escrow_amount as u128;
        let max_transitions_u128 = r.max_transitions as u128;
        let settled_u128 = claimed_settled_sequence as u128;

        // Clamp settled at max_transitions: defense in depth against a
        // misbehaving proof slipping settled > max through the cosig path.
        let clamped = if settled_u128 > max_transitions_u128 {
            max_transitions_u128
        } else {
            settled_u128
        };

        // Truncating integer division on u128 mirrors the current off-chain
        // receipt-only payout helper. Remainder dust goes to client_refund.
        let cell_payment = (escrow_amount_u128 * clamped) / max_transitions_u128;
        let client_refund = escrow_amount_u128 - cell_payment;

        // transcript-v4: token contract recovered from the routing note
        // instead of a public storage pin. The note's token_address was
        // commitment-bound at init time (D1 / v4), so a tampered routing
        // note can't slip a hostile token through here.
        let token_addr = r.token_address;
        if cell_payment > 0 as u128 {
            self.call(Token::at(token_addr).transfer(cell_addr, cell_payment));
        }
        if client_refund > 0 as u128 {
            self.call(Token::at(token_addr).transfer(client_addr, client_refund));
        }

        // Public half: status / window guards + FN2 cross-check + reentry
        // status flip. If any guard fails, the Token.transfer calls above
        // are rolled back atomically.
        self.enqueue_self._finalize_public(claimed_settled_sequence);
    }

    #[only_self]
    #[external("public")]
    fn _finalize_public(claimed_settled_sequence: Field) {
        // Pre-existing status / window guards.
        let status = self.storage.status.read();
        assert(
            (status == STATUS_CLOSE_PENDING) | (status == STATUS_DISPUTED),
            "Channel not close pending or disputed",
        );
        let close_block = self.storage.close_block.read();
        let challenge_window = self.storage.challenge_window.read();
        assert(
            self.context.block_number() > (close_block as u32) + (challenge_window as u32),
            "Challenge window not expired",
        );

        // FN1: removed under v3. Note-existence at the routing-note read
        // in the private half proves the deposit landed; if there was no
        // deposit there is no note and FN0 fires before reaching here.

        // FN2. The private half computed the split using
        // `claimed_settled_sequence`; verify it matches the latest public
        // storage value so a malicious caller cannot overpay (or underpay)
        // by passing a higher (or lower) number than what the close /
        // dispute paths landed.
        let actual = self.storage.settled_sequence.read();
        assert(claimed_settled_sequence == actual, "FN2: settled_sequence mismatch");

        // Reentry guard: flip to FINALIZED. If a future addition lets
        // Token.transfer somehow re-enter the channel, the FINALIZED
        // status check at the top of this fn would block recursion.
        self.storage.status.write(STATUS_FINALIZED);
    }

    // -----------------------------------------------------------------------
    // cancel_unopened_deal -- Privacy-v3: pre-deadline client withdrawal
    //
    // Scenario: client called init_and_deposit but has changed their mind.
    // The cell has not yet called accept_and_open_channel (status still
    // UNINITIALIZED) and the acceptance deadline has not passed.
    //
    // Auth model under v3: caller holds a CLIENT_ROLE SettlementRoutingNote.
    // The PropertySelector on owner_role disambiguates the same-address
    // fixture (cell == client) where both routing notes share an owner
    // bucket. The legacy `caller == client_address` (C1) check is replaced
    // by note-bucketing + role filter; semantically equivalent (only the
    // client receives a CLIENT_ROLE note from init_and_deposit) but
    // privacy-load-bearing because client_address is no longer in storage.
    //
    // Labels (C = "cancel"):
    //   C1  no CLIENT_ROLE routing note for caller (replaces "msg_sender
    //       != client_address" -- same semantics, private auth)
    //   C2  status != STATUS_UNINITIALIZED   (channel was opened)
    //   C3  block_number > acceptance_deadline_block (use refund instead)
    //   C4  removed under v3 (no escrow_deposited public flag; routing
    //       note existence proves the deposit landed atomically with init)
    //   C5  routing note's deal_terms_commitment != channel's pin (defensive)
    //
    // Token routing: 100% of escrow_amount returned to caller (the client);
    // channel locks at STATUS_FINALIZED. Reuses STATUS_FINALIZED (no
    // STATUS_CANCELLED sentinel) per escrow_design.md section 5A.6.
    // -----------------------------------------------------------------------
    #[external("private")]
    fn cancel_unopened_deal() {
        let caller = self.msg_sender();

        // C1. Auth via CLIENT_ROLE routing note. Field index 4 = owner_role
        // in the SettlementRoutingNote packed layout (see section 5.2).
        let mut routing_opts = NoteGetterOptions::new();
        routing_opts = routing_opts.select(
            PropertySelector { index: 4, offset: 0, length: 32 },
            Comparator.EQ,
            CLIENT_ROLE,
        );
        let routing_notes = self.storage.settlement_routing
            .at(caller)
            .get_notes(routing_opts.set_limit(1));
        assert(routing_notes.len() >= 1, "C1: no CLIENT_ROLE routing note for caller");
        let r = routing_notes.get(0).note;

        // C5. Defensive cross-check.
        let public_dtc = self.storage.deal_terms_commitment.read();
        assert(
            r.deal_terms_commitment == public_dtc,
            "C5: routing note deal_terms_commitment mismatch",
        );

        // Refund 100% of escrow to caller (== client). Token.transfer reads
        // msg_sender as `from`; here msg_sender == channel, sourcing from
        // the channel's own UintNote balance at balances.at(channel) minted
        // by init_and_deposit's nested transfer_in_private call.
        // transcript-v4: token contract is read from the routing note,
        // commitment-bound at init time.
        let token_addr = r.token_address;
        let refund_u128 = r.escrow_amount as u128;
        if refund_u128 > 0 as u128 {
            self.call(Token::at(token_addr).transfer(caller, refund_u128));
        }

        // Enqueue public-half guards. If any guard fails the entire tx
        // reverts and the Token.transfer above is rolled back atomically.
        self.enqueue_self._cancel_unopened_deal_public();
    }

    #[only_self]
    #[external("public")]
    fn _cancel_unopened_deal_public() {
        // C2. Status sentinel: cancel is the pre-open path. If
        // accept_and_open_channel has already landed, status would be
        // STATUS_OPEN (or further) and the cell has already committed --
        // cancel must reject so the protocol can adjudicate.
        let status = self.storage.status.read();
        assert(status == STATUS_UNINITIALIZED, "C2: channel was opened, cancel denied");

        // C3. Pre-deadline gate. After the deadline the post-deadline
        // refund path takes over; cancel and refund are mutually exclusive
        // in time so a passive observer can identify which escape hatch
        // fired by the labelled revert direction.
        let deadline = self.storage.acceptance_deadline_block.read();
        assert(
            (self.context.block_number() as u32) <= (deadline as u32),
            "C3: deadline passed, use refund_unopened_deal",
        );

        // C4: removed under v3.

        // Lock the channel at STATUS_FINALIZED. Permanently terminal --
        // cannot be opened, cancelled, or refunded again.
        self.storage.status.write(STATUS_FINALIZED);
    }

    // -----------------------------------------------------------------------
    // refund_unopened_deal -- Privacy-v3: post-deadline client withdrawal
    //
    // Scenario: client called init_and_deposit but the cell never called
    // accept_and_open_channel before the acceptance deadline expired.
    //
    // Identical token movement to cancel_unopened_deal (100% refund;
    // channel locks at STATUS_FINALIZED). Differs only in the deadline
    // direction: F5 asserts post-deadline. The two functions are
    // time-disjoint so at most one is callable at any block.
    //
    // Labels (F = "refund"; matches escrow_design.md section 5.3):
    //   F1  no CLIENT_ROLE routing note for caller (replaces "msg_sender
    //       != client_address" -- same semantics, private auth)
    //   F4  status != STATUS_UNINITIALIZED   (channel was opened)
    //   F5  block_number <= acceptance_deadline_block (use cancel instead)
    //   F6  removed under v3 (no escrow_deposited flag; routing note
    //       existence proves the deposit landed)
    //   F7  routing note's deal_terms_commitment != channel's pin (defensive)
    //
    // F2/F3 are intentionally absent (kept aligned with section 5.3's
    // surviving F1/F4/F5 set; same convention as the Stage 2 contract).
    // -----------------------------------------------------------------------
    #[external("private")]
    fn refund_unopened_deal() {
        let caller = self.msg_sender();

        // F1. Auth via CLIENT_ROLE routing note.
        let mut routing_opts = NoteGetterOptions::new();
        routing_opts = routing_opts.select(
            PropertySelector { index: 4, offset: 0, length: 32 },
            Comparator.EQ,
            CLIENT_ROLE,
        );
        let routing_notes = self.storage.settlement_routing
            .at(caller)
            .get_notes(routing_opts.set_limit(1));
        assert(routing_notes.len() >= 1, "F1: no CLIENT_ROLE routing note for caller");
        let r = routing_notes.get(0).note;

        // F7. Defensive cross-check.
        let public_dtc = self.storage.deal_terms_commitment.read();
        assert(
            r.deal_terms_commitment == public_dtc,
            "F7: routing note deal_terms_commitment mismatch",
        );

        // transcript-v4: token contract is read from the routing note,
        // commitment-bound at init time.
        let token_addr = r.token_address;
        let refund_u128 = r.escrow_amount as u128;
        if refund_u128 > 0 as u128 {
            self.call(Token::at(token_addr).transfer(caller, refund_u128));
        }

        // Enqueue public-half guards. If any guard fails the entire tx
        // reverts and the Token.transfer above is rolled back atomically.
        self.enqueue_self._refund_unopened_deal_public();
    }

    #[only_self]
    #[external("public")]
    fn _refund_unopened_deal_public() {
        // F4. Status sentinel: refund is the pre-open / post-deadline path.
        let status = self.storage.status.read();
        assert(status == STATUS_UNINITIALIZED, "F4: channel was opened, refund denied");

        // F5. Post-deadline gate.
        let deadline = self.storage.acceptance_deadline_block.read();
        assert(
            (self.context.block_number() as u32) > (deadline as u32),
            "F5: deadline not yet passed",
        );

        // F6: removed under v3.

        // Lock the channel at STATUS_FINALIZED (terminal).
        self.storage.status.write(STATUS_FINALIZED);
    }

    // -----------------------------------------------------------------------
    // View functions
    // -----------------------------------------------------------------------

    #[view]
    #[external("public")]
    fn get_status() -> Field {
        self.storage.status.read()
    }

    #[view]
    #[external("public")]
    fn get_latest_receipt_hash() -> Field {
        self.storage.latest_receipt_hash.read()
    }

    #[view]
    #[external("public")]
    fn get_client_authorization_key_commitment() -> Field {
        self.storage.client_authorization_key_commitment.read()
    }

    #[view]
    #[external("public")]
    fn get_session_receipt_key_commitment() -> Field {
        self.storage.session_receipt_key_commitment.read()
    }

    #[view]
    #[external("public")]
    fn get_settled_sequence() -> Field {
        self.storage.settled_sequence.read()
    }

    #[view]
    #[external("public")]
    fn get_registry_root() -> Field {
        self.storage.registry_root.read()
    }

    #[view]
    #[external("public")]
    fn get_deal_terms_commitment() -> Field {
        self.storage.deal_terms_commitment.read()
    }

    #[view]
    #[external("public")]
    fn get_acceptance_deadline_block() -> Field {
        self.storage.acceptance_deadline_block.read()
    }

    #[view]
    #[external("public")]
    fn get_vk_merkle_root() -> Field {
        self.storage.vk_merkle_root.read()
    }

    #[view]
    #[external("public")]
    fn get_registry_address() -> AztecAddress {
        self.storage.registry_address.read()
    }

    #[view]
    #[external("public")]
    fn get_challenge_window() -> Field {
        self.storage.challenge_window.read()
    }

    #[view]
    #[external("public")]
    fn get_final_receipt_hash() -> Field {
        self.storage.final_receipt_hash.read()
    }
}
