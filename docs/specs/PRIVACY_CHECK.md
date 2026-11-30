# Privacy / data-map check (`privacy_data_map`)

The `privacy_data_map` scenario (`lab/lease_acceptance/privacy.py` on the workstation and `lab/lease_acceptance/privacy_jetson.py` streamed to the Jetson) performs a read-only audit of collected secrets, restricted evidence, and public outputs across the repository, workstation run records, and Jetson egress paths. It never prints, stores, or transmits secret values; its report records only category, destination, encoding, and match count.

## 1. Scope and limitations

The check verifies that **the values it collected** do not appear in destinations forbidden by the rules below. It cannot detect values it did not collect or values transformed into forms it does not search (compressed, encrypted, split, or unaligned base64).

**Encodings searched:**
- Hex (case-insensitive substring match)
- Decimal (for values up to 32 bytes / field elements)
- Base64 (standard and URL-safe, unpadded, whole-value)
- Raw bytes (hex representation of non-text files)

## 2. Data categories

| Category | Collected values |
| --- | --- |
| `secret.customer` | Customer comms private key, authorization private key, channel decryption key, channel seed (from customer role root) |
| `secret.controller` | Controller evidence private key scalar (from controller key directory) |
| `secret.cell` | Ticket randomness, cell comms private key, coordinator TLS private key (read on the Jetson only) |
| `secret.operator` | SSH password from environment if set (searched in password contexts and file names only) |
| `restricted.evidence` | Signed intents, commands, reports, HELLOs, bindings, receipts, their digests/signatures, pending/abort records, opening and attestation evidence (from run records) |
| `restricted.keys` | Raw receipt public key coordinates, customer authorization/comms public keys, command and evidence key IDs |
| `restricted.linking` | Job IDs, customer addresses, opening request/authorization digests, policy fingerprint, rules IDs |
| `public.proof` | Proof public outputs (receipt hashes, deal ID, registry root, commitments, nullifier, session key hash) |
| `public.chain` | Mined transaction and block hashes, contract addresses, class IDs, instances |

The field-to-category table lives in `privacy.FIELDS`. Unlisted hex fields are reported as `unclassified` so coverage gaps remain visible. When one value appears in multiple categories, the stricter classification wins (`secret` > `restricted` > `public`).

**Not collected (unchecked by this scan):**
- Raw hardware ECID, admission blind, cell salt, and registration witness secrets
- Aztec wallet secret keys
- TA command and receipt private keys (which never leave the TA)
- Low-entropy numeric fields under 12 significant bytes (amounts, epochs)
- Restricted values on the Jetson (only cell secrets are searched on Jetson egress)
- Mined chain state/effects (on-chain privacy is verified separately by the `aztec_chain` privacy tests)

## 3. Destinations and rules

| Destination | `secret` | `restricted` | `public` |
| --- | --- | --- | --- |
| `repo` (repository HEAD, working-tree binaries, and git history) | violation | violation | review |
| `runs_store` (workstation run record JSON/binaries) | violation | allowed | allowed |
| `runs_log` (log files inside run records) | violation | review | allowed |
| `jetson_egress` (Jetson logs, captures, public handoff files) | violation | unchecked | unchecked |

- **Review entries:** A `review` finding passes only with a matching approved entry in [`lab/lease_acceptance/privacy_reviewed.json`](../../lab/lease_acceptance/privacy_reviewed.json).
- **Structural check:** Any JSON key named like a secret (`ticket_randomness`, `private_key`, etc.) in a run record or Jetson egress file is a violation regardless of value.
- **Permissions hygiene:** Private directories are checked for mode `0700` and private files for mode `0600`.

## 4. Scanned vs. excluded boundaries

- **Scanned:** Repository git history and working-tree binaries; `<results_root>` excluding `suite-envs/`, `release-candidates/`, and `privacy_data_map/`; Jetson harness egress and `public/` directories plus top-level filenames.
- **Not scanned (legitimate private sources):** Customer role root, controller key directory, Jetson `private/` and `work/` directories, and cell private manifests.
