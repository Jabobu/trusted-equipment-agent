# Aztec Test Tiers

`aztec/tests/` is not one uniform integration-test surface. It contains three
test tiers, and only the sandbox/lifecycle tier should be treated as requiring
a running Aztec node.

For repository-wide host-only public validation, use the root command:

```bash
scripts/validate_public.sh
```

That public validation path intentionally does not run `aztec/tests`, generate
proofs, start Anvil, start the Aztec sandbox, touch Jetson state, or execute
settlement/finalize/terminal-release flows.

## Source And Off-Target Tests

These tests are source/helper checks. Install the locked Node dependencies and
regenerate artifacts and the synthetic registration fixture using
[the source-release recipe](../README.md#rebuild-the-hash-locked-aztec-inputs).
They do not require a running Aztec sandbox:

- `source/contract_instance_checks.test.ts`
- `source/cell_commitment_statement.test.ts`
- `source/deal_terms_commitment.test.ts`
- `source/onchain_preflight.test.ts`
- `source/receipt_only_settlement_source.test.ts`
- `source/registry_indexer.test.ts`
- `source/settlement_policy_source.test.ts`
- `source/settlement_vk_preflight.test.ts`
- `source/utils_parse_evidence.test.ts`
- `source/vk_whitelist_tree.test.ts`

## Witness-Generation Tests

These tests run Noir witness generation or witness-like canaries. They need the
corresponding compiled circuit target JSON files, and they may need the Docker
Aztec image on hosts whose native Aztec binaries are too new for the host
glibc/libstdc++:

- `witness/accept_and_open_v2_witness.test.ts`
- witness-generation sections inside top-level `accept_and_open.test.ts`
- witness-generation sections inside top-level `terminal_release.test.ts`

Use the focused commands in `../README.md` or
`../docs/sandbox_backed_integration_tests.md` when running these checks on the
customer artifact host.

## Sandbox And Lifecycle Tests

These tests exercise on-chain deployment, registration, open, close, dispute,
finalize, terminal release, proof/VK/root checks, or full lifecycle flows. Run
them only as explicit Aztec approval gates with Anvil and the Aztec sandbox
available:

- `accept_and_open.test.ts` sandbox/contract sections
- `sandbox/device_registry.test.ts`
- `sandbox/full_demo.test.ts`
- `sandbox/manufacturing_channel.test.ts`
- `terminal_release.test.ts` sandbox/contract sections

Follow the [native v6 local-network instructions](../docs/sandbox_backed_integration_tests.md)
for isolated node and actor execution, real-proof checks and cleanup.

The sandbox/lifecycle tier covers:

- contract deployment and channel open;
- device registration and availability/occupancy checks;
- close, dispute, finalize, zero-work, and unopened recovery paths;
- terminal release and availability release paths;
- rejection of malformed proofs, stale anchors, wrong keys, wrong VK leaves,
  duplicate nullifiers, and invalid state transitions.
