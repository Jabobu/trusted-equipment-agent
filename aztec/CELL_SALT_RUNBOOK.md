# TA-Owned Cell Commitment Runbook

Status: current Task 23B atomic-attestation operational rules.

## Boundary

The paper build has one TA-owned nonzero canonical BN254 secret in OP-TEE
secure storage. The TA computes:

```text
cell_commitment = Poseidon2(registered_cell_leaf, cell_secret_salt)
```

Only the public commitment and signed `CellCommitmentStatementV2` leave secure
world. There is no supported salt export, import, backup, wipe, or in-place
rotation command. Do not manually edit `/data/tee/` or invent a normal-world
copy of the secret.

## Explicit Commissioning

The ordinary statement command is load-only. It never creates storage. Before
the first registration, an externally approved commissioning ceremony invokes
`tee_helper commissioncellsalt` while the TA is idle. Commissioning creates a
fresh nonzero canonical salt at epoch 1 only when the object lookup returns
`TEE_ERROR_ITEM_NOT_FOUND`; it refuses to overwrite an existing object and
fails closed on corrupt or other storage errors. The helper returns only the
public epoch, never the salt.

With the current REE-backed secure-storage profile, this ceremony is an
operational distinction, not deletion or rollback resistance. If Linux deletes
the salt object and all adjacent normal-world ceremony markers, the TA sees the
same `ITEM_NOT_FOUND` result as a genuinely never-commissioned device. It
cannot prove which history occurred. Likewise, a cryptographically valid older
REE-FS object may be replayed without detection. A deployment requiring those
guarantees needs an authenticated monotonic anchor such as correctly
provisioned RPMB plus a separately reviewed migration.

## Normal Registration

1. Verify the TA is idle and collect the current device certificate and
   attestation profile.
2. Deploy a fresh `DeviceRegistry` with the current chain context and current
   `device_reg` VK hash.
3. Request a purpose=`registration` statement for that exact registry address
   through `tee_helper cellcommitment`.
4. Generate `device_reg` from the statement and statement-bound attestation.
5. Complete registration. Confirm proof slots 4, 5, and 6 equal the public
   commitment, chain context, and deployed registry address.
6. Preserve the deployment manifest, public statement, registration proof,
   registry address, wallet/PXE state, and indexer mapping. Confirm
   `cell_private_state.json` contains no raw secret.

The two-phase order is mandatory. A placeholder-registry proof is not valid for
the deployed registry.

## Normal Opening

For each opening, the Client first persists the exact 256-byte
`OpeningRequestV1`. The Cell then requests a purpose=`opening` statement whose
challenge is `SHA256("MFG_CELL_COMMIT_OPEN_V2" || opening_request_hash ||
field32(availability_epoch_snapshot))`. Atomic opening evidence is requested
only after the statement is signed and uses the separate request/statement
platform challenge. The Client and `accept_and_open` circuit verify all three
objects. Do not reconstruct or supply a salt witness.

## When Re-Registration Is Required

Treat each of these as an explicit drain/recovery and fresh-registration event:

- the sealed salt object is missing, corrupt, or cannot be opened;
- any attested TA/TEE measurement changes and the static admission tuple no
  longer matches;
- the salt object is deliberately replaced by a future, separately reviewed
  migration (v1 has no in-place rotation);
- migration to a registry with a different constructor tuple, device-reg VK,
  or chain context;
- loss of the registered leaf/index mapping when it cannot be rebuilt from the
  registry mirror.

The TA must fail closed on salt errors. Do not accept automatic replacement of
the salt under an existing registration: that would produce a different
commitment while an old private availability note may still exist.

## Drain Before Re-Registration

Before replacing a cell identity:

1. Finish or explicitly recover every channel that consumed the old
   `AvailabilityNote`.
2. Complete terminal release where possible and verify exactly one available
   successor under the old commitment.
3. Record any channel that cannot be released. Do not create a second available
   identity while an old occupied capability is unaccounted for.
4. Preserve the old manifest, statement, proofs, receipts, and run report as
   historical evidence.
5. Use a fresh registry/registration lineage for the replacement identity.

There is currently no source-local command that safely rotates the secret in
place. A future rotation primitive needs authentication, lifecycle locking,
rollback analysis, measured-TA separation, and on-target tests before it can be
added to this runbook.

## Storage Assurance

The active OP-TEE profile uses REE FS (`CFG_REE_FS=y`) and does not enable RPMB
or integrity-RPMB. The object is confidential and integrity protected against
normal-world plaintext access and unauthenticated modification. REE-FS cannot
distinguish first commissioning from deletion when all normal-world state is
erased, and does not detect replay of a valid older object. Rollback and
deletion resistance are therefore not claimed. Back up the public recovery
metadata below, not the raw secret.

| Artifact | Handling |
| --- | --- |
| Registry address and chain context | Required public deployment record. |
| Signed commitment statement and hash | Preserve with registration/open artifacts. |
| Public `cell_commitment` and epoch | Preserve in manifests and cell private state. |
| Device certificate and registration proof | Preserve; regenerate only through the current measured path. |
| Leaf/index mapping and registry index cache | Back up; the cache is rebuildable while the registry mirror remains readable. |
| Wallet/PXE state | Keep on its owning host and back up according to the wallet runbook. |
| Raw `cell_secret_salt` | Never export or back up from the paper build. |

## Migration Rule

Artifacts created before secure salt confinement may contain a normal-world
salt or proofs/VKs from the retired circuit. They are historical evidence only.
Do not feed them to current registration/open actors. Activation requires new
TA/helper binaries, current circuits/contracts/VKs, fresh registration, and all
fresh lifecycle scenarios listed by the Task 23B migration result.
