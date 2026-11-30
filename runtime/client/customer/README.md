# Customer runtime

Run the customer interpreter with `python -m runtime.client.customer`. The
state directory contains `customer.sqlite`, locks, and retained withdrawal
files. The wallet and private keys remain in their existing directories.
Use an absolute state path on a local filesystem.

`lease request`, `lease authorize`, `lease fund`, `lease close`, `lease finalize`, and `lease recover` build
their fixed actor stages and retain their outputs. Supply the registration
manifest and escrow amount when requesting. The runtime assigns the initial
lease identity and reports the deal id after prepare. Subsequent commands use
that deal id. Recovery reads the chain height and chooses cancel through the
acceptance deadline or refund after it; the actor independently checks the
channel and deadline before sending.

For lab integration, a staged actor specification may instead be supplied with
`--actor-spec`. It contains the fields used by `run_actor.mjs`, plus
`spec_path` and `expected_outputs`. The capture directory must be empty for a
first attempt. Keep staged files unchanged for a retry.

The separate actor configuration JSON has this shape (replace every example
value with the installation's own values):

```json
{
  "repository": "/customer/secure-leasing",
  "role_root": "/customer/role",
  "node_url": "http://127.0.0.1:8080",
  "l1_url": "http://127.0.0.1:8545",
  "fee_payment_mode": "sponsored",
  "timeout_seconds": 1800,
  "toolchain": {
    "node": "/customer/toolchain/bin/node",
    "noir_execute": "/customer/toolchain/bin/noir-execute",
    "bb": "/customer/toolchain/bin/bb",
    "crs_dir": "/customer/crs"
  },
  "customer_account": {"alias": "customer", "address": "<account address>"},
  "channel_class_id": "<channel class id>",
  "rules_cid": "<rules commitment>",
  "max_transitions": 2,
  "acceptance_window": 250,
  "challenge_window": 20,
  "prc_policy_fingerprint": "<32-byte policy fingerprint hex>",
  "prc_scope_mask": 3,
  "provider_endpoint": "/customer/provider-endpoint.json",
  "cell_comms_public_key": "<64-byte P-256 public key, lowercase hex>",
  "customer_comms_private_key": "/customer/comms-key.json",
  "request_wait_seconds": 600
}
```

The endpoint is signed by the independently trusted cell comms key. The
private key file is read in place. The configuration, actor input and output
paths must be visible to the customer actor container. Wallet-opening actors
use the lock in the installation wallet directory; proof-only actors do not.

Example command sequence:

```text
python -m runtime.client.customer --state-dir STATE lease request \
  --run-id RUN --config CONFIG --registration REGISTRATION_JSON --escrow AMOUNT
python -m runtime.client.customer --state-dir STATE lease authorize \
  --lease-id DEAL_ID --run-id RUN --config CONFIG
python -m runtime.client.customer --state-dir STATE lease fund \
  --lease-id DEAL_ID --run-id RUN --config CONFIG
python -m runtime.client.customer --state-dir STATE lease run \
  --lease-id DEAL_ID --run-id RUN --config CONFIG --work WORK_SPEC
python -m runtime.client.customer --state-dir STATE lease close \
  --lease-id DEAL_ID --run-id RUN --config CONFIG
python -m runtime.client.customer --state-dir STATE lease finalize \
  --lease-id DEAL_ID --run-id RUN --config CONFIG
```

The runtime builds session arguments from retained lease evidence and the
installation config. `--session-args` is available for explicit lab adapters.
Omit `--work` for a zero-work session. Add `--resume` after an interruption; recovery uses the coordinator's
existing state and result queries and blocks when evidence is insufficient.
The `--operation actor` option is an explicit staged-actor boundary used by
the lab; success at that boundary does not mean a lease command completed.

`lease close`, `lease finalize`, and `lease recover` use the configuration and
retained customer evidence. The complete finalize path uses the existing
`distributed_client_close_finalize.ts --finalize-only` actor: it checks the
chain and does not advance lab blocks. Recovery chooses the action from the observed chain height and retained
deployment deadline, then the actor checks the on-chain status and deadline. These contract commands do not
contact the provider.

Withdrawal uses `lease withdraw --lease-id DEAL_ID --run-id RUN --endpoint
ENDPOINT --cell-pubkey CELL_KEY --comms-private-key KEY_PATH --private-state
STATE_FILE`. The provider's signed result is checked against the retained
package. A withdrawal is not a refund or cancellation.

`leases` and `lease status DEAL_ID` show recorded state and unresolved
actions. `lease resolve DEAL_ID ACTION --by OPERATOR --resolution
completed|not_executed --evidence FILE` records operator evidence. A resolution
sets the lease to `ready_to_reconcile`; the actor's authority checks still
apply before a result is accepted or an execution is retried.
