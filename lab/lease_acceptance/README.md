# Lease acceptance harness

The harness runs real-device lease scenarios across the lab. The workstation
runs the local Aztec v6 chain, the customer wallet and the PRC controller in
Isaac Sim. The cell wallet and OP-TEE run on the Jetson. The workstation
connects to the Jetson over USB-C for SSH and direct Ethernet for ROS 2. See [docs/TESTING.md](../../docs/TESTING.md) and [docs/specs/PROVIDER_RUNTIME.md](../../docs/specs/PROVIDER_RUNTIME.md).

```text
lab/lease_acceptance/
  cli.py, __main__.py   list | doctor | plan | run | approve | resolve | replay
  runner.py             run directories, run index, approvals, tier rules, replay
  model.py              Step, Scenario, Outcome, Tier, RunContext
  site.py               site file loading (all machine-specific values)
  boundaries/           one client per hop: chain, jetson, tee, coordinator, ros_link, controller, actors
  actors/               run_actor.mjs (capture + guards around any actor's main), private_balance.mjs
  steps/                step factories: opening, unopened, chain, balances, availability,
                        session (opening an opened lease), settlement (close, finalize, payout, release),
                        lease (routes each opened-lease factory to its implementation or a planned step)
  scenarios/            one file per scenario, built from steps; common.py holds shared fragments
  requirements_map.json       V1 invariants/requirements, source bindings, evidence claims, and mapped suites
  evidence_map.py       `evidence`: the map assembled from the run indexes (read-only)
  steps/suites.py, scenarios/original_suites.py   the original suites as steps (original_suites_host|lab|device)
  provider_https_check.py   signed HTTPS readiness check of the provider API, run with the customer interpreter
  tests/                host tests (python -m unittest; node --test for actors)
```

## Running

The site file holds every host, path, pin and account; secrets are not in it.
The provider manager receives setup messages through its HTTPS API into its
database inbox. Set
`provider.endpoint_file` to the verified cell-signed endpoint record and
`workstation.python` to the customer interpreter containing the pinned packages;
`customer.state_dir` optionally overrides `<customer.role_root>/customer`.
The lab keeps its file as `site.json` in its results root;
[site.example.json](../config/lease_acceptance/site.example.json) documents each key.

```bash
export LEASE_ACCEPTANCE_SITE=/path/to/site.json JETSON_SSH_PASSWORD=...   # password only if the board uses one
python3 -m lab.lease_acceptance list                 # scenarios and whether every step is implemented
python3 -m lab.lease_acceptance doctor               # read-only check of every hop
python3 -m lab.lease_acceptance plan unopened_cancel # what will run, in order, with tiers
python3 -m lab.lease_acceptance run unopened_cancel  # local steps only; stops before the first live step
python3 -m lab.lease_acceptance approve unopened_cancel --reviewer NAME
python3 -m lab.lease_acceptance run unopened_cancel --live --resume RUN_DIR
python3 -m lab.lease_acceptance replay RUN_DIR       # offline re-check of recorded artifacts and outcome
python3 -m lab.lease_acceptance evidence [--missing|--json]   # V1 evidence map from the run indexes
python3 -m lab.lease_acceptance evidence --strict [--require-step3]   # exit 1 unless every row covers this candidate
python3 -m lab.lease_acceptance evidence --export-step3 RECEIPT --step3-parity PARITY.json --step3-clean-chain CHAIN.json
python3 -m lab.lease_acceptance evidence --import-step3 RECEIPT       # a clean-machine Step 3 receipt for this tree
python3 -m lab.lease_acceptance run original_suites_host      # each host suite once; results in its run index
python3 -m lab.lease_acceptance approve original_suites_chain --reviewer NAME   # clean machine: no Jetson needed
python3 -m lab.lease_acceptance run original_suites_chain --live
```

Approvals, runs and accepted evidence are bound to one candidate identity: the
clean commit and its Git tree, the finalized site digest, the Jetson release
path with both manifest hashes and their derived release ID, the coordinator
image ID and platform, and the chain generation and Registry. A scenario made
only of original suites (`original_suites_chain` on a clean machine) binds the
commit, tree, site, reviewed source pins, selected suites, locked suite
environment and the frozen receipt and runs without a Jetson. Set
`candidate.frozen_receipt` to an external `lease_acceptance_freeze_receipt/v1`
JSON file before running the original suite groups. The freeze names
`source_tree`, optional `commit`, `source_manifest_sha256`,
`dependency_manifest_sha256`, their derived `release_id`, and the
`recipe_sha256` of `integration/prc/dependencies.json`.

Step 3 export uses the host and chain run indexes and the recorded chain
approval. Supply the reviewed parity outcomes as a JSON object with
`source`, `vk`, `contracts`, and `ta_inputs` set to `"passed"`. Supply the
disposable chain record as a JSON object with `throwaway: true` and its
`generation_id`, which must equal the `AZTEC_CHAIN_GENERATION_ID` that the
passed chain run recorded (set it in `suites.env` before the run). The chain
approval must be a `lease_acceptance_approval/v1` for `original_suites_chain`
bound to the candidate tree and commit. Import and evidence reads check the receipt
(`lease_acceptance_step3_receipt/v1`) against the current candidate's source
tree, payload and recipe. Its rows cover the original host and chain suites.

`unopened_cancel` and `unopened_deadline_refund` recover escrow according to
chain state and deadlines without requiring a withdrawal. To withdraw an earlier
run's retained package and customer state:

```bash
python3 -m lab.lease_acceptance plan withdraw_package
python3 -m lab.lease_acceptance run withdraw_package --param from_run=EARLIER_RUN_ID
# After approval, resume the resulting run with --live --resume RUN_DIR.
```

The source run id is retained in the new run index. Retries retain the same
signed withdrawal; a duplicate result may name an earlier deciding withdrawal
and is accepted only with the provider signature and matching run, deal,
package, request and customer key. Withdrawal stops admission and frees the
package allowance when admission has not won; it never refunds escrow,
cancels a channel or closes the TA lease. Escrow recovery does not require
withdrawal: a funded, unopened channel can be cancelled before its acceptance
deadline or refunded after it. After OPEN, only close and settlement apply.

Each run writes `<results_root>/<scenario>/<run_id>/run-index.json` as its
harness record, plus one directory per step. Customer action and lease status
are recorded in the customer runtime database. Actor working files stay in the
role's own directory on the role's own machine (`customer.role_root`,
`jetson.run_dir`, under `lease-acceptance/<run_id>/`); only public results come
back into the run directory.

## Rules the runner enforces

- **Local** steps (plans, reads, checks, public file copies) never change the
  chain, a wallet, the TEE or the controller. They can be fixed and rerun.
- **Live** steps send transactions, use a wallet to sign, call the TEE, move
  the controller or transfer private material. They need `approve` for the
  current candidate (commit, Git tree, site, release, image and chain) on a
  clean worktree (untracked files count). A live failure after a possible side effect stops the run
  for good; start a new run. Side effects are judged from the capture
  directory's forward records, never from the actor's own report. A live
  step that failed with evidence that nothing left the run may run again.
  A live step that was interrupted, or has an intent but no result, is
  UNCERTAIN until `resolve` records what happened. A run that went live is
  pinned to that commit.
- Only one harness process runs at a time per results root. Timeouts stop
  the actor's whole process group and its container, on either machine.
- Every transaction an actor sends is captured durably before it is forwarded
  (`actors/capture.mjs`), so an interrupted send can be reconciled by hash.
  Steps declare the exact number of transactions their actor may send; balance
  reads allow zero.
- Time-sensitive inputs (chain head, attestation freshness) are observed by the
  step that uses them, at the moment it runs.

## Adding a scenario

Compose existing steps in `scenarios/<name>.py`, add the name to
`scenarios/NAMES`, and run `plan`. `plan` fails if a step needs an input no
earlier step provides.

```python
SCENARIO = Scenario(
    name='unopened_cancel', purpose='...', params=TERMS,
    steps=tuple(funded_unopened() + [
        deadline_guard('cancel_window', deadline_from='acceptance_deadline', mode='before'),
        unopened_recovery('cancel', action='cancel'),
        advance_l1_finality('finalize_cancel', block_from='cancel_block'),
        read_balance('balance_after_cancel', role='customer', expect='escrow_amount'),
    ]),
    outcome=Outcome({'balance_after_cancel': 1000, 'cancel_status': 'CANCELLED_UNOPENED'}),
)
```

## Adding a step

Add a factory to the matching `steps/` module. For an Aztec actor use
`actor_step(...)`: give the role, the actor module, its arguments, the exact
transaction count, what it needs and provides, and a `collect` that checks the
actor's output status and keeps public files with `keep_public`. Anything that
opens the cell wallet runs in the Jetson's isolated actor container (the
default); only TEE steps that open no wallet use `container=False`. Change an
existing step rather than copying it. Steps in `steps/lease.py` declared with
`planned_step` show `implemented: no` in `plan`; the CLI refuses a live run
that contains one.

## Tests

```bash
python3 -m unittest discover -s lab/lease_acceptance/tests -t .
node --test lab/lease_acceptance/tests/test_capture.mjs     # Node v24.15.0
```

The provider manager's site configuration also needs a `provider` object:
`registry_address`, `cell_commitment`, `policy_file`, `opening_manifest`,
`registration_bundle`, and `package_lifetime_blocks`. Paths
are absolute Jetson paths; identities are public values. The verification-key
whitelist is not configured: it is always `<jetson.release_dir>/aztec/data/vk_whitelist.json`,
because the manager's actor containers mount only the active release; a
`provider.vk_whitelist` naming any other path is refused. `poll_seconds` and
`store_dir` are optional (the latter defaults to `jetson.run_dir/provider/store`).
The harness creates a lab policy copy outside the provider store. For normal
scenarios it sets `customer_grace_blocks` to at least 4096: the existing
customer finalizers advance about eleven blocks and this leaves substantial
room for proving and other lab traffic. The provider-close scenario uses a
300-second idle time and a two-block grace; it observes the resulting close
before advancing the challenge window. The site must also name
`cell.private_state`, `cell.comms_private_key`, `cell.comms_public_key`, and the
cell account address. These are paths or public identities, not key bytes.

### Lab provider configuration and policy

The `provider` object in the example site supplies public identities and
Jetson paths to `services up`. `registry_address` and `cell_commitment` identify
this registered cell. `policy_file` is the source policy on the Jetson;
`opening_manifest` and `registration_bundle` are the
corresponding public files on the Jetson. `package_lifetime_blocks` is the
opening package lifetime in L2 blocks; the example uses 100. The optional
`store_dir` is the persistent provider store on the Jetson (default:
`jetson.run_dir/provider/store`); `poll_seconds` is the manager poll interval
in seconds (default: 5). The `cell.private_state` and cell comms key paths in
the site are also on the Jetson. By contrast, `cell.registration_manifest` is a
public file on the workstation. Replace
all example paths and identities with those for the installed release and
registered cell.

Copy [provider-policy.lab.example.json](../config/lease_acceptance/provider-policy.lab.example.json)
to the Jetson as `provider.policy_file`. Its class id is the lab escrow token
class reported by `aztec/scripts/lab_escrow_token_class_id.mjs`. Each lease
deploys a new token address, so the policy
accepts its contract class, not an individual token address. The template is
for this lab's scenarios and is not a production policy:

- `version` 1 selects the policy schema. `allowed_scopes` grants the six
  coordinator commands used by the scenarios; `allowed_prc_scope_mask` 3
  permits both PRC operations A and B.
- `min_escrow` and `max_escrow` are both 1000; `min_transitions` and
  `max_transitions` are both 100. These match `TERMS` and `OPENED_TERMS` in
  `scenarios/common.py`. Set `min_challenge_window_blocks` to 3 in
  the deployed lab policy to match their challenge window.
- `deadline_margin_blocks` 42 reserves L2 blocks for opening and inclusion;
  `setup_timeout_blocks` 47 stops setup closer to the deadline. The opened
  scenarios use a 100-block acceptance window.
- `idle_time_seconds` 900 is the normal idle period before the provider closes
  an inactive job. `customer_grace_blocks` 4096 gives the customer time to
  settle before the provider acts. The provider-close scenario's lab policy
  copy instead uses 300 seconds and a two-block grace, as described above.
- `accepted_token_classes` contains the permitted lab token contract class id;
  it must be updated when the accepted token code changes.
