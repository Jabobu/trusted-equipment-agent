# Jetson Normal-World Coordinator

This is the canonical source path for the Jetson Linux coordinator that sits
between the remote client and the Lease Execution TA.

## What It Does

- Exposes a JSON-over-TLS endpoint using only the Python standard library.
- Reuses the C TEEC bridge at
  `runtime/cell/tee/host/tee_helper.c` instead of
  creating a second helper layer.
- Maintains a per-connection session state machine:
  `IDLE -> RECEIPT0_PENDING -> WAITING_FOR_OPEN -> JOB_ACTIVE -> JOB_CLOSING -> IDLE`.
- Stores append-only JSONL job logs under a receipt directory.
- Appends a stub PXE work queue entry whenever a TA receipt is produced.
- Keeps post-open work behind an explicit, cached Aztec OPEN check.
- Requires a connection-local `MFG_COORD_AUTH_V1` client-key
  challenge-response before every state/read/job/work command.

The coordinator does not derive `cell_commitment` or receive the TA salt.
Registration/open actors request a public signed commitment statement through
`tee_helper cellcommitment` outside this JSON session API.

## What It Does Not Do

- Mutual TLS or client certificate authentication. The current protocol uses
  the opening-authorized client P-256 key at the application layer.
- A secure-world proof that the `begin_job` client key is the on-chain-assigned
  client. The current direct Aztec OPEN provider is a normal-world safety gate;
  it is not TA-enforced state and does not defend against compromised Jetson
  root invoking the public TEEC surface directly.
- Raw sensor-data persistence. The current `tee_helper` CLI returns signed receipts, not raw feedback blobs.
- Network-scale multi-process scheduling. The daemon has a process-local lease
  so one Python coordinator process will not let two TLS sessions drive the TA
  at once, but the TA remains the authoritative occupancy boundary.
- Robot simulation: the protected robot controller (or its simulator) is
  reached over ROS 2 by the PRC executor (`prc_lease.py`).
- Attestation evidence invalidation on reconnect/reboot (currently caches per-nonce within a session).

## JSON Line Protocol

Each client request is one UTF-8 JSON object terminated by `\n`. Each server response is also one JSON object terminated by `\n`.

Supported commands:

```json
{"command":"get_pubkey"}
{"command":"attest","nonce":"<64 hex>"}
{"command":"auth_challenge","requested_scopes":["job.begin","job.open"]}
{"command":"auth_response","challenge":"<64 hex>","signature":"<128 hex>"}
{"command":"begin_job","message_type":"InitializationRequest","schema_version":"manufacturing_initialization_request/v1","job_id":"<64 hex>","client_pubkey":"<128 hex>","channel_address":"<Aztec address>","channel_instance_hex":"<hex>","channel_decryption_key":"<64 private hex>","request_counter":1}
{"command":"confirm_open_onchain","request_counter":2}
{"command":"refresh_open_status","request_counter":3}
{"command":"get_local_state","request_counter":4}
{"command":"prc_begin_run", ...,"request_counter":5}
{"command":"prc_dispatch", ...,"request_counter":6}
{"command":"get_prc_pending","request_counter":7}
{"command":"get_prc_result", ...,"request_counter":8}
{"command":"get_state","request_counter":9}
{"command":"confirm_state","client_cosig":"<128 hex>","request_counter":10}
{"command":"abort_pending_prc_receipt","abort_authorization_v1":"<hex>","request_counter":11}
{"command":"close_job","request_counter":12}
```

## Authenticated Session Boundary

The exact pre-authentication allowlist is:

```text
get_pubkey
attest
auth_challenge
auth_response
```

Every other command requires the scope below and the exact next unsigned
64-bit request counter:

| Scope | Commands |
| --- | --- |
| `state.read` | `get_local_state`, `get_state`, `get_prc_pending`, `get_prc_result` |
| `job.begin` | `begin_job` |
| `job.open` | `confirm_state`, `confirm_open_onchain`, `refresh_open_status` |
| `work.submit` | `prc_begin_run`, `prc_dispatch` |
| `work.abort` | `abort_pending_prc_receipt` |
| `job.close` | `close_job` |

The server grants only the intersection of requested scopes and its configured
policy. Counters start at 1 and are consumed before a classified handler runs,
including when that handler later rejects the request. Duplicate, skipped,
non-integer, expired, or unscoped requests fail before TA work.

The coordinator loads a strict `mfg_coord_auth_context_v1` file when
`auth_challenge` is requested. The file is built locally from the exact signed
`OpeningPackage`, `OpeningAuthorization`, and `InitDepositNotice`, plus
independently configured expected Cell/client communications public keys and
the actual server certificate. It pins artifact hashes, run/deal/job/channel,
opening transcript, deal terms, client authorization key, TLS endpoint, and
certificate DER SHA-256. It contains no private key, challenge, response
signature, or bearer credential.

The server returns a fresh random 32-byte challenge for one TLS connection.
The unauthenticated success response contains only the normal `ok` envelope
plus:

```text
auth_schema_version
challenge
context_hash
granted_scopes
issued_at
challenge_expires_at
session_expires_at
initial_counter
transcript_hash
```

It does not disclose the run/deal/job, channel, opening transcript, client
authorization key, certificate hash, expected communications keys, artifact
hashes, or requested scopes. The authorized client supplies the exact scopes
it requested and reconstructs all authority/context fields from its verified
local context and the actual TLS peer certificate.

The client signs a fixed binary `MFG_COORD_AUTH_V1` transcript containing:

```text
domain and u16 version
challenge
server certificate DER SHA-256
opening transcript hash and context hash
length-prefixed run ID
deal ID, job ID, and channel address
authorized client P-256 public key
requested and granted u64 scope masks
issued-at, challenge-expiry, session-expiry, and initial-counter u64 values
```

The challenge is consumed on the first response attempt. Authorization remains
only in the `CoordinatorSession` object and is lost on disconnect. A new TLS
connection must use a new challenge; active-job reconnect/resume is not
implemented. No TLS exporter is required because the actual server certificate
hash and one-use connection-local challenge are both signed.

This is defense in depth against a remote caller that lacks the authorized
client private key. It is not a secure-world trust root. Compromised Jetson
root can replace the context/coordinator or call the public TEEC surface.

The purpose-bound `attest` bridge requires IDLE phase (no active job) and
returns exactly 442 bytes / 884 lowercase hex characters. It is the sole
`MFG_PLATFORM_ATTESTATION_V1` P-256 profile; the challenge and purpose are
validated by the opening/registration actor, and raw device identity is never
returned. See [the installation guide](../../../docs/INSTALL.md).

The authenticated `begin_job` payload is the protocol's **Initialization
Request**. It is sent after the Channel is funded and before protected
execution begins. In addition to the run, job, Client key, and public Channel
instance, it carries the Channel decryption key inside TLS. The coordinator
passes that key to the Cell PXE over standard input. The PXE derives its public
keys, requires them to match the deployed Channel instance, and imports the
secret for later unilateral settlement. The secret is not accepted through a
command-line argument or environment variable and is not returned or written
to public artifacts. A failed import leaves the TA idle and produces no
Receipt0.

`begin_job` remains allowed before on-chain OPEN so the Client can obtain and
co-sign Receipt0 for `Receipt0Ready`. Receipt0 therefore marks both successful
protected-job initialization and successful Cell settlement-key import. After
that Receipt0 co-sign, the
coordinator waits in `WAITING_FOR_OPEN`. `confirm_open_onchain` is the explicit
expensive OPEN gate: it calls the configured provider, verifies `OPEN` for the
current `job_id` / `deal_id`, channel address, and receipt-0 hash, and caches
`OPEN_CONFIRMED` on the session. Provider unavailability, timeout, malformed
output, status mismatch, channel mismatch, or receipt-0 anchor mismatch fails
closed before the TA is called. `refresh_open_status` repeats that explicit
provider read for diagnosis/recovery. Scenario flows should treat
`confirm_open_onchain` as the canonical OPEN gate; `refresh_open_status` is a
diagnostic alias for re-reading the same provider.

`get_local_state` is the cheap heartbeat/local state command. It returns the
coordinator session, cached OPEN state, and TA `getstate` result without
calling the OPEN provider. The historical `get_state` command is retained as a
compatibility alias for this cheap local-state path. `prc_dispatch`,
post-open `confirm_state`, and `close_job` require a
cached, matching `OPEN_CONFIRMED`; they do not refresh Aztec state by default.

The PRC work commands (`prc_begin_run`, `prc_dispatch`, `get_prc_pending`,
`get_prc_result`) are served by the PRC executor in `prc_lease.py`.

`abort_pending_prc_receipt` is the customer-authorized non-earning abort of a
pending operation. The request carries the customer-signed
`abort_authorization_v1` (format in `protocol/abort/pending_abort.py`). The TA
checks the pending state and the authorization; on success it returns a
terminal-class close receipt and an abort acknowledgement, the coordinator
logs `prc_abort_pending_close`, clears local job context, releases the local
execution lock, and returns `state=IDLE` with:

```json
{
  "ok": true,
  "state": "IDLE",
  "job_id": "<64 hex>",
  "status": "ABORTED_PENDING_AND_CLOSED",
  "terminal_receipt": "<ReceiptV2 hex>",
  "terminal_receipt_sha256": "<64 hex>",
  "q9_abort_ack_v1": "<hex>",
  "abandoned_receipt_sha256": "<64 hex>"
}
```

This is local execution recovery and terminal-release material. It is not an
earning settlement receipt and does not by itself make the cell economically
available again.

Successful responses return `{"ok": true, ...}` plus the current session state. Failures return `{"ok": false, "error": "...", "state": "..."}`.

## Running From The Repo

Build and install the existing C helper first, or point the coordinator at a built binary:

```sh
cd runtime/cell/tee/host
make OPTEE_CLIENT_EXPORT=/path/to/optee_client_export
```

Start the server with a TLS certificate and key:

```sh
python3 runtime/cell/coordinator/server.py \
  --host 127.0.0.1 \
  --port 9443 \
  --certfile /path/to/server.crt \
  --keyfile /path/to/server.key \
  --tee-helper ./runtime/cell/tee/host/tee_helper \
  --receipt-dir ./coordinator_runtime/receipts \
  --pxe-queue ./coordinator_runtime/pxe_queue.jsonl \
  --control-socket ./coordinator_runtime/control.sock \
  --activation-dir ./coordinator_runtime/activations \
  --aztec-open-status-command ./aztec/scripts/run_tsx_aztec_runtime.sh \
  --aztec-open-status-script apps/neutral/coordinator_open_status_provider.ts \
  --aztec-node-url "$AZTEC_NODE_URL" \
  --aztec-wallet-alias "$COORDINATOR_AZTEC_WALLET_ALIAS"
```

The direct Aztec provider is preferred for live work. It calls
`apps/neutral/coordinator_open_status_provider.ts`, opens an existing persistent
wallet alias, registers/verifies the channel instance from the required
`channel_instance_hex`, reads `get_status()` and `get_latest_receipt_hash()`,
and accepts only `OPEN` anchored to the final co-signed receipt-0 hash. The
same configuration can be supplied with:

```text
COORDINATOR_AZTEC_OPEN_STATUS_COMMAND
COORDINATOR_AZTEC_OPEN_STATUS_SCRIPT
AZTEC_NODE_URL
COORDINATOR_AZTEC_WALLET_ALIAS
COORDINATOR_OPEN_STATUS_TIMEOUT
COORDINATOR_AUTH_SCOPES
COORDINATOR_AUTH_CHALLENGE_TTL_SECONDS
COORDINATOR_AUTH_SESSION_TTL_SECONDS
```

For live paper evidence, keep the direct provider timeout below the customer
`confirm_open_onchain` request timeout. The current installed contract is a
45s provider timeout, a 60s customer request timeout, and a 300s local
`OpenConfirmed.json` wait.

On Jetson images where `/dev/tee0` and `/dev/teepriv0` are root-only, the
coordinator must either run with direct access to those device nodes or invoke
the helper through a constrained prefix. The prefix is parsed with `shlex` and
executed without a shell:

```text
COORDINATOR_TEE_HELPER_PREFIX="sudo -n"
```

Use that form only with a sudoers rule scoped to
`/opt/manufacturing-cell/bin/tee_helper`; it must not prompt for a password
during live evidence smoke.

The direct Aztec provider is mandatory. File-fed OPEN status and unchecked lab
bypass modes are not supported.

The public-safe default binds loopback. A lab deployment that must accept
connections from the client should explicitly set the bind host and certificate
paths for that network.

## Installed Cell Target Contract

On target, the release launcher (`runtime/cell/installer/jetson_package_coordinator.py`)
runs the coordinator from the versioned release under `/opt/manufacturing-cell` and starts:

```sh
/usr/bin/python3 -m coordinator.server \
  --tee-helper /opt/manufacturing-cell/bin/tee_helper
```

For that install shape, copy the canonical coordinator implementation files
into `/opt/manufacturing-cell/coordinator/`. The helper path can be overridden
with `COORDINATOR_TEE_HELPER`; helper invocation can also be prefixed with
`COORDINATOR_TEE_HELPER_PREFIX` when the service user lacks direct
`/dev/tee*` access.

A direct-provider live run passes stable installed command/script settings as
environment variables, for example:

```text
COORDINATOR_AZTEC_OPEN_STATUS_COMMAND=/opt/manufacturing-cell/aztec/scripts/run_tsx_aztec_runtime.sh
COORDINATOR_AZTEC_OPEN_STATUS_SCRIPT=apps/neutral/coordinator_open_status_provider.ts
COORDINATOR_AZTEC_WALLET_ALIAS=<existing cell wallet alias>
COORDINATOR_OPEN_STATUS_TIMEOUT=45
COORDINATOR_AUTH_SCOPES=state.read,job.begin,job.open,work.submit,work.abort,job.close
COORDINATOR_AUTH_CHALLENGE_TTL_SECONDS=30
COORDINATOR_AUTH_SESSION_TTL_SECONDS=900
```

The coordinator starts without a lease context so identity and attestation
preflight remains available. The provider manager activates each lease's
authorization context through the control socket (`--control-socket`,
`--activation-dir`); there is no file-fed context.

Until a lease is activated, authentication and every classified command fail
closed. The daemon loads and validates the current context when issuing a
challenge. Any context-provider read, parse, validation, or certificate-binding failure
is exposed to an unauthenticated caller only as
`coordinator authorization context unavailable`. The underlying path, run ID,
parse detail, context metadata, and exception are neither returned nor logged.

Before a lease is activated, an operator can run
`runtime.client.coordinator_precontext_probe`. It requires
TLS 1.3, rejects TLS 1.2, pins the signed OpeningPackage certificate and host,
requires `get_pubkey` to report `IDLE`, sends every classified command over the
raw TLS socket to prove authentication rejection before dispatch, and requires
the generic challenge error above. It accepts no client private key and emits
only normalized non-secret results.

The server requires TLS 1.3 support from the local Python/OpenSSL build.
