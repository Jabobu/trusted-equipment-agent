# Backup and offline verification

Use this procedure for an ordinary quiescent backup followed by verified service resume, or for the chain-inclusive cold capture before a fresh installation. Verify each set offline in a separate scratch directory on its owning host. [Service control](INSTALL.md)

| Site key | Default destination | Use |
| --- | --- | --- |
| `workstation.backup_root` | Sibling `<workstation.root>-backups` | Workstation customer and simulated controller sets |
| `chain.backup_root` | `<workstation.backup_root>/chain` | Chain-generation captures and guarded unclean recovery |
| `jetson.backup_root` | Sibling `<jetson.root>-backups` | Cell credentials and normal-world state |

All backup and scratch paths must resolve outside the active and proposed role roots and outside the chain generation. Reject unsafe symlinks and any source/destination overlap. Keep verification scratch disjoint from both the capture and the live inputs.

> **Custody boundary.** Keep Jetson-private and workstation-private backup sets separate and on their owning host. The provider store and database may contain cell private state and terminal ticket randomness; never copy them to the workstation or publish backups, manifests, or inventories. Use `umask 077` (directories `0700`, secret files `0600`). Never include OP-TEE secure-storage files in a restorable backup set.

## 1. State inventory

Before stopping services, list the exact paths from your site's `site.json` and `manager-config.json`:

| Host & path | Contents | Classification & handling |
| --- | --- | --- |
| Jetson `<jetson.root>/data/provider/state/provider.sqlite` | Provider manager journal, inbox/outbox, slot, availability, projections | Private. Capture with the SQLite backup API while stopped (Section 2). Do not discard non-empty sidecars. |
| Jetson `<jetson.root>/data/provider/store/` | Provider artifact tree and `install.json` | Private. Preserve relative layout and reconcile with the database before any restore. |
| Jetson `<jetson.root>/config/manager-config.json` & effective lab policy | Effective manager config and policy | Config is private; retain alongside the source policy. |
| Jetson coordinator state under `<jetson.root>/data/coordinator/` including `activations/` & `receipts/` | Coordinator activation and receipt stores | Private. Separate from SQLite; reconcile against TA state and chain before reuse. |
| Jetson per-instance coordinator data (`prc-archive/`, `pxe_queue.jsonl`, `config.json`) | Per-instance operation archive, append-only PXE queue, and launch config | Private. Retain together with activations and receipts; never substitute an older archive. |
| Jetson credentials & wallet (`cell.private_state`, `cell.comms_private_key`, `provider.api_private_key`, `jetson.coordinator.tls_key`, `<jetson.root>/data/aztec/`, private admission witness) | Cell keys, TLS keys, wallet state, and registration witness | Private. Preserve modes and ownership. Treat as historical custody evidence, never permission to rewind epochs or sequences. |
| Public identity & configuration files (`opening_manifest`, admission certificate, `ProviderEndpoint`, public keys/certs, policy, DDS profiles, PRC manifest) | Public pins and configuration | Retain exact versions alongside the private set. |
| Workstation `site.json` & `<results_root>/services.json` | Site configuration and historical service records | Private. Never treat old PIDs in `services.json` as live state. |
| Workstation `data/customer/`, `keys/customer/`, `keys/robot/` and configured wallet/PXE paths | Customer lease journal, both wallet stores and the role credentials | Private. Capture while the writers are stopped. |
| Cold capture of workstation `chain.stack_root` (`anvil/state.json`, `aztec/node/`, `aztec/guarded-generation/journal.json`) | Persistent local chain state | Private lab state. Capture only after a confirmed clean node stop (`journal.json` state `clean`, no `owner.lock`) and Anvil exit. In the role layout it is `<workstation root>/data/chain/stack`; capture only that generation and the chain's own records beside it (`anvil.pid`, `anvil-*.log`), never the rest of `data/`. |

## 2. Quiesce and capture

Start the checker with the services running and intake open. Give it the authoritative site, expected candidate, release pins and both outside-root destinations. Acquire one operational exclusion lock across the entire window before changing service state. Use the `RunLock(site)` convention (`<results_root>/.lock`) and fence both active and proposed launch roots for a cutover. Call the underlying service and chain operations under the lock to avoid nested CLI locking. Retain the fence on a failed inspection or capture.

1. **Record the starting state.** Record the effective site and release, image and platform, mounts and volumes, service units and ACL grant. For a cold capture, record the L1 checkpoint and L2 checkpoint for the exact chain generation, as well as the daemon unit/configuration and image inventory. Verify an empty slot, no open or settling lease, no installed coordinator lease context, and no unresolved transactions or work.
2. **Pause and stop the writers.** Pause and verify provider intake. Stop customer writers, provider manager, coordinator and controller cleanly. For the chain-inclusive capture, stop the Aztec node first, verify the generation journal is `clean` and `owner.lock` is absent, then stop Anvil and confirm its actual exit. Retain the chain's generation, checkpoint, genesis and tool/source identity records.
3. **Verify exclusion before and after capture.** Inspect processes, open file descriptors (including `/dev/tee0` holders and database/state writers), container binds and processes, supervisor/systemd units, scheduled restarts and provider/coordinator listeners. Inspect writers outside the active root as well. For each pass, exempt only a process with **both** empty `/proc/PID/cmdline` and kernel state `Z`. Record PID, PPID and comm for each exempt zombie. An empty command line alone is insufficient. Fail the capture if a writer is present or an inspection fails.
4. **Capture on each owning host.** Under `umask 077`, copy the allowlisted, quiescent trees to a new owner-only destination. Refuse unsafe symlinks and record omitted sockets and transients. Keep the cell's guard, journal, coordinator archive/queue, activations, receipts, private state and configuration together. For a cold capture, include the exact stopped chain generation and only the required chain-owned sibling records. Treat saved PID, service and container records as historical evidence.
5. **Snapshot SQLite with the backup API.** On the Jetson, as the provider owner, run the release's database backup helper. It creates a mode-`0600` snapshot, checks integrity and foreign keys, refuses overwrite and fsyncs.

   ```sh
   python3 -I -S "$RELEASE_DIR/runtime/cell/provider/launch.py" \
     runtime.cell.provider.db backup \
     --db "$PROVIDER_DB" --to "$CELL_BACKUP/provider.sqlite"
   ```

   Set `RELEASE_DIR`, `PROVIDER_DB` and `CELL_BACKUP` to the audited release, stopped provider database and new cell backup directory. Use the SQLite backup API for other SQLite stores included in the capture. Inspect sidecars on the stopped sources and investigate nonempty sidecars before proceeding. Verify the provider journal and the copied inventories in scratch before lifting exclusion.

## 3. Offline verification in scratch

Run verification separately on each host in a new owner-only scratch directory disjoint from the live tree, the backup, and the manifest, using [`lab/lease_acceptance/verify_backup.py`](../lab/lease_acceptance/verify_backup.py):

```sh
umask 077
python3 -m lab.lease_acceptance.verify_backup manifest --root <backup-dir> > <private-manifest.json>
cp -a <backup-dir> <new-scratch-dir>
python3 -m lab.lease_acceptance.verify_backup verify \
  --root <new-scratch-dir> \
  --manifest <private-manifest.json> \
  --db <new-scratch-dir>/provider.sqlite
```

Omit `--db` for sets without `provider.sqlite` (for example the workstation set).

- Expected output with `--db`: `inventory, SQLite integrity, foreign keys and provider journals: ok`.
- Expected output without `--db`: `inventory: ok`.
- `verify_backup` hashes every regular file, checks file and directory modes, rejects symlinks and special files, refuses non-empty rollback journals or WAL/SHM sidecars, runs `PRAGMA integrity_check` and `PRAGMA foreign_key_check`, and decodes every provider journal row in sequence read-only.
- Also compare the backup manifest against a source manifest taken during the same stopped window for regular-file trees (the SQLite API snapshot is checked via `verify --db`, as its bytes may differ from the live file).

## 4. Verified resume and cold capture handoff

For an ordinary verified backup, keep the active source trees in place. After both copies and the repeated writer checks pass, resume the same reviewed site and release through the normal service control path. If the chain was stopped, use the guarded resume for the same generation. It validates genesis and source/tool identity, existing binds, the L1 checkpoint and contract code, L2 anchor/checkpoint, database versions and blob store. It starts and checks L1, corrects guarded clock skew, then starts L2 from the clean journal. Check the resumed services, journals and endpoint with intake paused. Record the measured resume and reopen intake only after readiness passes.

For a chain-inclusive cold capture before a fresh install, retain the old trees for read-only historical access and keep their launches fenced. Record the verified scratch-copy result and hand off the stopped generation and exact pins. A verified capture establishes backup integrity. Recovery still requires reconciliation against the current authoritative state.

## 5. Recovery boundary

1. Establish service quiescence and writer exclusion again before any restore.
2. Reconcile against the current Lease Execution TA state, coordinator evidence, provider journal, wallets and on-chain `DeviceRegistry` and `ManufacturingChannel` state. Keep exactly one installation active.
3. Preserve receipt sequences, availability epochs and settlement tickets. Leave OP-TEE secure storage in place. Stop for owner review on any divergence or authoritative new write, including a wallet transaction, registration or lease-side TA change.
