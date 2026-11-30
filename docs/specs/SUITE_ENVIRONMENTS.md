# Suite environments

The host test suites combine pure Python tests, C/OpenSSL/OP-TEE host tests, Node/TypeScript/Noir/Barretenberg checks, and container-backed local chain tests. To avoid Docker-in-Docker or granting test containers access to the host Docker socket, V1 uses **hash-locked host virtual environments** provisioned by one command and checked by `doctor`.

## 1. Environment matrix

| Suite(s) | Python / runtime prerequisites |
| --- | --- |
| `public`, `prc_manifest`, `accountability`, `prc_lease_checks`, full host pytest | `suites` venv built from [`lab/lease_acceptance/environments/suites.lock`](../../lab/lease_acceptance/environments/suites.lock) (`requirements-prc.txt`: `cryptography`, `cbor2`, `pycose`, `pytest`, `ecdsa`) + pinned `bb` for `device_reg` VK checks |
| `scene` | `scene` venv built from [`lab/lease_acceptance/environments/scene.lock`](../../lab/lease_acceptance/environments/scene.lock) (matches the pinned `protected-robot-controller-sim` requirements) |
| Customer HTTPS / RFC 9421 tests | Customer venv built from [`requirements-customer.txt`](../../requirements-customer.txt) (`http-message-signatures`, `cheroot`, `cryptography`, `cbor2`, `pycose`) |
| `ta_host`, `ta_lease` | Host C compiler, OpenSSL headers (`OPENSSL_INCLUDE_DIR`), and OP-TEE TA export kit (`TA_DEV_KIT_DIR`) |
| `aztec_source`, `aztec_native_proofs` | Node `v24.15.0`, `aztec/node_modules`, `noir-execute` `1.0.0-rc.3`, and local Barretenberg CRS |
| `aztec_chain` | All `aztec_source` prerequisites plus Docker (`azteclabs/aztec:6.0.0`) and Foundry Anvil on a disposable local network |
| `ros_expiry` | Controller launcher (`controller-env.sh`: Isaac Sim Python + native ROS 2 Jazzy `prc_interfaces`) |

## 2. Setup and verification

Configure `repository`, `results_root`, and `suites` in your site file (see [`docs/REPRODUCE.md`](../REPRODUCE.md)), then run:

```sh
python3 -m lab.lease_acceptance --site /path/to/site.json suites-env setup
python3 -m lab.lease_acceptance --site /path/to/site.json suites-env status
```

`suites-env setup` creates `<results_root>/suite-envs/suites` and `<results_root>/suite-envs/scene` with `--require-hashes --no-deps` and records the resulting interpreter and launcher paths in `site.json`. `suites-env status` and `doctor` verify the interpreters, native tool versions, and required environment paths before any suite runs.
