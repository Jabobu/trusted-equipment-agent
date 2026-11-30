# PRC execution runtime

The [manifest](../../integration/prc/dependencies.json) pins the separate published
scene and selects the v3 lease binding. `python -m runtime.prc.setup
--source-only` verifies source independently of deployment, and
`python -m runtime.prc.lease_policy` generates the v3 lease profile from the
pinned scene.

The coordinator's executor uses `transport.py` to reach the controller over the
pinned DDS profile, and the customer checks each dispatched operation with
`verification.verify_leased_pair`. See [docs/ARCHITECTURE.md](../../docs/ARCHITECTURE.md)
and [docs/NETWORK.md](../../docs/NETWORK.md) for scope, deployment, and trust limits.
