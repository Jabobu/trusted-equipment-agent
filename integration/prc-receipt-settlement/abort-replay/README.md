# Separate host abort replay

These are synthetic-key, host-emulated GP/controller artifacts from a separate
unfunded loopback TLS run. They are not bytes from the funded strict run and do
not establish physical motion, actual OP-TEE behavior, chain status or hardware
attestation. The command/evidence test public keys derive from published fixture
scalars 72 and 71; the customer and receipt issuer are also test identities.

From the repository root, set `PRC_SCENE_DIR` to the clean published controller
checkout pinned by `integration/prc/dependencies.json`, install the host PRC and
legacy Python dependencies, and run:

```sh
PYTHONPATH="$PWD" python3 integration/prc-receipt-settlement/abort-replay/verify.py
```

The offline verifier checks the customer abort signature, issuer signatures on
Receipt0, A, the unaccepted B proposal, terminal and acknowledgment, the
customer signatures on Receipt0 and A, B's signed intent and binding, original
B command/report signatures and digests, and the authorization/acknowledgment
and confirmed-predecessor hash joins. It is not a motion-conformance or object
delivery assessment. The complete B request, report and proposed receipt are
retained byte-for-byte. The event log records A's exact confirmation replay and
the non-earning abort after an injected append failure and a lost consumed reply.

The host actor source for this replay has SHA-256
`7321c1b5e170e458a270e235eafa7057601069440597520a23fab936e63ccd4d`.
The separately funded run and its narrower retained abort evidence are described
in the Stage D record.
