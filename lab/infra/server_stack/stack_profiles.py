"""Pins of the local Aztec v6 network (``local_v6_stack.py``)."""
PROFILES = {
    "v6": {
        "version": "6.0.0", "env_prefix": "LOCAL_V6",
        "image": "azteclabs/aztec:6.0.0@sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d",
        "image_digest": "sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d",
        "amd64_manifest": "sha256:2621d097dc4784911cf307441f49ceef9fd390ac47d35f0ab4c9caef8192d459",
        "arm64_manifest": "sha256:ba5008442753965dba3f6cc61785cf1a9595c6d3b4d63d189963bf917c96af52",
        "lock_sha256": 'bcc718d6a1414c1a10d63d4f0ecfa05cbc99ecd072e1c84e1cc577b44bfcd589',
        "state_name": "server_stack_v6", "container": "lease-execution-aztec-v6",
        "ports": (18545, 18080),
        "packages": ["@aztec-labs/" + n for n in ("accounts", "aztec.js", "ethereum", "kv-store", "noir-contracts.js", "pxe", "wallets")] + ["@aztec-foundation/bb.js", "@aztec-foundation/noir-noir_js"],
    },
}
