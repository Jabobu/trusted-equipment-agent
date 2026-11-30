"""Build the signed OpenAcceptedNotice from the cell's OPEN manifest.

The provider manager runs this as ``python -m protocol.setup.open_accepted_notice``
after the open transaction; it writes the notice to ``--out`` and the manager
stores it in its outbox.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from protocol.opening.open_flow import make_open_accepted_notice


def main() -> int:
    parser = argparse.ArgumentParser(prog="open-accepted-notice")
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--private-key-hex", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    manifest = _read_json(args.manifest)
    run = manifest["run"]
    open_state = manifest["open"]
    channel_address = _hex32(manifest["deployed"]["channel_address"], "channel_address")
    tx_hash = _hex32(open_state["open_tx_hash"], "open_tx_hash")
    public_inputs_hash = _hex32(open_state["public_inputs_hash"], "public_inputs_hash")

    message = make_open_accepted_notice(
        run_id=run["run_id"],
        deal_id=_hex32(run["deal_id_hex"], "deal_id"),
        comms_private_key_hex=_private_key_hex(args.private_key_hex),
        channel_address=channel_address,
        tx_hash=tx_hash,
        public_inputs_hash=public_inputs_hash,
    )

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(message, sort_keys=True, separators=(",", ":")) + "\n")

    print("OPEN_ACCEPTED_NOTICE_READY")
    print(f"RUN_ID={run['run_id']}")
    print(f"DEAL_ID={_hex32(run['deal_id_hex'], 'deal_id')}")
    print(f"CHANNEL_ADDRESS={channel_address}")
    print(f"OPEN_TX_HASH={tx_hash}")
    print(f"PUBLIC_INPUTS_HASH={public_inputs_hash}")
    print(f"OPEN_ACCEPTED_NOTICE={out}")
    return 0


def _read_json(path: str) -> dict:
    with Path(path).open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return data


def _private_key_hex(value_or_path: str) -> str:
    path = Path(value_or_path)
    value = value_or_path
    if path.exists():
        data = _read_json(str(path))
        value = data.get("private_key") or data.get("privateKey")
    if not isinstance(value, str):
        raise ValueError("private key must be raw hex or a key JSON path")
    value = value.removeprefix("0x").strip()
    if len(value) != 64 or value.lower() != value or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("private key must be 32-byte lowercase hex")
    return value


def _hex32(value: str, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    value = value.removeprefix("0x").lower()
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError(f"{name} must be 32-byte hex")
    return value


if __name__ == "__main__":
    raise SystemExit(main())
