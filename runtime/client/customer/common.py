"""Input helpers shared by the customer runtime: keys, hex fields and manifests."""

from __future__ import annotations

import json
from pathlib import Path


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


def _last_tx_hash(manifest: dict, label: str) -> str:
    for tx in reversed(manifest.get("aztec_transactions", [])):
        if tx.get("label") == label:
            return _hex32(str(tx["tx_hash"]), "tx_hash")
    raise ValueError(f"manifest has no aztec_transactions entry labeled {label}")
