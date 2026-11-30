from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from protocol.opening.coordinator_auth import canonicalize_scopes


def _nonnegative(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a nonnegative integer")
    return value


@dataclass(frozen=True)
class Policy:
    version: int
    allowed_scopes: tuple[str, ...]
    allowed_prc_scope_mask: int
    min_escrow: int
    max_escrow: int
    min_transitions: int
    max_transitions: int
    accepted_token_classes: tuple[str, ...]
    deadline_margin_blocks: int
    setup_timeout_blocks: int
    idle_time_seconds: int
    min_challenge_window_blocks: int
    customer_grace_blocks: int

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> Policy:
        fields = {
            "version", "allowed_scopes", "allowed_prc_scope_mask", "min_escrow", "max_escrow",
            "min_transitions", "max_transitions", "accepted_token_classes",
            "deadline_margin_blocks", "setup_timeout_blocks", "idle_time_seconds",
            "min_challenge_window_blocks", "customer_grace_blocks",
        }
        if not isinstance(value, Mapping) or set(value) != fields:
            raise ValueError("policy fields are not exact")
        if type(value["version"]) is not int or value["version"] != 1:
            raise ValueError("unsupported policy version")
        scopes = canonicalize_scopes(value["allowed_scopes"])
        if type(value["allowed_prc_scope_mask"]) is not int or value["allowed_prc_scope_mask"] not in (1, 2, 3):
            raise ValueError("allowed_prc_scope_mask must select PRC operations A and/or B")
        classes = value["accepted_token_classes"]
        if (not isinstance(classes, list) or not classes or
                any(not isinstance(item, str) or
                    not re.fullmatch(r"(?:0x)?[0-9a-fA-F]{64}", item)
                    for item in classes)):
            raise ValueError("accepted_token_classes must be a nonempty list of 32-byte hex values")
        classes = ["0x" + item.removeprefix("0x").lower() for item in classes]
        if len(set(classes)) != len(classes):
            raise ValueError("accepted_token_classes must be unique")
        numbers = {name: _nonnegative(value[name], name) for name in (
            "min_escrow", "max_escrow", "min_transitions", "max_transitions",
            "deadline_margin_blocks", "setup_timeout_blocks", "idle_time_seconds",
            "min_challenge_window_blocks", "customer_grace_blocks",
        )}
        if (numbers["min_escrow"] > numbers["max_escrow"] or
                numbers["min_transitions"] > numbers["max_transitions"]):
            raise ValueError("policy minimum exceeds maximum")
        return cls(1, scopes, value["allowed_prc_scope_mask"], accepted_token_classes=tuple(classes), **numbers)

    @classmethod
    def from_file(cls, path: str | Path) -> Policy:
        with Path(path).open(encoding="utf-8") as handle:
            return cls.from_dict(json.load(handle))

    def bounds(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "allowed_scopes": list(self.allowed_scopes),
            "allowed_prc_scope_mask": self.allowed_prc_scope_mask,
            "min_escrow": self.min_escrow,
            "max_escrow": self.max_escrow,
            "min_transitions": self.min_transitions,
            "max_transitions": self.max_transitions,
            "accepted_token_classes": list(self.accepted_token_classes),
            "deadline_margin_blocks": self.deadline_margin_blocks,
            "setup_timeout_blocks": self.setup_timeout_blocks,
            "idle_time_seconds": self.idle_time_seconds,
            "min_challenge_window_blocks": self.min_challenge_window_blocks,
            "customer_grace_blocks": self.customer_grace_blocks,
        }

    def setup_expired(self, *, current_block: int, acceptance_deadline: int) -> bool:
        _nonnegative(current_block, "current_block")
        _nonnegative(acceptance_deadline, "acceptance_deadline")
        return acceptance_deadline - current_block <= self.setup_timeout_blocks
