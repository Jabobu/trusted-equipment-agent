"""Interfaces between the provider manager and its adapters (S2).

Fixed before the S2 change requests are implemented in parallel, so each
piece builds against the same shapes and host tests can supply fakes:

* S2-2 implements ``ChainReader``, ``SetupMessages`` and ``ActorRunner`` for the
  Jetson, and the manager's run loop, which calls the provider steps in order.
* S2-1 implements ``runtime/cell/provider/opening.py`` with
  ``issue_packages(ctx, *, current_block) -> list[dict]``.
* S2-4 implements ``runtime/cell/provider/settlement.py`` with
  ``watch(ctx, *, current_block) -> list[dict]``.

Each step returns one outcome dict per lease or request it acted on (at
least ``{"lease_id" or "request_hash": ..., "status": ...}``) and records its
own intents and results in the lease journal through ``ctx.store``.

Unknown evidence is never reported as success: a reader that cannot
establish a value returns ``None`` (or the documented "unknown" string) and
the caller blocks or waits.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Protocol, Sequence


class PollInterrupted(Exception):
    """The manager reached a shutdown boundary during a poll."""


def check_poll_stop(ctx):
    stop_requested = getattr(ctx, 'stop_requested', None)
    if stop_requested is not None and stop_requested():
        raise PollInterrupted


@dataclass(frozen=True)
class ChannelState:
    """Public views of one channel at one block (``aztec/contract/src/main.nr``)."""
    block: int
    status: int                      # 0 uninitialized, 1 open, 2 close pending, 3 disputed, 4 finalized
    settled_sequence: int
    latest_receipt_hash: str         # 64 lowercase hex
    final_receipt_hash: str          # 64 lowercase hex, zero before a close or dispute
    challenge_window: int
    deal_terms_commitment: str       # 64 lowercase hex


class ChainReader(Protocol):
    def current_block(self) -> int | None: ...

    # Used by S1-5 admission and retirement.
    def available_at_epoch(self, epoch: str) -> bool | None: ...
    def acceptance_deadline(self, channel_address: str) -> int | None: ...
    def open_status(self, lease_id: str) -> str: ...     # "never_opened" | "opened" | "unresolved"
    def available(self, lease_id: str) -> bool | None: ...
    def release_seen(self, lease_id: str) -> bool | None: ...

    # Added in S2.
    def channel_state(self, channel_address: str) -> ChannelState | None: ...
    def transaction_status(self, tx_hash: str) -> str: ...  # "mined" | "reverted" | "not_found" | "unknown"


class SetupMessages(Protocol):
    def fetch(self, message_type: str) -> list[Mapping[str, Any]]:
        """Unacknowledged inbox deliveries of one type, oldest first, each
        already checked for schema and signature against its own
        ``sender_pubkey`` (``protocol/setup/messages.py``) and carrying the
        inbox ``delivery_id``. Fetching does not acknowledge. Binding a message
        to an expected sender is the consumer's check, not the adapter's."""
        ...

    def ack(self, message_type: str, delivery_id: str) -> None:
        """Acknowledge ``delivery_id``. A consumer acks each delivery only after
        it has durably recorded it (or its refusal), so a crash before the
        record re-delivers the message. Work left unfinished after an ack
        resumes from the lease journal, not from re-delivery."""
        ...

    def post(self, message: Mapping[str, Any]) -> None:
        """Store signed bytes in the outbox. Storing the same signed message
        again is harmless."""
        ...


@dataclass(frozen=True)
class ActorEffect:
    """A local file a step must leave behind, checked after a run and during
    reconciliation (S2-2). ``check`` names a check the runner knows, for
    example ``"exists"`` or ``"json_status:OPEN_ACCEPTED"``."""
    path: str
    check: str = "exists"


@dataclass(frozen=True)
class ActorResult:
    status: str                      # "done" | "failed_nothing_sent" | "blocked"
    sent: Sequence[str] = ()         # transaction hashes the node accepted
    outputs: Mapping[str, str] = field(default_factory=dict)   # effect path -> sha256
    record: Mapping[str, Any] = field(default_factory=dict)    # the actor's result record
    reason: str | None = None


class ActorRunner(Protocol):
    def run(self, lease_id: str, step: str, *, actor: str, args: Sequence[str],
            route: str,                       # "container" | "host"
            transactions: int, account: Mapping[str, str] | None,
            effects: Sequence[ActorEffect] = (), timeout: float = 3600) -> ActorResult:
        """Run one actor for one journalled step, reconciling first if the
        same step has an unresolved intent. Never runs two actors at once."""
        ...


@dataclass
class ProviderContext:
    """What every provider step receives."""
    store: Any                       # runtime.cell.provider.store.Store
    coordinator: Any                 # runtime.cell.provider.control.CoordinatorControlClient
    chain: ChainReader
    messages: SetupMessages
    actors: ActorRunner
    policy: Any                      # runtime.cell.provider.policy.Policy
    config: Mapping[str, Any]        # release paths, cell identity, key paths; never key bytes
    stop_requested: Callable[[], bool] | None = None
    # Process-local scheduling for completed settlement journals.
    settlement_history_cursor: str = ''
    settlement_history_followups: set[str] = field(default_factory=set)
