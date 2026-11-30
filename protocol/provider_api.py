"""Shared wire contract for the provider HTTPS API (S3-2).

This module contains no transport, signature implementation, or provider store
logic. Both peers use these constants and shapes; RFC 9421 processing belongs
to the maintained http-message-signatures library.
"""
from __future__ import annotations

from typing import Literal, TypedDict
from urllib.parse import quote

HEALTH_PATH = "/health"
MESSAGES_PATH = "/v1/messages"
REQUESTS_PATH = "/v1/requests"
LEASES_PATH = "/v1/leases"

SIGNATURE_LABEL = "sig1"
SIGNATURE_ALGORITHM = "ecdsa-p256-sha256"
COVERED_COMPONENTS = ("@method", "@authority", "@path", "@query")
BODY_COMPONENT = "content-digest"
SIGNATURE_PARAMETERS = ("created", "expires", "nonce", "keyid")
SIGNATURE_HEADERS = ("signature-input", "signature")
CONTENT_DIGEST_ALGORITHM = "sha-256"
SIGNATURE_MAX_AGE_SECONDS = 60
SIGNATURE_CLOCK_SKEW_SECONDS = 300
NONCE_BYTES = 16
KEY_ID_BYTES = 64

MAX_BODY_BYTES = 1024 * 1024
MAX_UNACKNOWLEDGED_PER_KEY = 8
MAX_UNACKNOWLEDGED_TOTAL = 512
MAX_PAGE_SIZE = 50
SOCKET_TIMEOUT_SECONDS = 10
MAX_CONCURRENT_HANDLERS = 16

CUSTOMER_MESSAGE_TYPES = frozenset({
    "OpeningRequest", "OpeningAuthorization", "InitDepositNotice", "PackageWithdrawal",
})
PROVIDER_MESSAGE_TYPES = frozenset({
    "OpeningPackage", "OpenAcceptedNotice", "PackageWithdrawalResult",
})

RequestStatus = Literal[
    "received", "pending", "issued", "refused", "withdrawn", "ignored",
    "admitted", "not used",
]
FINAL_STATUSES = frozenset({"issued", "refused", "withdrawn", "ignored", "admitted", "not used"})

# For OpeningAuthorization and InitDepositNotice, evaluate in this order.
# A pair's refusal is only pending detail until a claim, withdrawal or expiry.
ADMISSION_MESSAGE_PRECEDENCE = (
    ("claim includes message and admission admitted", "admitted"),
    ("claim includes message and admission ended", "refused: admission ended"),
    ("claim includes message", "pending: admission in progress or blocked"),
    ("claim excludes message", "not used: the lease was claimed with another message"),
    ("package withdrawn", "refused: package withdrawn"),
    ("package expired", "refused: package expired"),
    ("no issued package", "pending: awaiting issued package"),
    ("otherwise", "pending: latest pair outcome as detail"),
)


class PostMessageResponse(TypedDict):
    request_id: str
    status: RequestStatus


class _OptionalRequestResponse(TypedDict, total=False):
    reason: str
    result: dict[str, str]


class RequestResponse(_OptionalRequestResponse):
    request_id: str
    status: RequestStatus


class LeaseProjection(TypedDict):
    package_state: str
    admission_state: str
    admission_reason: str | None
    slot_held: bool
    open_status: str
    release_seen: bool
    as_of: str
    last_poll: str | None


class LeaseResponse(TypedDict):
    deal_id: str
    messages: list[dict[str, str]]
    projection: LeaseProjection


class LeasesResponse(TypedDict):
    leases: list[LeaseResponse]
    next_cursor: str | None


class HealthResponse(TypedDict):
    ok: Literal[True]


def request_path(request_id: str) -> str:
    """Encode an opaque request ID as one URL path segment."""
    if not request_id or request_id in (".", ".."):
        raise ValueError("invalid request_id")
    return f"{REQUESTS_PATH}/{quote(request_id, safe='')}"


def lease_path(deal_id: str) -> str:
    """Encode an opaque deal ID as one URL path segment."""
    if not deal_id or deal_id in (".", ".."):
        raise ValueError("invalid deal_id")
    return f"{LEASES_PATH}/{quote(deal_id, safe='')}"
