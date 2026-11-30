from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Mapping

from protocol.opening.coordinator_auth import build_authorization_context

from .policy import Policy

MAX_ADMISSION_MESSAGE_BYTES = 1024 * 1024


@dataclass(frozen=True)
class IssuedPackage:
    package: Mapping[str, Any]
    expected_run_id: str
    expected_deal_id: str
    expected_cell_comms_pubkey: str
    expected_client_comms_pubkey: str
    coordinator_certificate_pem: str
    cell_address: str


class AdmissionError(ValueError):
    pass


def prepare_admission(
    issued: IssuedPackage,
    authorization: Mapping[str, Any],
    notice: Mapping[str, Any],
    policy: Policy,
) -> dict[str, Any]:
    """Validate signed messages against the provider's issued package."""
    for name, message in (("package", issued.package),
                          ("authorization", authorization), ("notice", notice)):
        if not isinstance(message, Mapping):
            raise AdmissionError(f"{name} must be an object")
        try:
            encoded = json.dumps(message, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, UnicodeError) as exc:
            raise AdmissionError(f"{name} is not a JSON object") from exc
        if len(encoded) > MAX_ADMISSION_MESSAGE_BYTES:
            raise AdmissionError(f"{name} is too large")
    if not isinstance(issued.cell_address, str) or not issued.cell_address:
        raise AdmissionError("cell address is missing")
    context = build_authorization_context(
        issued.package, authorization, notice,
        expected_run_id=issued.expected_run_id,
        expected_deal_id=issued.expected_deal_id,
        expected_cell_comms_pubkey=issued.expected_cell_comms_pubkey,
        expected_client_comms_pubkey=issued.expected_client_comms_pubkey,
        coordinator_certificate_pem=issued.coordinator_certificate_pem,
        # No generated_at: the context is dated from the signed InitDepositNotice,
        # as the customer builds it, so both sides derive the same context_hash.
        # The provider's clock at admission is not something the customer can know.
    )
    package = issued.package
    return {
        "authorization_context": context.to_dict(),
        "allowed_scopes": list(policy.allowed_scopes),
        "terms_commitment": context.deal_terms_commitment,
        "commitment_inputs": {
            "registry_root": package["registry_root"],
            "admission_profile_commitment": package["admission_profile_commitment"],
            "device_binding_commitment": package["device_binding_commitment"],
            "cell_commitment": package["cell_commitment"],
            "availability_epoch_snapshot": package["availability_epoch_snapshot"],
            "opening_authorization_commitment": authorization["opening_authorization_commitment"],
            "cell_address": issued.cell_address,
        },
        "policy_bounds": policy.bounds(),
    }
