from protocol import provider_api as api


def test_wire_profile_and_bounds():
    assert api.COVERED_COMPONENTS == ("@method", "@authority", "@path", "@query")
    assert api.BODY_COMPONENT == "content-digest"
    assert (api.SIGNATURE_LABEL, api.SIGNATURE_ALGORITHM) == ("sig1", "ecdsa-p256-sha256")
    assert (api.SIGNATURE_MAX_AGE_SECONDS, api.SIGNATURE_CLOCK_SKEW_SECONDS) == (60, 300)
    assert (api.NONCE_BYTES, api.KEY_ID_BYTES, api.MAX_BODY_BYTES, api.MAX_PAGE_SIZE) == (16, 64, 1048576, 50)
    assert api.request_path("api-1") == "/v1/requests/api-1"
    assert api.lease_path("abc/def") == "/v1/leases/abc%2Fdef"


def test_admission_precedence_and_final_vocabulary():
    rules = api.ADMISSION_MESSAGE_PRECEDENCE
    assert len(rules) == 8
    assert rules[0][1] == "admitted"
    assert rules[1][1] == "refused: admission ended"
    assert rules[3][1].startswith("not used:")
    assert rules[4][1] == "refused: package withdrawn"
    assert rules[5][1] == "refused: package expired"
    assert "pending" not in api.FINAL_STATUSES
