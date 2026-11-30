from runtime.cell.provider.retirement import retire_lease


LEASE = "ab" * 32


class Coordinator:
    def __init__(self, *observations):
        self.observations = list(observations)

    def observe(self, lease_id):
        assert lease_id == LEASE
        if len(self.observations) > 1:
            return self.observations.pop(0)
        return self.observations[0]


class Chain:
    def __init__(self, opened="never_opened", available=True, released=False):
        self.opened = opened
        self.is_available = available
        self.released = released

    def open_status(self, lease_id):
        assert lease_id == LEASE
        return self.opened

    def available(self, lease_id):
        assert lease_id == LEASE
        return self.is_available

    def release_seen(self, lease_id):
        assert lease_id == LEASE
        return self.released


def observation(begun, phase="job_active", ta="active"):
    return {"begin_used": begun, "job_phase": phase, "ta_lease_state": ta,
            "blocked_reason": None, "in_flight_operation": None, "generation": 1,
            "customer_idle_seconds": None, "ta_pending": None, "cleanup_block": None}


def execute(obs, chain=None, results=None):
    calls, cleared = [], []
    responses = {"drain": {"status": "drained"},
                 "close": {"terminal_receipt": {"receipt": "stored"}},
                 "retire": {"retired": True}, "retire_after_begin": {"retired": True}}
    responses.update(results or {})

    def step(name, payload, check):
        calls.append(name)
        assert payload == {"lease_id": LEASE, "generation": 1}
        return responses[name]

    result = retire_lease(LEASE, 1, Coordinator(*obs), chain or Chain(), step, cleared.append)
    return result, calls, cleared


def test_never_begun_never_opened_clears_slot_after_retirement_and_availability():
    result, calls, cleared = execute([observation(False)])
    assert result == {"status": "retired"}
    assert calls == ["drain", "retire"]
    assert cleared == [LEASE]


def test_begun_closed_never_opened_and_unresolved_open():
    closed = observation(True, "closed", "closed")
    result, calls, cleared = execute([closed])
    assert result == {"status": "retired"}
    assert calls == ["drain", "retire"]
    assert cleared == [LEASE]
    result, calls, cleared = execute([closed], Chain(opened="unresolved"))
    assert result == {"status": "blocked", "reason": "OPEN attempt unresolved"}
    assert calls == [] and not cleared


def test_opened_keeps_slot_until_release():
    closed = observation(True, "closed", "closed")
    result, calls, cleared = execute([closed], Chain(opened="opened"))
    assert result == {"status": "waiting_release"}
    assert calls == ["drain", "retire"]
    assert not cleared
    retired = observation(True, "retired", "closed")
    result, calls, cleared = execute([retired], Chain(opened="opened", released=True))
    assert result == {"status": "retired"}
    assert calls == [] and cleared == [LEASE]


def test_opened_active_job_waits_without_draining_or_closing():
    result, calls, cleared = execute([observation(True)], Chain(opened='opened'))
    assert result == {'status': 'waiting', 'reason': 'opened job is not closed'}
    assert calls == [] and cleared == []


def test_open_lands_after_drain_before_provider_close():
    class ChangingChain(Chain):
        def __init__(self):
            super().__init__()
            self.reads = 0

        def open_status(self, lease_id):
            self.reads += 1
            return 'never_opened' if self.reads == 1 else 'opened'

    result, calls, cleared = execute([observation(True)], ChangingChain())
    assert result['status'] == 'waiting'
    assert calls == ['drain'] and cleared == []


def test_open_lands_before_retire_requires_closed_observation():
    class ChangingChain(Chain):
        def __init__(self):
            super().__init__()
            self.reads = 0

        def open_status(self, lease_id):
            self.reads += 1
            return 'never_opened' if self.reads < 3 else 'opened'

    result, calls, cleared = execute([observation(False)], ChangingChain())
    assert result['status'] == 'waiting'
    assert calls == ['drain'] and cleared == []


def test_open_lands_immediately_before_provider_close():
    class ChangingChain(Chain):
        def __init__(self):
            super().__init__()
            self.reads = 0

        def open_status(self, lease_id):
            self.reads += 1
            return 'never_opened' if self.reads < 3 else 'opened'

    result, calls, cleared = execute([observation(True)], ChangingChain())
    assert result['status'] == 'waiting'
    assert calls == ['drain'] and cleared == []


def test_begun_that_cannot_close_blocks_and_keeps_slot():
    failure = {"ok": False, "error": {"code": "blocked", "message": "pending"}}
    result, calls, cleared = execute([observation(True)], results={"close": failure})
    assert result == {"status": "blocked", "reason": "close: blocked"}
    assert calls == ["drain", "close"]
    assert not cleared


def test_retire_racing_begin_follows_begun_path():
    refused = {"ok": False, "error": {"code": "begun", "message": "begin won"}}
    result, calls, cleared = execute([observation(False), observation(False), observation(True)],
                                     results={"retire": refused})
    assert result == {"status": "retired"}
    assert calls == ["drain", "retire", "close", "retire_after_begin"]
    assert cleared == [LEASE]


def test_pending_drain_and_unknown_chain_never_clear():
    pending = {"status": "pending", "outstanding": ["operation"]}
    result, calls, cleared = execute([observation(False)], results={"drain": pending})
    assert result == {"status": "pending", "outstanding": ["operation"]}
    assert calls == ["drain"] and not cleared
    result, _, cleared = execute([observation(False)], Chain(available=False))
    assert result["status"] == "blocked" and not cleared
    result, _, cleared = execute([observation(False)], Chain(opened="unknown"))
    assert result["status"] == "blocked" and not cleared


def test_replayed_begun_refusal_continues_begun_path():
    refused = {'ok': False, 'error': {'code': 'begun', 'message': 'begin won'}}
    closed = observation(True, 'closed', 'closed')
    result, calls, cleared = execute([closed], results={'retire': refused})
    assert result == {'status': 'retired'}
    assert calls == ['drain', 'retire', 'retire_after_begin']
    assert cleared == [LEASE]
