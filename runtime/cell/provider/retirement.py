"""Retirement decisions using coordinator and chain evidence.

The coordinator adapter normalizes job phases and TA lease states to lower-case
strings.  ``chain.open_status`` returns ``never_opened``, ``opened``, or
``unresolved`` only after reconciling any provider OPEN attempt by hash and
effect. ``chain.available(lease_id)`` verifies availability at the lease's
expected epoch, and ``chain.release_seen(lease_id)`` verifies its release. The
other chain reads return booleans; unknown evidence must not be reported as true.
"""

from protocol.coordinator_control import (
    ERROR_BEGUN, JOB_PHASE_CLOSED, JOB_PHASE_RETIRED, TA_LEASE_CLOSED,
)


def _error(result):
    if isinstance(result, dict) and result.get("ok") is False:
        error = result.get("error")
        return error.get("code") if isinstance(error, dict) else "invalid_reply"
    return None


def _drain_check(observation):
    # Observe does not establish the drain fence or report a drained result.
    return None


def _close_check(observation):
    # Observe does not return the stored terminal receipt.
    return None


def _retire_check(observation):
    if observation.get("job_phase") == JOB_PHASE_RETIRED:
        return {"retired": True}
    return None


def retire_lease(lease_id, generation, coordinator, chain, run_step, clear_slot):
    """Attempt retirement once, returning a status and, where useful, a reason.

    ``run_step(step, payload, check)`` durably journals a coordinator mutation
    and reconciles a previous unfinished intent with ``check(observation)``.
    It returns the result or a coordinator error envelope.  It must not repeat an
    uncertain mutation.  ``clear_slot(lease_id)`` releases the held slot.
    """
    def blocked(reason):
        return {"status": "blocked", "reason": reason}

    def observe():
        result = coordinator.observe(lease_id)
        if not isinstance(result, dict):
            raise ValueError("invalid coordinator observation")
        return result

    def open_status():
        try:
            opened = chain.open_status(lease_id)
        except Exception:
            return None, blocked("OPEN state unavailable")
        if opened == "unresolved":
            return None, blocked("OPEN attempt unresolved")
        if opened not in ("never_opened", "opened"):
            return None, blocked("OPEN state unknown")
        return opened, None

    def finish(opened):
        if opened == "opened":
            if chain.release_seen(lease_id) is not True:
                return {"status": "waiting_release"}
        if chain.available(lease_id) is not True:
            return blocked("Registry availability not verified")
        clear_slot(lease_id)
        return {"status": "retired"}

    def require_closed_if_opened(opened, observation):
        if observation.get("blocked_reason"):
            return blocked(observation["blocked_reason"])
        if (opened == "opened" and
                (observation.get("job_phase") != JOB_PHASE_CLOSED or
                 observation.get("ta_lease_state") != TA_LEASE_CLOSED)):
            return {"status": "waiting", "reason": "opened job is not closed"}
        return None

    opened, failure = open_status()
    if failure:
        return failure
    payload = {"lease_id": lease_id, "generation": generation}
    observation = observe()
    if observation.get("blocked_reason"):
        return blocked(observation["blocked_reason"])
    if observation.get("job_phase") == JOB_PHASE_RETIRED:
        if observation.get("generation") != generation:
            return blocked("retired generation is unknown")
        return finish(opened)
    waiting = require_closed_if_opened(opened, observation)
    if waiting:
        return waiting
    drained = run_step("drain", payload, _drain_check)
    if _error(drained):
        return blocked("drain: " + _error(drained))
    if not isinstance(drained, dict):
        return blocked("invalid drain result")
    if drained.get("status") == "pending":
        return {"status": "pending", "outstanding": drained.get("outstanding")}
    if drained.get("status") != "drained":
        return blocked("invalid drain result")

    def finish_begun(obs):
        if obs.get("blocked_reason"):
            return blocked(obs["blocked_reason"])
        if obs.get("begin_used") is not True:
            return blocked("begin state is unknown")
        if (obs.get("job_phase") == JOB_PHASE_CLOSED and
                obs.get("ta_lease_state") == TA_LEASE_CLOSED):
            return None
        opened_now, failure = open_status()
        if failure:
            return failure
        if opened_now == "opened":
            return {"status": "waiting", "reason": "opened job is not closed"}
        closed = run_step("close", payload, _close_check)
        if _error(closed):
            return blocked("close: " + _error(closed))
        if not isinstance(closed, dict) or not closed.get("terminal_receipt"):
            return blocked("close did not return a terminal receipt")
        return None

    observation = observe()
    if observation.get("blocked_reason"):
        return blocked(observation["blocked_reason"])
    opened, failure = open_status()
    if failure:
        return failure
    waiting = require_closed_if_opened(opened, observation)
    if waiting:
        return waiting
    began = observation.get("begin_used")
    if began is True:
        failure = finish_begun(observation)
        if failure:
            return failure
    elif began is not False:
        return blocked("begin state is unknown")

    opened, failure = open_status()
    if failure:
        return failure
    if opened == "opened":
        waiting = require_closed_if_opened(opened, observe())
        if waiting:
            return waiting
    check_retired = lambda obs: _retire_check(obs) if obs.get("generation") == generation and obs.get("blocked_reason") is None else None
    retired = run_step("retire", payload, check_retired)
    if _error(retired) == ERROR_BEGUN:
        if began is False:
            observation = observe()
            failure = finish_begun(observation)
            if failure:
                return failure
        opened, failure = open_status()
        if failure:
            return failure
        if opened == "opened":
            waiting = require_closed_if_opened(opened, observe())
            if waiting:
                return waiting
        retired = run_step("retire_after_begin", payload, check_retired)
    if _error(retired):
        return blocked("retire: " + _error(retired))
    if not isinstance(retired, dict) or not (retired.get("retired") is True or retired.get("status") == "retired"):
        return blocked("invalid retire result")

    return finish(opened)
