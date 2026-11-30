# Lab response-loss relay

`python -m runtime.cell.tee.ta.prc.tests.loss_relay` runs the test-only ROS relay. It forwards the real controller request, retains the returned bytes locally, and intentionally withholds one selected EXECUTE response. It has no signing key or TA interface. Run it only as part of a coordinated test with a separately pinned controller and a fresh evidence directory.

`python -m unittest runtime.cell.tee.ta.prc.tests.test_loss_relay` tests relay behavior without ROS or a device. A local unit test does not establish actual network response loss, controller execution, or TA state.

## Recovery after an unanswered dispatch

The documented recovery when a dispatch may have reached the controller but
no response came back is the customer's non-earning pending abort,
`ManufacturingClient.abort_pending_prc(evidence_rejected=False)`
(`runtime/client/coordinator_client.py`). On the same authenticated session
it reads the TA's protected pending statement (`get_prc_pending`), checks the
job, origin, previous receipt and sequence against the customer's own
confirmed chain, and signs reason EVIDENCE_UNAVAILABLE with the TA-reported
command digest. The TA stores a terminal receipt with zero command and
evidence digests and no customer co-signature, closes the job and requires a
new controller boot. Nothing is resent and nothing can be claimed with the
terminal receipt. The coordinator stays blocked until it is restarted.

The lab exercises this path with `lab_withhold_response` (the coordinator
launcher's opt-in `lab_withhold_observer`) and the customer session's
`--prc-response-loss JOURNAL_DIR` (`runtime/client/prc_response_loss.py`),
which aborts only after the lab's exact loss error and the customer's
explicit `GIVE_UP_WAITING` decision.
