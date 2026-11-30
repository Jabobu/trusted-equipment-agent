import pytest

from .recovery import recover_session


@pytest.mark.parametrize('step,state,result,options,expected', [
    ('begin', {'state':'IDLE'}, None, {}, ('retry', None)),
    ('begin', {'state':'RECEIPT0_PENDING'}, None, {}, ('blocked','receipt0_unavailable')),
    ('begin', {'state':'IDLE', 'terminal_receipt':'x'}, None, {}, ('blocked','begin_state_unexpected')),
    ('receipt0_cosign', {'state':'RECEIPT0_PENDING','job_id':'a'}, None, {}, ('retry',None)),
    ('receipt0_cosign', {'state':'JOB_ACTIVE','job_id':'a'}, None, {}, ('done',None)),
    ('receipt0_cosign', {'state':'JOB_ACTIVE','job_id':'b'}, None, {}, ('blocked','receipt0_confirmation_unknown')),
    ('confirm_open', {'open_confirmed':True}, None, {}, ('done',None)),
    ('confirm_open', {'state':'WAITING_FOR_OPEN','open_confirmed':False}, None, {}, ('retry','repeat_open_chain_check')),
    ('confirm_open', {'state':'IDLE','open_confirmed':False}, None, {}, ('blocked','open_confirmation_unknown')),
    ('work', {}, {'status':'completed','payload':'signed'}, {}, ('verify_result',None)),
    ('work', {}, {'status':'in_progress'}, {}, ('wait','operation_in_progress')),
    ('work', {}, {'status':'pending_abort'}, {}, ('wait','operation_in_progress')),
    ('work', {}, {'status':'unknown'}, {}, ('blocked','operation_outcome_unknown')),
    ('report_cosign', {'receipt':'a'}, None, {'receipt_matches':True}, ('done',None)),
    ('report_cosign', {'receipt':'a'}, None, {'receipt_unsigned':True}, ('retry',None)),
    ('report_cosign', {}, None, {}, ('blocked','receipt_confirmation_unknown')),
    ('abort', {}, {'status':'ABORTED_PENDING_AND_CLOSED','terminal_receipt':'x'}, {}, ('verify_result',None)),
    ('abort', {}, {'status':'unknown'}, {}, ('blocked','abort_outcome_unknown')),
    ('close', {'state':'IDLE','terminal_receipt':'x'}, None, {}, ('done',None)),
    ('close', {'state':'IDLE'}, None, {'terminal_in_store':True}, ('done',None)),
    ('close', {'state':'JOB_ACTIVE','operation_in_flight':None}, None, {}, ('retry',None)),
    ('close', {'state':'JOB_ACTIVE','operation_in_flight':'x'}, None, {}, ('blocked','close_outcome_unknown')),
])
def test_recovery_table(step, state, result, options, expected):
    decision = recover_session(step, {'job_id':'a'}, state, result, **options)
    assert (decision.outcome, decision.reason) == expected


def test_blocked_and_unavailable_precede_all_steps():
    assert recover_session('work', {}, {'blocked':True, 'blocked_reason':'fenced'}, {'status':'completed'}).reason == 'coordinator_blocked: fenced'
    assert recover_session('begin', {}, None).reason == 'session_unavailable'
