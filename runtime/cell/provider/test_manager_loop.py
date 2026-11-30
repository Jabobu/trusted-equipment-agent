from runtime.cell.provider.manager import run_once


def test_run_once_calls_steps_in_order_without_journalling():
    class Store:
        def append(self, *args, **kwargs):
            raise AssertionError('the run loop must not journal')

    class Context:
        store = Store()

    ctx = Context()
    calls = []

    def step(name):
        def run(actual_ctx, *, current_block):
            assert actual_ctx is ctx
            calls.append((name, current_block))
            return [{'status': name}]
        return run

    outcomes = run_once(ctx, current_block=42, steps=[step('admission'), step('opening'), step('settlement')])
    assert calls == [('admission', 42), ('opening', 42), ('settlement', 42)]
    assert outcomes == [{'status': 'admission'}, {'status': 'opening'}, {'status': 'settlement'}]
