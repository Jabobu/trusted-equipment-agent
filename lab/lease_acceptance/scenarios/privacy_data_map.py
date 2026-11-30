"""Privacy / data-map check (PRC-A-DATA-MAP; design/PRIVACY_CHECK.md). Not a lease: read-only scans."""
from ..model import Outcome, Scenario
from ..steps import privacy as P

SCENARIO = Scenario(
    name='privacy_data_map',
    purpose='Search the repositories, the workstation run records and the Jetson for the known values of each '
            'data-map category; no violation and no unreviewed finding (known values only; mined effects deferred)',
    steps=(P.inventory(), P.repository(), P.run_records(), P.jetson(), P.summary()),
    outcome=Outcome({'privacy_violations': 0, 'privacy_unreviewed': 0}),
)
