"""The mapped original suites (workplan step E6), one scenario per environment.

``original_suites_host`` runs only LOCAL steps: ``run original_suites_host``
executes every suite once, with no approval. ``original_suites_lab`` needs the
chain and the controller's ROS environment and runs like a live lease
(``approve``, then ``run --live``); ``original_suites_chain`` and
``original_suites_controller`` are its two halves, for when the environments
cannot be up together. The real-TA refusal check is the lease
scenario ``forged_intent_refused`` (E6-1 as amended), not a suite.

The suites and what each covers are listed in ``requirements_map.json``; the
``evidence`` command reads their results back from the run indexes.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..model import Outcome, Scenario
from ..steps.suites import original_suite, output_name

TABLE = Path(__file__).resolve().parents[1] / 'requirements_map.json'
GROUPS = {
    'original_suites_host': ('host',),
    'original_suites_lab': ('chain', 'controller'),
    # The same suites one environment at a time: the chain suite needs a throwaway
    # network with the lab chain down, the ROS suite the lab controller host.
    'original_suites_chain': ('chain',),
    'original_suites_controller': ('controller',),
}
PURPOSES = {
    'original_suites_host': 'Run each mapped original host suite once and record its result (no device, no chain)',
    'original_suites_lab': 'Run the mapped original suites that need the local chain or the controller ROS environment once',
    'original_suites_chain': 'Run the mapped original suites that need a disposable real-proof chain once',
    'original_suites_controller': 'Run the mapped original suites that need the controller ROS environment once',
}


def suite_specs() -> list[dict]:
    return json.loads(TABLE.read_text())['suites']


def build(name: str) -> Scenario:
    specs = [s for s in suite_specs() if s['needs'] in GROUPS[name]]
    return Scenario(name=name, purpose=PURPOSES[name], steps=tuple(original_suite(s) for s in specs),
                    outcome=Outcome({f'{output_name(s["id"])}_passed': True for s in specs}))


SCENARIOS = {name: build(name) for name in GROUPS}
