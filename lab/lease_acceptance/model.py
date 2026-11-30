"""Scenario and step model for the lease acceptance harness.

A scenario is an ordered list of steps plus an expected outcome. A step is one
operation against one boundary (an actor call, a device probe, a chain read).
Steps exchange data only through named outputs, so a scenario never wires
paths or hashes by hand.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Mapping


class Tier(str, Enum):
    """How much care a step needs.

    LOCAL steps are side-effect free (plans, reads, checks) and may be retried.
    LIVE steps send a transaction, use a wallet, call the TEE, move the
    controller or transfer private material. They run once per run and are
    never retried after they start.
    """

    LOCAL = 'local'
    LIVE = 'live'


class StepFailed(Exception):
    """A step ran and found a problem. ``side_effect`` says whether anything
    may have changed outside the run directory before the failure."""

    def __init__(self, message: str, *, side_effect: bool = False, observed: Mapping[str, Any] | None = None):
        super().__init__(message)
        self.side_effect = side_effect
        self.observed = dict(observed or {})


@dataclass(frozen=True)
class Step:
    """One operation in a scenario.

    ``needs`` names outputs that earlier steps must provide; ``provides`` names
    outputs this step returns. ``run`` receives a :class:`RunContext` and
    returns a mapping containing every name in ``provides``. ``describe``
    returns what the step will do, for ``plan``; it must not touch any system.

    A step that acts and then judges what happened declares ``check``. Then
    ``run`` is the act: it returns the evidence (JSON-able), which the runner
    records before anything is judged. ``check(ctx, evidence)`` is pure: it
    returns the outputs or raises :class:`StepFailed`. A failed check never
    repeats the act: after a harness fix the runner runs only ``check`` again
    on the recorded evidence.
    """

    id: str
    tier: Tier
    boundary: str
    summary: str
    run: Callable[['RunContext'], Mapping[str, Any]]
    needs: tuple[str, ...] = ()
    provides: tuple[str, ...] = ()
    describe: Callable[['RunContext'], Mapping[str, Any]] | None = None
    check: Callable[['RunContext', Mapping[str, Any]], Mapping[str, Any]] | None = None

    def perform(self, ctx: 'RunContext') -> Mapping[str, Any]:
        """Act and judge in one call (tests, dry checks); the runner records the evidence between them."""
        result = self.run(ctx)
        return self.check(ctx, result) if self.check is not None else result

    def with_id(self, new_id: str) -> 'Step':
        return Step(new_id, self.tier, self.boundary, self.summary, self.run,
                    self.needs, self.provides, self.describe, self.check)


@dataclass(frozen=True)
class Outcome:
    """What a scenario must end with, checked against recorded step outputs."""

    expectations: Mapping[str, Any] = field(default_factory=dict)

    def check(self, outputs: Mapping[str, Any]) -> list[str]:
        problems = []
        for key, want in self.expectations.items():
            if key not in outputs:
                problems.append(f'outcome {key}: not recorded')
            elif outputs[key] != want:
                problems.append(f'outcome {key}: expected {want!r}, observed {outputs[key]!r}')
        return problems


@dataclass(frozen=True)
class Scenario:
    name: str
    purpose: str
    steps: tuple[Step, ...]
    outcome: Outcome = Outcome()
    # Scenario-level parameters, available to steps as ctx.params.
    params: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        ids = [s.id for s in self.steps]
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        if dupes:
            raise ValueError(f'scenario {self.name}: duplicate step ids {dupes}')

    def dependency_problems(self) -> list[str]:
        """Every ``needs`` must be provided by an earlier step or a parameter."""
        available = set(self.params)
        problems = []
        for step in self.steps:
            for name in step.needs:
                if name not in available:
                    problems.append(f'step {step.id} needs {name!r}, which no earlier step provides')
            available.update(step.provides)
        for key in self.outcome.expectations:
            if key not in available:
                problems.append(f'outcome expects {key!r}, which no step provides')
        return problems

    @property
    def live(self) -> bool:
        return any(s.tier is Tier.LIVE for s in self.steps)


class RunContext:
    """What a running step can see: site configuration, scenario parameters,
    earlier outputs, its own working directory and the boundary clients."""

    def __init__(self, *, site, params: Mapping[str, Any], outputs: Mapping[str, Any],
                 run_dir, step_dir, boundaries: Mapping[str, Any], dry_run: bool,
                 measure: bool = False):
        self.site = site
        self.params = dict(params)
        self._outputs = dict(outputs)
        self.run_dir = run_dir
        self.step_dir = step_dir
        self.boundaries = boundaries
        self.dry_run = dry_run
        self.measure = bool(measure)

    def get(self, name: str) -> Any:
        if name in self._outputs:
            return self._outputs[name]
        if name in self.params:
            return self.params[name]
        raise KeyError(f'{name!r} is not available to this step')

    def boundary(self, name: str):
        try:
            return self.boundaries[name]
        except KeyError:
            raise KeyError(f'boundary {name!r} is not configured') from None
