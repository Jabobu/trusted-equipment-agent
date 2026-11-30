"""Boundary clients: the only harness code that talks to a machine or service.

Each boundary covers one hop of the lab:

* ``chain``      local Aztec v6 node and its L1 (Anvil) on the workstation
* ``chain_stack`` starting, recovering and stopping that chain (``lab up``)
* ``jetson``     the Jetson over the USB-C SSH link
* ``tee``        OP-TEE on the Jetson, inspected through ``jetson``
* ``ros_link``   the direct Ethernet cable that carries ROS 2
* ``controller`` the PRC controller / Isaac Sim container on the workstation
* ``actors``     the Aztec actor runners (customer on the workstation, cell on the Jetson)
* ``coordinator`` the cell coordinator on the Jetson (one per lease)

Every boundary has read-only ``checks()`` used by ``doctor`` and as run
preconditions.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Check:
    boundary: str
    name: str
    ok: bool
    detail: str = ''
    data: dict[str, Any] = field(default_factory=dict)
    # A warning is shown but does not fail doctor or block a run.
    warning: bool = False

    def line(self) -> str:
        mark = 'WARN' if self.warning else ('ok  ' if self.ok else 'FAIL')
        return f'{mark} {self.boundary:<10} {self.name:<28} {self.detail}'


def build_boundaries(site, runner=None) -> dict[str, Any]:
    """Construct every boundary configured for ``site``."""
    from .shell import Shell
    from .chain import Chain
    from .jetson import Jetson
    from .tee import Tee
    from .ros_link import RosLink
    from .controller import Controller
    from .actors import Actors
    from .coordinator import Coordinator
    from .chain_stack import ChainStack

    shell = Shell(runner)
    jetson = Jetson(site, shell)
    tee = Tee(site, jetson)
    return {
        'shell': shell,
        'chain': Chain(site),
        'chain_stack': ChainStack(site, shell),
        'jetson': jetson,
        'tee': tee,
        'ros_link': RosLink(site, shell, jetson),
        'controller': Controller(site, shell),
        'actors': Actors(site, shell, jetson),
        'coordinator': Coordinator(site, jetson, tee),
    }


DOCTOR_ORDER = ('chain', 'chain_stack', 'jetson', 'tee', 'ros_link', 'controller', 'actors')


def doctor(boundaries) -> list[Check]:
    results: list[Check] = []
    for name in DOCTOR_ORDER:
        b = boundaries.get(name)
        if b is None:
            continue
        try:
            results.extend(b.checks())
        except Exception as e:  # a crashing check is a failed check
            results.append(Check(name, 'checks', False, f'{type(e).__name__}: {e}'))
    return results
