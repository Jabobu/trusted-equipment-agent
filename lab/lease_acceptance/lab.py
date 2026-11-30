"""The whole lab, on and off: `lease-acceptance lab up | status | down`.

`lab up` is idempotent and goes in order, stopping at the first problem with
what to do about it:

1. links      both ends of the Ethernet cable have their address and ping
2. jetson     reachable, bootloader slot A, scoped Docker daemon, TEE access,
              pinned TA, TA idle
3. resume     the chain is an initialized generation whose record, genesis,
              node source, tools, bind sources, database versions and blob
              store are verified (`lab up` never initializes a chain)
4. anvil      resumed from its state file; identity, checkpoint and contract
              code match the node journal
5. node       resumed from a clean journal (`--recover-unclean` after a crash:
              backup first, outside the workstation root), L1 brought to the
              clock just before it starts; checkpoint and continuity checked;
              an empty L2 block if the newest is ~20 h old
6. services   `services up` (controller, discovery, coordinator)

`lab init-chain` is the separate first-install path: a fresh generation in an
empty stack root through the guarded launcher, stopped cleanly afterwards.

Root-only items (links, Docker daemon, TEE ACL, boot slot) are never done here;
the boot templates in device-setup/boot make them automatic, otherwise `lab up`
prints the command. `lab down` stops services, then the node cleanly,
and Anvil only after the node recorded its clean stop. Every action
is appended to <results_root>/lab.json.
"""
from __future__ import annotations

import json
import time

from . import services as S
from .boundaries.chain_stack import ChainStack, StackError

ROOT_FIXES = {
    ('ros_link', 'workstation address'): 'bring up the configured direct-Ethernet profile on the workstation (see docs/NETWORK.md)',
    ('ros_link', 'jetson address'): 'bring up the configured direct-Ethernet profile on the Jetson (see docs/NETWORK.md)',
    ('jetson', 'boot slot'): 'on the Jetson: sudo nvbootctrl dump-slots-info; sudo nvbootctrl set-active-boot-slot 0; '
                             'sudo reboot; then sudo nvbootctrl verify',
    ('tee', 'client device access'): 'on the Jetson: sudo setfacl --modify u:<cell-uid>:rw /dev/tee0 '
                                     '(or install device-setup/boot/99-lease-tee.rules)',
    ('actors', 'jetson native actor image'): 'on the Jetson: start the scoped Docker daemon '
                                             '(sudo systemctl start lease-scoped-dockerd, see device-setup/boot)',
}


class LabError(RuntimeError):
    pass


def _record(site, action: str, steps: list) -> None:
    from .runner import _write_json_atomic
    path = site.results_root / 'lab.json'
    state = json.loads(path.read_text()) if path.exists() else {'history': []}
    state['history'].append({'at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'action': action, 'steps': steps})
    state['history'] = state['history'][-50:]
    _write_json_atomic(path, state)


def _require(checks, names, label):
    failed = [c for c in checks if (c.boundary, c.name) in names and not c.ok]
    if failed:
        lines = [f'{label}: {c.name} failed ({c.detail})' + (f'\n    fix: {ROOT_FIXES[(c.boundary, c.name)]}'
                                                             if (c.boundary, c.name) in ROOT_FIXES else '')
                 for c in failed]
        raise LabError('\n'.join(lines))
    return {label: 'ok'}


def up(site, b, *, recover_unclean: bool = False, controller_scenario: str = 'normal', echo=print) -> list:
    stack = ChainStack(site, b['shell'])
    done: list = []

    def step(result):
        done.append(result)
        for k, v in result.items():
            echo(f'{k:<12} {v}')

    try:
        step(_require(b['ros_link'].checks(), {('ros_link', 'workstation address'), ('ros_link', 'jetson address'),
                                              ('ros_link', 'workstation -> jetson'), ('ros_link', 'jetson -> workstation')},
                      'links'))
        jetson = b['jetson'].checks() + b['tee'].checks() + [c for c in b['actors'].checks() if 'jetson' in c.name]
        step(_require(jetson, {('jetson', 'ssh reachable'), ('jetson', 'boot slot'), ('jetson', 'clock skew'),
                               ('tee', 'client device access'), ('tee', 'tee-supplicant running'),
                               ('actors', 'jetson native actor image')} |
                      {(c.boundary, c.name) for c in jetson if c.boundary == 'tee' and c.name.endswith(' installed')},
                      'jetson'))
        ta = b['tee'].ta_job_state()
        if ta['state'] not in ('idle', 'busy'):
            raise LabError(f'TA: {ta["state"]} ({ta["detail"]}); a lease job is open: finish or tear down its run first')
        step({'ta': f'{ta["state"]}: {ta["detail"]}'})
        step(stack.verify_resume())
        step(stack.start_anvil())
        step(stack.verify_l1())
        if not stack.node_up():
            j = stack.journal()
            if (j['state'] != 'clean' or j['_lock']) and recover_unclean:
                stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
                step(stack.recover_unclean(stack.backup_destination(stamp)))
            step(stack.start_node())
        step(stack.verify_l2())
        step(stack.refresh_l2())
        coordinator = S.coordinator_status(site, b)
        if coordinator['up'] and coordinator.get('lab_withhold_response'):
            # A lab withholding coordinator left by the last run: the lab's resting mode is plain.
            step({'services': 'withholding coordinator found; restarting the services in the plain mode',
                  'stopped': S.down(site, b)})
        st = S.up(site, b, controller_scenario=controller_scenario)
        step({'services': ', '.join(f'{k} {"started" if isinstance(v, dict) else v}' for k, v in st.items()) or 'already up'})
    except (LabError, StackError, S.ServiceError) as e:
        _record(site, 'up (stopped)', done + [{'error': str(e)}])
        raise LabError(str(e)) from None
    _record(site, 'up', done)
    return done


def init_chain(site, b, *, echo=print) -> dict:
    """First install: a fresh chain generation in an empty stack root (never a resume)."""
    stack = ChainStack(site, b['shell'])
    try:
        result = stack.initialize()
    except StackError as e:
        _record(site, 'init-chain (stopped)', [{'error': str(e)}])
        raise LabError(str(e)) from None
    for k, v in result.items():
        echo(f'{k:<12} {v}')
    _record(site, 'init-chain', [result])
    return result


def down(site, b, *, echo=print) -> list:
    stack = ChainStack(site, b['shell'])
    done = []
    try:
        for result in (S.down(site, b), stack.stop_node(), stack.stop_anvil()):
            done.append(result if isinstance(result, dict) else {'result': result})
            for k, v in done[-1].items():
                echo(f'{k:<12} {v}')
    except (StackError, S.ServiceError) as e:
        _record(site, 'down (stopped)', done + [{'error': str(e)}])
        raise LabError(str(e)) from None
    _record(site, 'down', done)
    return done


def status(site, b) -> list[str]:
    stack = ChainStack(site, b['shell'])
    lines = []
    for label, ok in (('anvil', stack.anvil_up()), ('node', stack.node_up())):
        lines.append(f'{label:<12} {"up  " if ok else "down"}')
    try:
        j = stack.journal()
        lines.append(f'{"journal":<12} {j["state"]}{" + lock" if j["_lock"] else ""}')
    except Exception as e:  # noqa: BLE001
        lines.append(f'{"journal":<12} unreadable: {e}')
    if stack.node_up():
        h = stack.l2_head()
        lines.append(f'{"l2 head":<12} {h["number"]}, {(h["age_seconds"] or 0) // 3600} h old')
    for name, sv in S.status(site, b).items():
        lines.append(f'{name:<12} {"up  " if sv["up"] else "down"} {sv["detail"]}')
    return lines
