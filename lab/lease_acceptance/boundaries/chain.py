"""Local Aztec v6 node and its L1 (Anvil), read through JSON-RPC.

Read-only. Transactions are sent only by actors (see ``actors.py``).
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any

from . import Check


class ChainError(RuntimeError):
    pass


def _rpc(url: str, method: str, params: list | None = None, timeout: float = 5) -> Any:
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params or []}).encode()
    req = urllib.request.Request(url, data=body, headers={'content-type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            reply = json.loads(r.read())
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as e:
        raise ChainError(f'{method} at {url}: {e}') from None
    if 'error' in reply:
        raise ChainError(f'{method}: {reply["error"].get("message")}')
    return reply['result']


class Chain:
    def __init__(self, site, rpc=_rpc):
        self.node_url = site.require('chain.node_url')
        self.l1_url = site.require('chain.l1_url')
        self.expected_version = site.get('chain.node_version')
        self.expected_l1_chain_id = site.get('chain.l1_chain_id')
        self.expected_rollup = (site.get('chain.rollup_address') or '').lower() or None
        self.max_l1_idle_seconds = site.get('chain.max_l1_idle_seconds', 300)
        self.anchor = site.get('chain.anchor_block')
        self._rpc = rpc

    # -- reads used by steps
    def node(self, method: str, *params) -> Any:
        return self._rpc(self.node_url, f'node_{method}', list(params))

    def l1(self, method: str, *params) -> Any:
        return self._rpc(self.l1_url, method, list(params))

    def tips(self) -> dict[str, int]:
        raw = self.node('getChainTips')

        def number(v):
            return v['number'] if 'number' in v else v['block']['number']
        return {k: number(v) for k, v in raw.items()}

    def l1_block(self) -> dict[str, int]:
        b = self._rpc(self.l1_url, 'eth_getBlockByNumber', ['latest', False])
        return {'number': int(b['number'], 16), 'timestamp': int(b['timestamp'], 16)}

    def wait_for_finalized(self, block: int, timeout: float = 120, poll: float = 2) -> dict[str, int]:
        deadline = time.monotonic() + timeout
        while True:
            tips = self.tips()
            if tips['finalized'] >= block:
                return tips
            if time.monotonic() > deadline:
                raise ChainError(f'block {block} not finalized after {timeout}s (tips {tips})')
            time.sleep(poll)

    # -- doctor
    def checks(self) -> list[Check]:
        out = []
        try:
            ready = self.node('isReady')
            info = self.node('getNodeInfo')
        except ChainError as e:
            return [Check('chain', 'node reachable', False, str(e))]
        version = info.get('nodeVersion')
        out.append(Check('chain', 'node ready', bool(ready), f'{self.node_url} version {version}'))
        if self.expected_version:
            out.append(Check('chain', 'node version', version == self.expected_version,
                             f'expected {self.expected_version}, found {version}'))
        if self.expected_l1_chain_id is not None:
            out.append(Check('chain', 'L1 chain id', info.get('l1ChainId') == self.expected_l1_chain_id,
                             f'expected {self.expected_l1_chain_id}, found {info.get("l1ChainId")}'))
        if self.expected_rollup:
            found = str((info.get('l1ContractAddresses') or {}).get('rollupAddress', '')).lower()
            out.append(Check('chain', 'rollup address', found == self.expected_rollup,
                             f'expected {self.expected_rollup}, found {found}'))
        if self.anchor:
            block = self.node('getBlock', self.anchor['number']) or {}
            found = str(block.get('hash', '')).lower()
            out.append(Check('chain', 'anchor block', found == self.anchor['hash'].lower(),
                             f'block {self.anchor["number"]} {found[:18]} (expected {self.anchor["hash"][:18]})'))
        tips = self.tips()
        out.append(Check('chain', 'L2 tips', True,
                         ' '.join(f'{k}={v}' for k, v in tips.items()), data=tips))
        try:
            l1 = self.l1_block()
        except ChainError as e:
            out.append(Check('chain', 'L1 reachable', False, str(e)))
            return out
        idle = int(time.time()) - l1['timestamp']
        limit = self.max_l1_idle_seconds
        # Too old: a node restart is rejected for drift (seen in the first attempt). Ahead of the
        # clock: fast local mining pushed block time past wall time; a restart may hit the same check.
        stale = idle > limit or idle < -limit
        out.append(Check('chain', 'L1 block time', True,
                         (f'last L1 block {l1["number"]} is {idle}s old' if idle >= 0
                          else f'last L1 block {l1["number"]} is {-idle}s ahead of this clock')
                         + ('' if not stale else f' (beyond {limit}s: a node restart would be rejected for drift; '
                            'see the long-idle note in the skill)'),
                         data=l1, warning=stale))
        return out
