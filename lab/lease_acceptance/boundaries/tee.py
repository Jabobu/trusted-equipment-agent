"""OP-TEE on the Jetson, inspected through the Jetson boundary.

Read-only: installed TA hashes, the tee-supplicant, device access for the
unprivileged user, and whether any normal-world client or coordinator already
holds the TEE. TEE *calls* are made only by actors and the coordinator.
"""
from __future__ import annotations

import shlex

from . import Check

# Lists processes of the SSH user that hold /dev/tee0 open.
_HOLDERS = r'''for p in /proc/[0-9]*; do
  if ls -l "$p/fd" 2>/dev/null | grep -q ' /dev/tee0$'; then
    printf '%s %s\n' "${p#/proc/}" "$(tr '\0' ' ' < "$p/cmdline" | cut -c1-120)"
  fi
done'''


# runtime/cell/tee/ta/prc/include/prc_state.h: the statuses the pending read reports
PENDING_STATUS = {3: 'pending', 5: 'awaiting_customer', 6: 'awaiting_abort'}


class Tee:
    def __init__(self, site, jetson):
        self.jetson = jetson
        self.tas = site.get('tee.trusted_applications', {}) or {}
        self.absent = site.get('tee.must_be_absent', []) or []
        self.coordinator_port = site.get('jetson.coordinator_tls_port')
        self.user_uid = site.get('tee.client_uid', 1000)
        self.release = site.get('jetson.release_dir')

    def ta_hashes(self) -> dict[str, str | None]:
        paths = [f'/lib/optee_armtz/{uuid}.ta' for uuid in self.tas] + \
                [f'/lib/optee_armtz/{uuid}.ta' for uuid in self.absent]
        if not paths:
            return {}
        r = self.jetson.run('sha256sum ' + ' '.join(shlex.quote(p) for p in paths) + ' 2>/dev/null; true')
        found = {}
        for line in r.stdout.splitlines():
            digest, _, path = line.partition('  ')
            found[path.rsplit('/', 1)[-1].removesuffix('.ta')] = digest
        return found

    def holders(self) -> list[str]:
        r = self.jetson.run(_HOLDERS, timeout=15)
        if not r.ok:
            raise RuntimeError(f'cannot list TEE holders on the Jetson: {r.stderr.strip()[:200]}')
        return [line for line in r.stdout.splitlines() if line.strip()]

    def coordinator_listening(self) -> bool:
        if not self.coordinator_port:
            return False
        r = self.jetson.run(f'ss -Hltn sport = :{int(self.coordinator_port)}', timeout=10)
        if not r.ok:
            raise RuntimeError(f'cannot check port {self.coordinator_port} on the Jetson: {r.stderr.strip()[:200]}')
        return bool(r.stdout.strip())

    def ta_job_state(self) -> dict:
        """The Lease Execution TA's lease state, read with ``tee_helper getstate``.

        The PRC-integrated TA keeps its lease state persistently and returns the
        current receipt whenever it has ever held a lease, including after close
        (runtime/cell/tee/ta/prc/prc_lease_session.c prc_lease_get). A closed
        lease's current receipt is its terminal receipt: sequence > 0 with zero
        command and evidence digests (``terminal()``); Receipt0 and accepted
        operation receipts carry digests.

        ``idle``: no lease ever (TEE_ERROR_BAD_STATE, 0xffff0007) or the last
        lease is closed. A lease that is open is read further with
        ``prc_lease_helper pending`` (the TA's own status, prc_state.h):
        ``pending`` (3: a command was signed, no report verified),
        ``awaiting_customer`` (5: a verified report waits for co-signature),
        ``awaiting_abort`` (6), or ``active`` (open, nothing pending; the helper
        refuses). ``receipt`` is the current receipt. ``busy``: something holds
        the TEE, so it is not read (one session at a time). ``unknown``: anything
        else, including a TEE that cannot be opened.
        """
        holders = self.holders()
        if holders:
            return {'state': 'busy', 'detail': '; '.join(holders)}
        r = self.jetson.run(f'timeout 45 {shlex.quote(self.release)}/bin/tee_helper getstate 2>&1', timeout=60)
        out = r.stdout.strip()
        if '0xffff0007' in out.lower():
            return {'state': 'idle', 'detail': 'no lease held (TEE_ERROR_BAD_STATE)'}
        if not r.ok or not out:
            return {'state': 'unknown', 'detail': out[-200:] or f'tee_helper exited {r.returncode}'}
        try:
            raw = bytes.fromhex(out.split()[-1])
        except ValueError:
            return {'state': 'unknown', 'detail': f'unparseable receipt: {out[:80]}'}
        job, seq = raw[0:32].hex(), int.from_bytes(raw[32:36], 'little')
        terminal = seq > 0 and not any(raw[68:100]) and not any(raw[101:133])
        if terminal:
            return {'state': 'idle', 'detail': f'last lease closed: job {job[:16]}… terminal receipt seq {seq}',
                    'job_id': job, 'sequence': seq}
        found = {'job_id': job, 'sequence': seq, 'receipt': raw.hex()}
        # The helper reserves its output with O_EXCL, so it gets a new path in a private directory.
        p = self.jetson.run(f'd=$(mktemp -d) && timeout 45 {shlex.quote(self.release)}/bin/prc_lease_helper pending "$d/out" '
                            f'>/dev/null 2>&1; rc=$?; [ $rc -eq 0 ] && od -An -v -tx1 "$d/out" | tr -d " \\n"; rm -rf "$d"; '
                            f'exit $rc', timeout=60)
        if not p.ok:   # the helper refuses unless the TA status is 3, 5 or 6
            return {'state': 'active', 'detail': f'lease open: job {job[:16]}… at receipt seq {seq}, nothing pending',
                    **found}
        try:
            pending = bytes.fromhex(p.stdout.strip())
        except ValueError:
            pending = b''
        status = int.from_bytes(pending[0:4], 'little') if len(pending) == 200 else None
        name = PENDING_STATUS.get(status)
        if name is None:
            return {'state': 'unknown', 'detail': f'unreadable pending statement ({len(pending)} bytes)', **found}
        return {'state': name, 'detail': f'lease open: job {job[:16]}… seq {seq}, TA status {status} ({name})',
                **found, 'pending_sequence': int.from_bytes(pending[4:8], 'little'),
                'command_digest': pending[104:136].hex()}

    def checks(self) -> list[Check]:
        out = []
        hashes = self.ta_hashes()
        for uuid, info in self.tas.items():
            want = info['sha256'] if isinstance(info, dict) else info
            name = info.get('name', uuid) if isinstance(info, dict) else uuid
            got = hashes.get(uuid)
            out.append(Check('tee', f'{name} installed', got == want,
                             f'{uuid} {"matches" if got == want else f"found {got}, expected {want}"}'))
        for uuid in self.absent:
            out.append(Check('tee', 'retired TA absent', uuid not in hashes, uuid))
        r = self.jetson.run('pgrep -x tee-supplicant >/dev/null && echo yes; '
                            "getfacl -cpn /dev/tee0 2>/dev/null | grep -c '^user:%d:rw-$'" % int(self.user_uid))
        lines = r.stdout.split()
        out.append(Check('tee', 'tee-supplicant running', 'yes' in lines, ''))
        out.append(Check('tee', 'client device access', lines[-1:] == ['1'],
                         f'/dev/tee0 grants uid {self.user_uid} rw'))
        holders = self.holders()
        out.append(Check('tee', 'no stray TEE client', not holders,
                         '; '.join(holders) if holders else 'nothing holds /dev/tee0', data={'holders': holders}))
        if self.coordinator_port:
            listening = self.coordinator_listening()
            out.append(Check('tee', 'coordinator idle', not listening,
                             f'port {self.coordinator_port} {"has a listener" if listening else "free"}',
                             data={'listening': listening}))
        return out
