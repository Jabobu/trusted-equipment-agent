"""Privacy / data-map check (PRC-A-DATA-MAP; design/PRIVACY_CHECK.md).

Known values, grouped into categories from the data map, are searched for in each
destination. A rule per (destination, category kind) says whether a hit is a
violation, needs a reviewed entry in ``privacy_reviewed.json``, or is allowed.

Values never leave this process: patterns reach GNU grep through a pipe (never
argv or a file), matches come back on a pipe and are reduced to a category at
once, and results hold only category, place, encoding and count. Cell secrets
are not read here at all (``privacy_jetson.py`` searches for them on the Jetson).
"""
from __future__ import annotations

import base64
import fnmatch
import json
import os
import re
import subprocess
import threading
from collections import Counter, defaultdict
from pathlib import Path
from typing import Iterable, Iterator

HERE = Path(__file__).resolve().parent
REVIEWED = HERE / 'privacy_reviewed.json'
GREP = '/usr/bin/grep'  # GNU grep; `grep` on PATH may be ugrep, where -Z means fuzzy

# Precedence when one value has several categories: secret; then a proof output or build
# constant (public by the map, so never a false finding); then restricted; then mined chain
# data last (a generic chain field such as `address` is no exemption for a restricted value).
PRECEDENCE = ('secret', 'public.proof', 'public.build', 'restricted', 'public.chain')

POLICY = {
    'repo': {'secret': 'violation', 'restricted': 'violation', 'public': 'review', 'build': 'allowed'},
    'runs_store': {'secret': 'violation', 'restricted': 'allowed', 'public': 'allowed', 'build': 'allowed'},
    'runs_log': {'secret': 'violation', 'restricted': 'review', 'public': 'allowed', 'build': 'allowed'},
    'jetson_egress': {'secret': 'violation'},
    'jetson_home': {'secret': 'review'},
}

# JSON field name -> category (design/PRIVACY_CHECK.md "Categories").
_EVIDENCE = '''abandoned_receipt_sha256 abort_ack_sha256 binding cell_commitment_statement_hex
cell_commitment_statement_signature_hex client_authorization_signature client_cosig client_cosig_r client_cosig_s
command command_digest command_sha256 commands computed_platform_evidence_hash context_hash dispatch_sha256
execute_request_sha256 execution_profile_signature hello init_deposit_notice_sha256 intent_sha256 jetson_sig_r
jetson_sig_s opening_authorization_hex opening_authorization_sha256 opening_package_sha256 opening_request_hex
opening_transcript_hash origin_hash pending_abort_abandoned_receipt_sha256 pending_receipt_hash
platform_attestation_evidence_hex platform_evidence_hash prc_signed_agreement_sha256 prev_hash
previous_confirmed_receipt_hash q9_abort_ack_v1 receipt receipt_0_hash receipt_0_hex receipt_hex report report_digest
run_operations_receipts runtime signature signed_agreement_hex signed_commands signed_intent ta_result terminal_receipt
terminal_receipt_sha256 withheld_response_sha256 abort_authorization_v1 receipt0_hash'''
_KEYS = '''client_authorization_pubkey client_authorization_public_key client_pubkey_hex client_pubkey_x client_pubkey_y
jetson_pubkey_hex jetson_pubkey_x jetson_pubkey_y expected_cell_comms_pubkey expected_client_comms_pubkey sender_pubkey
coordinator_certificate_der_sha256 comms_public_key public_key authority_public_der_sha256
evidence_public_der_sha256 config_sha256'''
_LINKING = '''job_id intent_job_id client_address caller_address fee_payer_address account opening_request_hash
opening_authorization_digest opening_authorization_hash original_rules_cid rules_cid
cell_private_state_sha256_before_release cell_commitment_statement_hash escrow_amount max_transitions'''
_PROOF = '''registered_cell_leaf registration_nullifier admission_profile_commitment
cell_commitment chain_context registry_address registry_address_field cell_operator_address cell_address deal_id
deal_id_field deal_id_hex registry_root registry_root_snapshot current_registry_root_diagnostic
device_binding_commitment opening_authorization_commitment session_receipt_key_hash computed_session_receipt_key_hash
opening_package_session_receipt_key_hash receipt0_field_hash final_receipt_hash latest_receipt_hash
proof_prev_receipt_hash proof_receipt0_baseline required_terminal_open_anchor required_terminal_prev_receipt_hash
finalize_channel_final_receipt_hash deal_terms_commitment registration_commitment_statement_hash public_inputs_hash
final_receipt_boundary dispute_higher_final_receipt_hash'''
_CHAIN = '''tx_hash open_tx_hash close_tx_hash close_channel_tx_hash finalize_tx_hash expected_close_tx_hash
terminal_release_tx_hash terminal_release_batch_tx_hash accept_open_transactions close_channel_transactions
finalize_channel_transactions fund_channel_transactions prepare_customer_transactions terminal_release_transactions
block_hash head_hash sent fee_payer_address channel_address token_address escrow_token escrow_token_address token registry deployer
registry_deployer_address currentContractClassId originalContractClassId expectedClassId artifactHash address
computedAddress initializationHash privateFunctionsRoot publicBytecodeCommitment salt channel_instance_hex
from to dispute_tx_hash expected_dispute_tx_hash dispute_higher_tx_hash dispute_higher_transactions cancel_transactions
refund_transactions advance_past_deadline_transactions availability_epoch availability_epoch_snapshot occupied_epoch
successor_available_epoch probe_cell_availability_epoch probe_after_release_epoch cell_available_epoch'''
# Generic build and policy pins (map row 74: generic source/build policy may be published).
_BUILD = '''vk_merkle_root device_reg_vk_hash verification_policy_id attestation_profile_id firmware_profile_id
hardware_profile_id admission_authority_key_hash policy_fingerprint_hex'''
FIELDS: dict[str, str] = {}
for _names, _cat in ((_EVIDENCE, 'restricted.evidence'), (_KEYS, 'restricted.keys'), (_LINKING, 'restricted.linking'),
                     (_PROOF, 'public.proof'), (_BUILD, 'public.build'), (_CHAIN, 'public.chain')):
    FIELDS.update(dict.fromkeys(_names.split(), _cat))
# Harness provenance (commits, artifact and release hashes): public by design, not collected.
PROVENANCE = set('''commit source live_source source_commit sha256 container dependency_manifest_sha256
source_manifest_sha256 release_source_manifest_sha256 release_dependency_manifest_sha256 prc_manifest_sha256
workstation_dds_profile_sha256 jetson_dds_profile_sha256 lease_policy_sha256 policy_fingerprint launcher_sha256
manifest_sha256 log_sha256 genesis_sha256 baseline_revision'''.split())
# Field names whose presence in a run record or egress file is a violation, whatever the value.
SECRET_FIELD_NAMES = ('ticket_randomness', 'private_key', 'client_authorization_private_key', 'channel_decryption_key',
                      'seed_hex', 'secret_key', 'signing_key', 'cell_salt', 'oem_blind')
# Run-record files holding exact restricted bytes.
BINARY_EVIDENCE = ('*__intent.bin', '*__confirmed-receipt.bin', '*.cbor', 'abort-authorization.bin',
                   'verified-terminal.bin', '*receipt*.bin')

UNCHECKED = (
    'enrollment material (raw ECID, OEM blind, cell salt, registration secrets): not available to the harness',
    'Aztec account secret keys: held in wallet stores, not read',
    "the TA's command and receipt private keys: never leave the TA",
    'controller boot id, HELLO challenge, execution id: only inside whole HELLO/command messages',
    'values under 12 significant bytes (amounts, epochs, counters)',
    'restricted values on the Jetson: only cell secrets are searched there',
    'mined chain effects (D): deferred, a Gate E exception',
    'values of leases the harness did not run',
)
MIN_SIGNIFICANT_HEX = 24
LONG_HEX, WINDOW_HEX = 2048, 128
REDACT = re.compile(r'[0-9A-Za-z+/=_-]{16,}')
HEX = re.compile(r'(?:0x)?([0-9a-fA-F]+)')


# ------------------------------------------------------------------ values

def _rank(category: str) -> int:
    return next(i for i, p in enumerate(PRECEDENCE) if category == p or category.startswith(p + '.'))


class Values:
    """Known values by category, each with its search encodings. Holds values only in memory."""

    def __init__(self):
        self._cats: dict[bytes, set[str]] = defaultdict(set)
        self._fields: dict[bytes, set[str]] = defaultdict(set)
        self.sources: Counter = Counter()
        self.unclassified: Counter = Counter()
        self.password: str | None = None

    def add(self, raw: bytes, category: str, source: str, field: str = '') -> None:
        if len(raw.lstrip(b'\0')) * 2 < MIN_SIGNIFICANT_HEX:
            return
        self._cats[raw].add(category)
        self._fields[raw].add(field or source)
        self.sources[(source, category)] += 1

    def add_hex(self, text: str, category: str, source: str, field: str = '') -> None:
        m = HEX.fullmatch(text.strip()) if isinstance(text, str) else None
        if m and len(m.group(1)) % 2 == 0:
            self.add(bytes.fromhex(m.group(1)), category, source, field)

    def category(self, raw: bytes) -> str:
        cats = self._cats[raw]
        return min(cats, key=lambda c: (_rank(c), c))

    def counts(self) -> dict[str, int]:
        return dict(sorted(Counter(self.category(v) for v in self._cats).items()))

    def patterns(self, *, case_sensitive: bool) -> dict[str, tuple]:
        """pattern -> ((category, fields), encoding[, full value]). Case-insensitive: hex and decimal;
        sensitive: base64. A long value is three windows that only nominate a file: it is a
        finding only if the whole value is there (``confirm``)."""
        out: dict[str, tuple] = {}
        for raw in self._cats:
            cat = self.category(raw), '/'.join(sorted(self._fields[raw]))
            if case_sensitive:
                for name, enc in (('base64', base64.b64encode), ('base64url', base64.urlsafe_b64encode)):
                    p = enc(raw).decode().rstrip('=')
                    if len(p) >= 22:
                        out.setdefault(p, (cat, name))
            elif len(raw) * 2 > LONG_HEX:
                h = raw.hex()  # three windows of a long value: start, middle, end
                for start in (0, len(h) // 2 & ~1, len(h) - WINDOW_HEX):
                    out.setdefault(h[start:start + WINDOW_HEX], (cat, 'hex', raw))
            else:
                out.setdefault(raw.hex(), (cat, 'hex'))
                if len(raw) <= 32:
                    dec = str(int.from_bytes(raw, 'big'))
                    if len(dec) >= 30:
                        out.setdefault(dec, (cat, 'decimal'))
        return out


def field_category(key: str) -> str | None:
    """The category of a field; ``next_<field>`` (a second lease's output) is its field."""
    return FIELDS.get(key) or (FIELDS.get(key[5:]) if key.startswith('next_') else None)


def _walk_json(value, key: str = '') -> Iterator[tuple[str, str]]:
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _walk_json(v, k)
    elif isinstance(value, list):
        for v in value:
            yield from _walk_json(v, key)
    elif isinstance(value, str):
        yield key, value


def lease_run_dirs(site) -> list[Path]:
    from .scenarios import NAMES
    root = Path(site.results_root)
    return sorted(p for name in NAMES for p in (root / name).glob(f'{name}-*') if p.is_dir())


def collect(site, *, environ=os.environ) -> Values:
    """Restricted and public values from the run records; customer, controller and operator
    secrets from their own stores. Never cell secrets (they stay on the Jetson)."""
    vals = Values()
    for run in lease_run_dirs(site):
        for path in run.rglob('*'):
            if not path.is_file():
                continue
            if path.suffix == '.json':
                try:
                    data = json.loads(path.read_text())
                except (ValueError, UnicodeDecodeError):
                    continue
                for key, text in _walk_json(data):
                    m = HEX.fullmatch(text.strip())
                    if not m or len(m.group(1)) < 32:
                        continue
                    if field_category(key):
                        vals.add_hex(text, field_category(key), 'run records', key)
                    elif key not in PROVENANCE:
                        vals.unclassified[key] += 1
            elif any(fnmatch.fnmatch(path.name, g) for g in BINARY_EVIDENCE):
                vals.add(path.read_bytes(), 'restricted.evidence', 'run record binaries', f'file {path.name}')
    _customer_secrets(site, vals)
    _controller_values(site, vals)
    env_name = site.get('jetson.password_env') or 'JETSON_SSH_PASSWORD'
    vals.password = environ.get(env_name) or None
    return vals


def _customer_secrets(site, vals: Values) -> None:
    key = site.get('customer.comms_private_key')
    if key and Path(key).is_file():
        vals.add_hex(json.loads(Path(key).read_text()).get('private_key', ''), 'secret.customer', 'customer comms key')
    root = site.get('customer.role_root')
    if not root:
        return
    for path in Path(root).rglob('*.json'):
        if not ('private' in path.name or path.name == 'channel-seed.json'):
            continue
        try:
            data = json.loads(path.read_text())
        except (ValueError, UnicodeDecodeError, OSError):
            continue
        for k, text in _walk_json(data):
            if k in ('client_authorization_private_key', 'channel_decryption_key', 'seed_hex', 'private_key'):
                vals.add_hex(text, 'secret.customer', 'customer role root')


def _controller_values(site, vals: Values) -> None:
    keys = site.get('controller.key_dir')
    if not keys:
        return
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    import hashlib
    for name in ('evidence.pem', 'authority.pem'):
        p = Path(keys) / name
        if p.is_file():
            key = load_pem_private_key(p.read_bytes(), None)
            vals.add(key.private_numbers().private_value.to_bytes(32, 'big'), 'secret.controller', f'controller {name}')
    for name in ('authority.der', 'evidence.der'):
        p = Path(keys) / name
        if p.is_file():
            vals.add(hashlib.sha256(p.read_bytes()).digest(), 'restricted.keys', f'controller {name} key id')
            vals.add(p.read_bytes(), 'restricted.keys', f'controller {name}')


# ------------------------------------------------------------------ search

PATTERNS = '@PATTERNS'  # placeholder in an argv for ``-f /dev/fd/N``


def grep(argv: list[str], patterns: Iterable[str], *, cwd=None, stdin: bytes | None = None,
         timeout: float = 3600) -> Iterator[tuple[str, str]]:
    """Run ``argv`` (grep or git grep; ``PATTERNS`` marks where ``-f`` goes) with the patterns
    on a pipe. Yields (location, match) from ``location\\0match`` lines."""
    data = ('\n'.join(patterns) + '\n').encode()
    if data == b'\n':
        return
    r, w = os.pipe()
    stdin_r = None
    if stdin is not None:
        stdin_r, stdin_w = os.pipe()
    i = argv.index(PATTERNS)
    proc = subprocess.Popen([*argv[:i], '-f', f'/dev/fd/{r}', *argv[i + 1:]], pass_fds=(r,), cwd=cwd, stdin=stdin_r, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    os.close(r)

    def feed(fd, payload):
        with os.fdopen(fd, 'wb') as f:
            try:
                f.write(payload)
            except BrokenPipeError:
                pass

    feeders = [threading.Thread(target=feed, args=(w, data))]
    if stdin is not None:
        os.close(stdin_r)
        feeders.append(threading.Thread(target=feed, args=(stdin_w, stdin)))
    for t in feeders:
        t.start()
    for line in proc.stdout:
        loc, sep, match = line.rstrip(b'\n').partition(b'\0')
        if sep:
            yield loc.decode(errors='replace'), match.decode(errors='replace')
    for t in feeders:
        t.join()
    err = proc.stderr.read().decode(errors='replace')
    if proc.wait(timeout=timeout) not in (0, 1):
        raise RuntimeError(f'{argv[0]} failed: {REDACT.sub("<redacted>", err)[-300:]}')  # never echo a pattern


class Findings:
    def __init__(self):
        self.hits: Counter = Counter()  # (destination, place, category, encoding) -> count
        self.fields: dict = defaultdict(set)  # same key -> the fields the matched values came from

    def add(self, destination: str, place: str, category: str, encoding: str, fields: str = '', n: int = 1) -> None:
        self.hits[(destination, place, category, encoding)] += n
        if fields:
            self.fields[(destination, place, category, encoding)].add(fields)

    def classify(self, reviewed: list[dict]) -> dict:
        rows = []
        for (dest, place, cat, enc), n in sorted(self.hits.items()):
            kind = 'build' if cat == 'public.build' else cat.split('.')[0]
            rule = POLICY[dest].get(kind, 'unchecked')
            entry = None
            if rule in ('review', 'violation'):
                entry = next((e for e in reviewed if e['destination'] == dest and e['category'] == cat
                              and fnmatch.fnmatch(place, e['path'])
                              and (rule == 'review' or e.get('exception'))), None)
            status = ('known_exception' if entry and entry.get('exception') else 'reviewed' if entry
                      else 'violation' if rule == 'violation' else 'unreviewed' if rule == 'review' else rule)
            rows.append({'destination': dest, 'place': place, 'category': cat, 'encoding': enc, 'count': n,
                         'fields': sorted(self.fields.get((dest, place, cat, enc), ())),
                         'status': status, **({'reviewed_as': entry['reason']} if entry else {})})
        tally = Counter(r['status'] for r in rows)
        return {'findings': [r for r in rows if r['status'] != 'allowed'], 'allowed_hits': tally.get('allowed', 0),
                'violations': tally.get('violation', 0), 'unreviewed': tally.get('unreviewed', 0),
                'reviewed': tally.get('reviewed', 0), 'known_exceptions': tally.get('known_exception', 0)}


def load_reviewed(path: Path = REVIEWED) -> list[dict]:
    """Entries the user approved (an entry with an empty 'approved' does not count yet)."""
    entries = json.loads(path.read_text())['entries'] if path.exists() else []
    return [e for e in entries if e.get('approved')]


def confirm(entry: tuple, body: bytes, *, raw: bool = False) -> bool:
    """True unless the entry is a window of a long value that is not wholly in ``body``."""
    if len(entry) < 3:
        return True
    full = entry[2]
    return full in body if raw else full.hex().encode() in body.lower()


def _search(findings: Findings, vals: Values, destination, argv_for, *, place=lambda loc: loc, **kw) -> None:
    """Both pattern sets (case-insensitive hex/decimal, case-sensitive base64)."""
    bodies: dict[str, bytes] = {}
    for sensitive in (False, True):
        table = vals.patterns(case_sensitive=sensitive)
        for loc, match in grep(argv_for(sensitive), table, **kw):
            entry = table.get(match if sensitive else match.lower())
            if not entry:
                continue
            if len(entry) == 3:
                if loc not in bodies:
                    bodies[loc] = Path(loc).read_bytes()
                if not confirm(entry, bodies[loc]):
                    continue
            (cat, fields), enc = entry[:2]
            findings.add(destination(loc) if callable(destination) else destination, place(loc), cat, enc, fields)


def _password_contexts(pw: str) -> list[str]:
    return [f'sshpass -p {pw}', f"sshpass -p '{pw}'", f'sshpass -p "{pw}"', f'SSHPASS={pw}', f'PASSWORD={pw}',
            f'"password": "{pw}"', f'Password**: `{pw}`', f'password: {pw}']


def repositories(site) -> list[Path]:
    out = [Path(site.repository)]
    r = subprocess.run(['git', '-C', str(Path(site.repository).parent), 'rev-parse', '--show-toplevel'],
                       capture_output=True, text=True)
    if r.returncode == 0 and Path(r.stdout.strip()) != Path(site.repository):
        out.append(Path(r.stdout.strip()))
    return out


def _blobs(repo: Path) -> tuple[dict[str, set[str]], set[str]]:
    """Every blob in any commit, with the paths it had; and the blobs at HEAD."""
    listing = subprocess.run(['git', '-C', str(repo), 'rev-list', '--all', '--objects'], capture_output=True,
                             text=True, check=True).stdout.splitlines()
    named = {}
    for line in listing:
        oid, _, path = line.partition(' ')
        if path:
            named.setdefault(oid, set()).add(path)
    check = subprocess.run(['git', '-C', str(repo), 'cat-file', '--batch-check=%(objecttype) %(objectname)'],
                           input='\n'.join(named) + '\n', capture_output=True, text=True, check=True).stdout
    blobs = {oid: named[oid] for kind, oid in (l.split() for l in check.splitlines()) if kind == 'blob'}
    head = subprocess.run(['git', '-C', str(repo), 'ls-tree', '-r', '--format=%(objectname)', 'HEAD'],
                          capture_output=True, text=True)
    if head.returncode:  # git < 2.36 has no --format
        head = subprocess.run(['git', '-C', str(repo), 'ls-tree', '-r', 'HEAD'], capture_output=True, text=True, check=True)
        at_head = {l.split()[2] for l in head.stdout.splitlines()}
    else:
        at_head = set(head.stdout.split())
    return blobs, at_head


def _write_blobs(repo: Path, oids: list[str], into: Path) -> None:
    proc = subprocess.Popen(['git', '-C', str(repo), 'cat-file', '--batch'], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE)
    threading.Thread(target=lambda: (proc.stdin.write(('\n'.join(oids) + '\n').encode()), proc.stdin.close())).start()
    for _ in oids:
        header = proc.stdout.readline().split()
        size = int(header[2])
        body = proc.stdout.read(size)
        proc.stdout.read(1)
        fd = os.open(into / header[0].decode(), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(body)
    proc.wait()


def scan_repository(site, vals: Values) -> tuple[Findings, dict]:
    """Both repositories: every blob of every commit (extracted once each into a private
    temporary directory), its paths, and whether it is at HEAD. Binary blobs also as raw bytes."""
    import tempfile
    findings, scanned = Findings(), {}
    for repo in repositories(site):
        name = repo.name
        try:
            commits = len(subprocess.run(['git', '-C', str(repo), 'rev-list', '--all'], capture_output=True,
                                         text=True, check=True).stdout.split())
            if commits == 0:
                raise CoverageError(f'repository {repo} has no commits: nothing to scan')
            blobs, at_head = _blobs(repo)
        except (OSError, ValueError, subprocess.CalledProcessError) as e:
            raise CoverageError(f'repository {repo} cannot be scanned: {type(e).__name__}') from None
        if not blobs:
            raise CoverageError(f'repository {repo} has {commits} commits and {len(blobs)} blobs: nothing to scan')

        def place(loc, name=name):
            oid = os.path.basename(loc)
            paths = sorted(blobs.get(oid, {'?'}))
            return f'{name}:{paths[0]}' + ('' if oid in at_head else ' (history only)') + \
                (f' (+{len(paths) - 1} other paths)' if len(paths) > 1 else '')
        binaries = 0
        with tempfile.TemporaryDirectory(prefix='privacy-blobs-') as tmp:
            os.chmod(tmp, 0o700)
            _write_blobs(repo, sorted(blobs), Path(tmp))
            _search(findings, vals, 'repo',
                    lambda s: [GREP, '-r', '-a', '-o', '-Z', '-H', '-F', *([] if s else ['-i']), PATTERNS, '--', tmp],
                    place=place)
            if vals.password:
                for loc, _ in grep([GREP, '-r', '-a', '-o', '-Z', '-H', '-F', PATTERNS, '--', tmp],
                                   _password_contexts(vals.password)):
                    findings.add('repo', place(loc), 'secret.operator', 'password context')
            table = vals.patterns(case_sensitive=False)
            for oid in sorted(blobs):
                body = (Path(tmp) / oid).read_bytes()
                if b'\0' not in body[:8192]:
                    continue
                binaries += 1
                for _, match in grep([GREP, '-a', '-o', '-Z', '-H', '--label', 'x', '-F', '-i', PATTERNS], table,
                                     stdin=body.hex().encode()):
                    entry = table.get(match.lower())
                    if entry and confirm(entry, body, raw=True):
                        findings.add('repo', place(oid) + ' (raw bytes)', entry[0][0], 'raw', entry[0][1])
        scanned[name] = {'path': str(repo), 'commits': commits, 'blobs': len(blobs), 'binary_blobs': binaries}
    return findings, scanned


class CoverageError(RuntimeError):
    """A scan covered nothing (an empty, missing or misconfigured destination): never a pass."""


LOG_NAMES = ('*.log', '*.log.*', '*.out', '*.err', 'stdout*', 'stderr*')


def _runs_destination(path: str) -> str:
    return 'runs_log' if any(fnmatch.fnmatch(os.path.basename(path), g) for g in LOG_NAMES) else 'runs_store'


# privacy_data_map: this check's own earlier results, which name the fields of known exceptions
# (never values) and would otherwise be flagged on every later run.
RUN_RECORD_SKIP = ('suite-envs', 'release-candidates', 'privacy_data_map')


def workstation_logs_dir(site) -> Path | None:
    """The role layout's ``<workstation root>/logs`` (or an explicit ``workstation.logs_dir``)."""
    explicit = site.get('workstation.logs_dir')
    if explicit:
        return Path(explicit)
    root = site.get('workstation.root')
    return Path(root) / 'logs' if root else None


def run_record_roots(site, *, include_logs: bool = True) -> list[Path]:
    """The workstation run records: every top-level entry of ``results_root`` except the
    skipped ones, plus the role layout's ``logs/`` when it exists."""
    root = Path(site.results_root)
    if not root.is_dir() or root.is_symlink():
        raise CoverageError(f'results_root {root} is not a directory')
    out = [p for p in sorted(root.iterdir()) if p.name not in RUN_RECORD_SKIP]
    logs = workstation_logs_dir(site) if include_logs else None
    if logs is not None and logs.is_dir() and not logs.is_symlink() and logs.resolve() not in {
            p.resolve() for p in out} and not logs.resolve().is_relative_to(root.resolve()):
        out.append(logs)
    return out


def _count_files(roots: Iterable[str]) -> int:
    n = 0
    for root in roots:
        p = Path(root)
        if p.is_symlink():
            continue
        if p.is_file():
            n += 1
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in ('suite-envs', 'release-candidates')]  # as grep excludes
            n += sum(1 for f in filenames if os.path.isfile(os.path.join(dirpath, f))
                     and not os.path.islink(os.path.join(dirpath, f)))
    return n


def scan_run_records(site, vals: Values, *, require_nonempty: bool = True) -> tuple[Findings, dict]:
    findings = Findings()
    result_roots = run_record_roots(site, include_logs=False)
    if require_nonempty and not _count_files(result_roots):
        raise CoverageError(f'no run-record files under {site.results_root}: nothing to scan')
    logs = workstation_logs_dir(site)
    if require_nonempty and logs is not None and (not logs.is_dir() or logs.is_symlink()):
        raise CoverageError(f'workstation logs {logs}: expected a non-symlink directory')
    roots = [str(p) for p in run_record_roots(site)]
    files = _count_files(roots)
    if roots and not files:
        raise CoverageError(f'no run-record files under {site.results_root} ({len(roots)} roots): nothing to scan')
    if not roots:
        # Without a root, grep -r would search the working directory instead.
        return findings, {'roots': [], 'files': 0, 'binaries': 0}
    excludes = ['--exclude-dir=suite-envs', '--exclude-dir=release-candidates']  # privacy_data_map: top level only, via the roots
    _search(findings, vals, _runs_destination,
            lambda s: [GREP, '-r', '-a', '-o', '-Z', '-H', '-F', *([] if s else ['-i']), *excludes, PATTERNS, '--', *roots])
    # Structural: a JSON field named like a secret.
    names = [f'"{n}"' for n in SECRET_FIELD_NAMES]
    for loc, match in grep([GREP, '-r', '-a', '-o', '-Z', '-H', '-F', '--include=*.json', *excludes, PATTERNS, '--', *roots], names):
        findings.add(_runs_destination(loc), loc, 'secret.field_name', match.strip('"'))
    if vals.password:
        for loc, _ in grep([GREP, '-r', '-a', '-o', '-Z', '-H', '-F', *excludes, PATTERNS, '--', *roots],
                           _password_contexts(vals.password)):
            findings.add(_runs_destination(loc), loc, 'secret.operator', 'password context')
    # Raw bytes of non-text files.
    binaries = 0
    for root in roots:
        for path in ([Path(root)] if Path(root).is_file() else Path(root).rglob('*')):
            if not path.is_file() or path.is_symlink() or path.stat().st_size > 64 << 20:
                continue
            with open(path, 'rb') as f:
                head = f.read(8192)
            if b'\0' not in head and path.suffix not in ('.bin', '.cbor', '.der'):
                continue
            binaries += 1
            table = vals.patterns(case_sensitive=False)
            for _, match in grep([GREP, '-a', '-o', '-Z', '-H', '--label', 'x', '-F', '-i', PATTERNS], table,
                                 stdin=path.read_bytes().hex().encode()):
                entry = table.get(match.lower())
                if entry and confirm(entry, path.read_bytes(), raw=True):
                    findings.add(_runs_destination(str(path)), f'{path} (raw bytes)', entry[0][0], 'raw', entry[0][1])
    return findings, {'roots': roots, 'files': files, 'binaries': binaries}


def permissions(roots: Iterable[str]) -> dict:
    roots = list(roots)
    loose_dirs, loose_files = [], []
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            if os.stat(dirpath).st_mode & 0o077:
                loose_dirs.append(dirpath)
            for f in filenames:
                p = os.path.join(dirpath, f)
                if not os.path.islink(p) and os.stat(p).st_mode & 0o077:
                    loose_files.append(p)
    top = {str(Path(r).parent): oct(os.stat(Path(r).parent).st_mode & 0o777) for r in roots}
    return {'dirs_not_owner_only': len(loose_dirs), 'files_not_owner_only': len(loose_files),
            'examples': (loose_dirs + loose_files)[:10], 'enclosing_dirs': top}


def inventory(vals: Values) -> dict:
    return {'values_by_category': vals.counts(),
            'sources': {f'{s} ({c})': n for (s, c), n in sorted(vals.sources.items())},
            'operator_password': 'collected; searched in password contexts only' if vals.password else 'not available',
            'unclassified_fields': dict(vals.unclassified.most_common()),
            'unchecked': list(UNCHECKED)}


def jetson_config(site, vals: Values) -> dict:
    """Jetson egress roots for both layouts.

    Role layout (``jetson.root`` = ``secure-leasing-cell/``): ``data/lease-acceptance``,
    ``public/`` and ``logs/``; the provider database under ``data/provider/state``;
    ``keys/`` is excluded. Legacy layout (``jetson.run_dir``): ``lease-acceptance``,
    ``public`` and ``provider/state``. ``jetson.harness_root``, ``jetson.public_dir``,
    ``jetson.logs_dir``, ``jetson.keys_dir`` and ``provider.state_dir`` override the derivations."""
    import hashlib
    root = (site.get('jetson.root') or '').rstrip('/') or None
    run_dir = (site.get('jetson.run_dir') or '').rstrip('/') or None
    if not (root or run_dir or site.get('jetson.harness_root')):
        site.require('jetson.run_dir')
    explicit = site.get('jetson.harness_root')
    candidates = [explicit.rstrip('/')] if explicit else [
        *([f'{root}/data/lease-acceptance'] if root else []), *([f'{run_dir}/lease-acceptance'] if run_dir else [])]
    public = (site.get('jetson.public_dir') or (f'{root}/public' if root else f'{run_dir}/public')).rstrip('/')
    logs = site.get('jetson.logs_dir') or (f'{root}/logs' if root else None)
    state = site.get('provider.state_dir')
    databases = [f'{state.rstrip("/")}/provider.sqlite'] if state else [
        *([f'{root}/data/provider/state/provider.sqlite'] if root else []),
        *([f'{run_dir}/provider/state/provider.sqlite'] if run_dir else [])]
    keys = (site.get('jetson.keys_dir') or (f'{root}/keys' if root else '')).rstrip('/')
    excluded = [keys] if keys else []
    if run_dir:
        excluded.append(f'{run_dir}/private')
    return {'harness_root': candidates[0], 'harness_root_candidates': candidates,
            'historical_public': public, 'public_dir': public, 'logs_dir': logs,
            'provider_databases': databases, 'excluded': excluded,
            'cell_comms_key': site.require('cell.comms_private_key'), 'tls_key': site.get('jetson.coordinator.tls_key'),
            'home': f'/home/{site.get("jetson.ssh_user") or "jetson"}',
            'password_sha256': hashlib.sha256(vals.password.encode()).hexdigest() if vals.password else None}


def scan_jetson(site, vals: Values, jetson) -> tuple[Findings, dict]:
    """Run privacy_jetson.py on the Jetson (script and configuration on stdin)."""
    cfg = jetson_config(site, vals)
    script = (HERE / 'privacy_jetson.py').read_text() + f'\nmain(json.loads({json.dumps(json.dumps(cfg))}))\n'
    r = jetson.run(['python3', '-'], input=script, timeout=900)
    if not r.ok:
        raise RuntimeError(f'Jetson privacy scan failed: {REDACT.sub("<redacted>", r.stderr)[-300:]}')
    out = json.loads(r.stdout.strip().splitlines()[-1])
    if not out.get('files_scanned'):
        raise CoverageError('Jetson privacy scan covered no files (roots '
                            + json.dumps(out.get('roots_scanned') or {}, sort_keys=True) + '); check the egress roots')
    expected = {'harness', 'public'}
    if cfg['logs_dir']:
        expected.add('logs')
    missing = sorted(expected & set(out.get('roots_missing') or ()))
    if missing:
        raise CoverageError('Jetson privacy scan found no ' + ' or '.join(missing) + ' root (harness candidates '
                            + json.dumps(cfg['harness_root_candidates']) + ', public ' + json.dumps(cfg['public_dir'])
                            + ', logs ' + json.dumps(cfg['logs_dir']) + ')')
    counts = out.get('files_by_root') or {}
    empty = sorted(surface for surface in expected if counts.get(surface, 0) <= 0)
    if empty:
        raise CoverageError('Jetson privacy scan covered no files on: ' + ', '.join(empty))
    findings = Findings()
    for row in out.pop('findings'):
        findings.add(row['destination'], row['place'], row['category'], row['encoding'],
                     '/'.join(row['fields']), n=row['count'])
    return findings, {**out, 'harness_root': (out.get('roots_scanned') or {}).get('harness', cfg['harness_root']),
                      'historical_public': cfg['historical_public']}
