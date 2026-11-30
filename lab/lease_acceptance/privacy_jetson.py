"""Jetson half of the privacy check (design/PRIVACY_CHECK.md, destination ``jetson_egress``).

Streamed to ``python3 -`` on the Jetson with its configuration appended to the
script text (never argv). It reads the cell's secrets there, searches the harness
tree, the ``public/`` exchange folder and the role ``logs/`` for them, and prints
one JSON line of categories, places, encodings and counts. No value, digest of a
value or part of one is printed.

Both layouts are supported. The configuration names candidate harness roots in
order (the role layout's ``data/lease-acceptance`` first, then the legacy
``<run_dir>/lease-acceptance``); the first existing one is scanned. The
restricted provider database is located, never scanned as egress, and the
private ``keys/`` directories are excluded from every egress root.

Standalone on purpose: only the standard library and ``cryptography`` (for the
TLS key's scalar) are used, and nothing is imported from the harness.
"""
import base64
import hashlib
import json
import os
import stat

SECRET_FIELD_NAMES = ('ticket_randomness', 'private_key', 'client_authorization_private_key', 'channel_decryption_key',
                      'seed_hex', 'secret_key', 'signing_key', 'cell_salt', 'oem_blind')
STORE_PREFIXES = ('manifest', 'cell_private_state')
MIN_SIGNIFICANT_BYTES = 12


def _hex_bytes(text):
    """A field value as bytes: an int, a 0x-hex or bare hex string, or a decimal string."""
    if isinstance(text, bool):
        return None
    if isinstance(text, int):
        return text.to_bytes(32, 'big') if 0 <= text < 1 << 256 else None
    if not isinstance(text, str):
        return None
    t = text.strip()
    if t.lower().startswith('0x'):
        t = t[2:]
    elif t.isdigit() and len(t) >= 20:
        n = int(t)
        return n.to_bytes(32, 'big') if n < 1 << 256 else None
    try:
        return bytes.fromhex(t) if t and len(t) % 2 == 0 else None
    except ValueError:
        return None


def _walk(value, key=''):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _walk(v, k)
    elif isinstance(value, list):
        for v in value:
            yield from _walk(v, key)
    else:
        yield key, value


def _inside(path, roots):
    real = os.path.realpath(path)
    return any(real == r or real.startswith(r.rstrip('/') + '/') for r in roots)


def _files(root, excluded=()):
    excluded = [os.path.realpath(e) for e in excluded]
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not _inside(os.path.join(dirpath, d), excluded))
        for f in sorted(filenames):
            p = os.path.join(dirpath, f)
            if os.path.isfile(p) and not os.path.islink(p) and not _inside(p, excluded):
                yield p


def roots(cfg):
    """The egress roots that exist: harness (first existing candidate), public/ and logs/.

    Refuses an egress root that is, or lies inside, an excluded private directory."""
    candidates = [c for c in (cfg.get('harness_root_candidates') or [cfg['harness_root']]) if c]
    harness = next((c for c in candidates if os.path.isdir(c) and not os.path.islink(c)), None)
    public = cfg.get('public_dir') or cfg.get('historical_public')
    found = {'harness': harness,
             'public': public if public and os.path.isdir(public) and not os.path.islink(public) else None,
             'logs': cfg.get('logs_dir') if cfg.get('logs_dir') and os.path.isdir(cfg['logs_dir'])
             and not os.path.islink(cfg['logs_dir']) else None}
    excluded = [e for e in cfg.get('excluded', ()) if e]
    for kind, root in found.items():
        if root and _inside(root, [os.path.realpath(e) for e in excluded]):
            raise ValueError(f'{kind} egress root is inside an excluded private directory')
    return found, excluded


def _is_store(path, historical_public):
    """Cell-owned stores in the harness tree (the sources); nothing in public/ is a store."""
    if path.startswith(historical_public.rstrip('/') + '/'):
        return False
    base = os.path.basename(path)
    return base.startswith(STORE_PREFIXES) and base.endswith('.json') or '/inputs/' in path


def _egress(cfg):
    found, excluded = roots(cfg)
    return [r for r in (found['harness'], found['public'], found['logs']) if r], excluded, found


def collect(cfg):
    secrets = {}  # bytes -> (category, field)
    egress, excluded, _ = _egress(cfg)
    for root in egress:
        for path in _files(root, excluded):
            if not path.endswith('.json'):
                continue
            try:
                with open(path) as f:
                    data = json.load(f)
            except (ValueError, UnicodeDecodeError, OSError):
                continue
            for key, value in _walk(data):
                if key == 'ticket_randomness':
                    raw = _hex_bytes(value)
                    if raw:
                        secrets[raw] = ('secret.cell', 'ticket_randomness')
    with open(cfg['cell_comms_key']) as f:
        raw = _hex_bytes(json.load(f).get('private_key', ''))
    if raw:
        secrets[raw] = ('secret.cell', 'cell comms private key')
    if cfg.get('tls_key') and os.path.isfile(cfg['tls_key']):
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        with open(cfg['tls_key'], 'rb') as f:
            key = load_pem_private_key(f.read(), None)
        n = key.private_numbers().private_value
        secrets[n.to_bytes((n.bit_length() + 7) // 8, 'big')] = ('secret.cell', 'coordinator TLS key')
    return {raw: v for raw, v in secrets.items() if len(raw.lstrip(b'\0')) >= MIN_SIGNIFICANT_BYTES}


def encodings(raw):
    out = [('hex', raw.hex().encode(), True)]
    if len(raw) <= 32:
        dec = str(int.from_bytes(raw, 'big'))
        if len(dec) >= 30:
            out.append(('decimal', dec.encode(), True))
    for name, enc in (('base64', base64.b64encode), ('base64url', base64.urlsafe_b64encode)):
        out.append((name, enc(raw).rstrip(b'='), False))
    out.append(('raw', raw, False))
    return out


def scan(cfg):
    secrets = collect(cfg)
    egress, excluded, found = _egress(cfg)
    public = found['public'] or cfg.get('public_dir') or cfg.get('historical_public') or '/nonexistent'
    patterns = [(cat, field, name, p, folded) for raw, (cat, field) in secrets.items()
                for name, p, folded in encodings(raw)]
    findings, scanned, stores = {}, 0, 0
    per_root = dict.fromkeys(found, 0)
    for surface, root in found.items():
        if not root:
            continue
        for path in _files(root, excluded):
            if _is_store(path, public):
                stores += 1
                continue
            scanned += 1
            per_root[surface] += 1
            with open(path, 'rb') as f:
                body = f.read()
            lower = body.lower()
            for cat, field, name, p, folded in patterns:
                n = (lower if folded else body).count(p)
                if n:
                    k = (path, cat, name)
                    findings.setdefault(k, [0, set()])
                    findings[k][0] += n
                    findings[k][1].add(field)
            if path.endswith('.json'):
                for fname in SECRET_FIELD_NAMES:
                    n = body.count(b'"%s"' % fname.encode())
                    if n:
                        findings.setdefault((path, 'secret.field_name', fname), [0, set()])[0] += n
    rows = [{'destination': 'jetson_egress', 'place': p, 'category': c, 'encoding': e, 'count': n,
             'fields': sorted(fs)} for (p, c, e), (n, fs) in sorted(findings.items())]
    want = cfg.get('password_sha256')
    if want:
        for root in [cfg['home'], *egress]:
            if not os.path.isdir(root):
                continue
            names = os.listdir(root) if root == cfg['home'] else [os.path.basename(p) for p in _files(root, excluded)]
            for name in names:
                for candidate in (name, name.replace('\\n', ''), name.rstrip('\n')):
                    if hashlib.sha256(candidate.encode()).hexdigest() == want:
                        rows.append({'destination': 'jetson_home', 'place': os.path.join(root, '<file named with '
                                     'the password>'), 'category': 'secret.operator', 'encoding': 'file name',
                                     'count': 1, 'fields': []})
                        break
    counts = {}
    for cat, field in secrets.values():
        counts[field] = counts.get(field, 0) + 1
    # The provider database is outside the harness egress tree.  Record it as
    # restricted state rather than scanning its retained inputs as egress.
    databases = cfg.get('provider_databases') or [
        os.path.join(os.path.dirname(found['harness'] or cfg['harness_root']), 'provider', 'state', 'provider.sqlite')]
    restricted_stores = [path for database in databases for path in (database, database + '-journal')
                         if os.path.isfile(path) and not os.path.islink(path)]
    return {'collected': counts, 'files_scanned': scanned, 'stores_skipped': stores, 'findings': rows,
            'restricted_stores': restricted_stores,
            'roots_scanned': {kind: root for kind, root in found.items() if root},
            'files_by_root': per_root, 'roots_missing': sorted(k for k, r in found.items() if not r),
            'permissions': permissions(egress)}


def permissions(roots):
    loose = []
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            for p in [dirpath] + [os.path.join(dirpath, f) for f in filenames]:
                if not os.path.islink(p) and os.stat(p).st_mode & 0o077:
                    loose.append(p)
    return {'not_owner_only': len(loose), 'examples': loose[:10],
            'roots': {r: oct(stat.S_IMODE(os.stat(r).st_mode)) for r in roots}}


def main(cfg):
    print(json.dumps(scan(cfg), sort_keys=True))
