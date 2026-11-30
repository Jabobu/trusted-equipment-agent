"""Names of published releases.

A release directory is named after its content identity
``sha256(source_manifest_sha256 + dependency_manifest_sha256)`` (64 lowercase hex
digits). New publications use ``release-<identity>``; releases published before
the neutral name keep their exact ``stage-e-v6-<identity>`` name. Both are
accepted only with the identity derived from the release's own manifests, and a
release in the publication directory must also be root-owned and immutable,
directly under the canonical root-owned publication parent.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path

PREFIXES = ('release-', 'stage-e-v6-')
NAME = re.compile(r'(?:release|stage-e-v6)-([0-9a-f]{64})')
PUBLICATION_PARENT = Path('/opt/manufacturing-cell/releases')


def identity(source_sha256: str, dependency_sha256: str) -> str:
    return hashlib.sha256((source_sha256 + dependency_sha256).encode()).hexdigest()


def name_identity(name: str) -> str | None:
    """The identity a release directory name carries, or None for any other name."""
    m = NAME.fullmatch(name)
    return m.group(1) if m else None


def name_matches(name: str, release_identity: str) -> bool:
    return name in tuple(prefix + release_identity for prefix in PREFIXES)


def trusted_problem(release: Path, *, owner: tuple[int, int] = (0, 0)) -> str | None:
    """Why ``release`` is not an immutable root-owned publication (None when it is)."""
    if release.parent != PUBLICATION_PARENT:
        return f'{release} must be directly under {PUBLICATION_PARENT}'
    for path in (release.parent, release):
        try:
            info = os.lstat(path)
        except OSError as e:
            return f'{path}: {e.strerror}'
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            return f'{path} is not a real directory'
        if (info.st_uid, info.st_gid) != owner or info.st_mode & 0o022:
            return f'{path} is not owned by {owner[0]}:{owner[1]} with no group/other write'
    try:
        if release != release.resolve(strict=True):
            return f'{release} is not canonical'
    except (OSError, RuntimeError) as e:
        return f'{release}: {e}'
    return None


def check(release: Path, source_sha256: str, dependency_sha256: str, *, trusted: bool = True,
          owner: tuple[int, int] = (0, 0)) -> str:
    """The identity of ``release`` after checking its name against its manifests'
    digests and, by default, checking its canonical publication and ownership."""
    release = Path(release)
    value = identity(source_sha256, dependency_sha256)
    if not name_matches(release.name, value):
        raise ValueError('release name does not match its manifests')
    if trusted is not False:
        problem = trusted_problem(release, owner=owner)
        if problem:
            raise ValueError(f'release is not an immutable root-owned publication: {problem}')
    return value
