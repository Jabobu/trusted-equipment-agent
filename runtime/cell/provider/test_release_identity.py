"""Both release names, with the identity derived from the release's own manifests."""
import hashlib
import os
from types import SimpleNamespace

import pytest

from runtime.cell.provider import release_identity as R

SRC, DEP = 'a' * 64, 'b' * 64
ID = hashlib.sha256((SRC + DEP).encode()).hexdigest()


@pytest.mark.parametrize('prefix', ['release-', 'stage-e-v6-'])
def test_each_supported_name_with_the_derived_identity_is_accepted(tmp_path, prefix):
    release = tmp_path / (prefix + ID)
    release.mkdir()
    assert R.check(release, SRC, DEP, trusted=False) == ID
    assert R.name_identity(release.name) == ID


@pytest.mark.parametrize('name', ['release-' + '0' * 64, 'stage-e-v6-' + '0' * 64, 'release-' + ID.upper(),
                                  'release-' + ID[:-1], 'stage-e-v7-' + ID, 'release_' + ID, ID, 'release-' + ID + '.partial'])
def test_other_names_are_refused(tmp_path, name):
    release = tmp_path / name
    release.mkdir()
    with pytest.raises(ValueError, match='name does not match'):
        R.check(release, SRC, DEP)


def test_a_publication_must_be_root_owned_and_immutable(tmp_path, monkeypatch):
    release = tmp_path / ('release-' + ID)
    release.mkdir(mode=0o755)
    with pytest.raises(ValueError, match='must be directly under /opt/manufacturing-cell/releases'):
        R.check(release, SRC, DEP)
    monkeypatch.setattr(R, 'PUBLICATION_PARENT', tmp_path)
    me = (os.getuid(), os.getgid())
    tmp_path.chmod(0o755)
    release.chmod(0o555)
    assert R.check(release, SRC, DEP, owner=me) == ID
    release.chmod(0o775)
    with pytest.raises(ValueError, match='group/other write'):
        R.check(release, SRC, DEP, owner=me)
    release.chmod(0o755)
    link = tmp_path / ('stage-e-v6-' + ID)
    link.symlink_to(release)
    with pytest.raises(ValueError, match='not a real directory'):
        R.check(link, SRC, DEP, owner=me, trusted=True)


def test_publication_parent_and_its_ancestors_must_be_canonical(tmp_path, monkeypatch):
    base = tmp_path / 'real'
    release = base / 'releases' / ('release-' + ID)
    release.mkdir(parents=True)
    release.parent.chmod(0o755)
    release.chmod(0o755)
    link = tmp_path / 'link'
    link.symlink_to(release.parent)
    monkeypatch.setattr(R, 'PUBLICATION_PARENT', link)
    with pytest.raises(ValueError, match='not a real directory'):
        R.check(link / release.name, SRC, DEP)
    link.unlink()
    link.symlink_to(base)
    monkeypatch.setattr(R, 'PUBLICATION_PARENT', link / 'releases')
    with pytest.raises(ValueError, match='not canonical'):
        R.check(link / 'releases' / release.name, SRC, DEP, owner=(os.getuid(), os.getgid()))


@pytest.mark.parametrize('owner', [(10, 0), (0, 10)])
def test_default_trust_rejects_foreign_publication_owner(tmp_path, monkeypatch, owner):
    release = tmp_path / ('release-' + ID)
    release.mkdir(mode=0o755)
    monkeypatch.setattr(R, 'PUBLICATION_PARENT', tmp_path)
    lstat = os.lstat

    def publication_stat(path, *args, **kwargs):
        info = lstat(path, *args, **kwargs)
        if path in (tmp_path, release):
            uid, gid = owner if path == release else (0, 0)
            return SimpleNamespace(st_mode=info.st_mode, st_uid=uid, st_gid=gid)
        return info

    monkeypatch.setattr(R.os, 'lstat', publication_stat)
    with pytest.raises(ValueError, match='not owned by 0:0'):
        R.check(release, SRC, DEP)
