"""Host checks for retained coordinator archive path validation."""
import os
import re

import pytest

from runtime.cell.installer.jetson_package_coordinator import check_archive


def test_archive_may_be_new_or_an_owner_only_directory(tmp_path):
    archive = tmp_path / 'archive'
    check_archive(archive)
    archive.mkdir(mode=0o700)
    check_archive(archive)


def test_archive_refuses_unsafe_paths(tmp_path, monkeypatch):
    archive = tmp_path / 'archive'
    archive.symlink_to(tmp_path / 'missing')
    with pytest.raises(ValueError, match='symlink'):
        check_archive(archive)
    archive.unlink()
    archive.write_text('not an archive directory')
    with pytest.raises(ValueError, match='owner-only directory'):
        check_archive(archive)
    archive.unlink()
    archive.mkdir(mode=0o755)
    with pytest.raises(ValueError, match='owner-only directory'):
        check_archive(archive)
    archive.chmod(0o700)
    monkeypatch.setattr(os, 'getuid', lambda: archive.stat().st_uid + 1)
    with pytest.raises(ValueError, match='owner-only directory'):
        check_archive(archive)


import stat as _stat
from types import SimpleNamespace

from runtime.cell.installer.jetson_package_coordinator import (
    check_binding, check_role, check_socket, check_tee_device, sha256_pin)

GOOD = {'bind': '10.20.30.2', 'port': 9443, 'ros_domain': 12, 'node_url': 'http://10.20.30.1:8080',
        'wallet_alias': 'cell'}


def test_binding_accepts_site_values_and_returns_them():
    assert check_binding(GOOD) == ('10.20.30.2', 9443, 12, 'http://10.20.30.1:8080')
    assert check_binding({**GOOD, 'node_url': 'https://node.example:443/'})[3] == 'https://node.example:443/'


@pytest.mark.parametrize('change, message', [
    ({'bind': '0.0.0.0'}, 'one interface'), ({'bind': '224.0.0.1'}, 'one interface'), ({'bind': 'host'}, 'IPv4'),
    ({'bind': None}, 'IPv4'), ({'port': 0}, 'port'), ({'port': 70000}, 'port'), ({'port': '9443'}, 'port'),
    ({'port': True}, 'port'), ({'ros_domain': 233}, 'ros_domain'), ({'ros_domain': -1}, 'ros_domain'),
    ({'ros_domain': '76'}, 'ros_domain'), ({'node_url': 'ftp://h'}, 'node_url'), ({'node_url': 'http://h/x'}, 'node_url'),
    ({'node_url': None}, 'node_url'), ({'wallet_alias': ''}, 'alias')])
def test_binding_refuses_malformed_values(change, message):
    with pytest.raises(ValueError, match=message):
        check_binding({**GOOD, **change})


def test_pins_must_be_sha256_hex():
    assert sha256_pin('a' * 64, 'pin') == 'a' * 64
    for bad in ('A' * 64, 'a' * 63, None, 123):
        with pytest.raises(ValueError, match='SHA-256'):
            sha256_pin(bad, 'pin')


def test_role_refuses_root_and_the_root_group():
    check_role(1000, 1000, [1000, 44])
    for uid, gid, groups in ((0, 1000, []), (1000, 0, []), (1000, 1000, [0])):
        with pytest.raises(ValueError, match='root'):
            check_role(uid, gid, groups)


def test_docker_socket_must_be_a_group_socket_not_world_writable():
    sock = lambda mode, gid: SimpleNamespace(st_mode=_stat.S_IFSOCK | mode, st_gid=gid)
    check_socket(sock(0o660, 1000), 1000, [])
    check_socket(sock(0o660, 990), 1000, [990])
    with pytest.raises(ValueError, match='group'):
        check_socket(sock(0o660, 990), 1000, [44])
    with pytest.raises(ValueError, match='world-writable'):
        check_socket(sock(0o666, 1000), 1000, [])
    with pytest.raises(ValueError, match='not a socket'):
        check_socket(SimpleNamespace(st_mode=_stat.S_IFREG | 0o660, st_gid=1000), 1000, [])


def test_tee_device_number_is_read_from_the_root_owned_device():
    dev = lambda mode, uid, rdev: SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=0, st_rdev=rdev)
    assert check_tee_device(dev(_stat.S_IFCHR | 0o660, 0, os.makedev(247, 0))) == (247, 0)
    assert check_tee_device(dev(_stat.S_IFCHR | 0o660, 0, os.makedev(240, 3))) == (240, 3)
    for bad in (dev(_stat.S_IFREG | 0o660, 0, 0), dev(_stat.S_IFCHR | 0o660, 1000, os.makedev(247, 0))):
        with pytest.raises(ValueError, match='TEE device'):
            check_tee_device(bad)


# ---------------------------------------------------------------- v8
import hashlib as _hashlib
import json as _json
import sys as _sys
from pathlib import Path as _Path

from runtime.cell.installer import jetson_package_coordinator as L

IMAGE = 'sha256:' + '7' * 64


def test_a_v7_or_unknown_configuration_is_refused(tmp_path, monkeypatch):
    for schema in ('lease_coordinator_config/v7', None, 'lease_coordinator_config/v9'):
        cfg = tmp_path / 'c.json'
        cfg.write_text(_json.dumps({'schema_version': schema}))
        monkeypatch.setattr(_sys, 'argv', ['launcher', '--config', str(cfg)])
        with pytest.raises(ValueError, match='unexpected configuration schema'):
            L.main()
    assert L.SCHEMA == 'lease_coordinator_config/v8'


@pytest.mark.parametrize('change, message', [
    ({'image_id': None}, 'image_id'), ({'image_id': 'sha256:' + 'A' * 64}, 'image_id'),
    ({'image_id': 'd777126a'}, 'image_id'), ({'image_platform': None}, 'image_platform'),
    ({'image_platform': 'arm64'}, 'image_platform'), ({'image_platform': 'linux/ARM64'}, 'image_platform')])
def test_missing_or_malformed_image_selection_is_refused(change, message):
    with pytest.raises(ValueError, match=message):
        L.check_image_config({'image_id': IMAGE, 'image_platform': 'linux/arm64', **change})


@pytest.mark.parametrize('variant, platform', [
    pytest.param({}, 'linux/arm64', id='variant-absent'),
    pytest.param({'Variant': ''}, 'linux/arm64', id='variant-empty'),
    pytest.param({'Variant': None}, 'linux/arm64', id='variant-null'),
    pytest.param({'Variant': 'v8'}, 'linux/arm64', id='variant-allowed'),
    pytest.param({'Variant': 'v8'}, 'linux/arm64/v8', id='variant-required'),
])
def test_inspected_image_accepts_matching_platforms(variant, platform):
    inspected = _json.dumps({'Id': IMAGE, 'Os': 'linux', 'Architecture': 'arm64', **variant}) + '\n'
    L.check_image(inspected, IMAGE, platform)


@pytest.mark.parametrize('inspected', [
    '', '{', '[]', 'null', '{"Os":"linux","Architecture":"arm64"}',
    _json.dumps({'Id': 'sha256:' + '8' * 64, 'Os': 'linux', 'Architecture': 'arm64'}),
])
def test_inspected_image_requires_json_with_matching_id(inspected):
    with pytest.raises(ValueError, match='^PRC image identity mismatch$'):
        L.check_image(inspected, IMAGE, 'linux/arm64')


@pytest.mark.parametrize('inspected', [
    pytest.param(
        f'{{"Id": "sha256:{"8" * 64}", "Id": "{IMAGE}", "Os": "linux", "Architecture": "arm64"}}',
        id='conflicting-id-with-matching-last-value',
    ),
    pytest.param(
        f'{{"Id": "{IMAGE}", "Os": "linux", "Architecture": "arm64", '
        '"Config": {"Labels": {"name": "prc", "name": "prc"}}}',
        id='repeated-nested-key-with-identical-values',
    ),
])
def test_inspected_image_rejects_duplicate_json_keys(inspected):
    with pytest.raises(ValueError, match='^PRC image identity mismatch$'):
        L.check_image(inspected, IMAGE, 'linux/arm64')


@pytest.mark.parametrize('constant', ['NaN', 'Infinity', '-Infinity'])
def test_inspected_image_rejects_nonstandard_json_constants(constant):
    inspected = f'{{"Id": "{IMAGE}", "Os": "linux", "Architecture": "arm64", "Size": {constant}}}'
    with pytest.raises(ValueError, match='^PRC image identity mismatch$'):
        L.check_image(inspected, IMAGE, 'linux/arm64')


@pytest.mark.parametrize('fields', [
    {'Architecture': 'arm64'}, {'Os': 'linux'},
    {'Os': '', 'Architecture': 'arm64'}, {'Os': 'linux', 'Architecture': ''},
    {'Os': 1, 'Architecture': 'arm64'}, {'Os': 'linux', 'Architecture': None},
    {'Os': 'linux', 'Architecture': 'arm64', 'Variant': 8},
])
def test_inspected_image_requires_platform_fields_with_valid_types(fields):
    with pytest.raises(ValueError, match='^PRC image platform mismatch: <invalid> is not linux/arm64$'):
        L.check_image(_json.dumps({'Id': IMAGE, **fields}), IMAGE, 'linux/arm64')


@pytest.mark.parametrize('fields, platform, got', [
    ({'Os': 'linux', 'Architecture': 'amd64'}, 'linux/arm64', 'linux/amd64'),
    ({'Os': 'linux', 'Architecture': 'arm64'}, 'linux/arm64/v8', 'linux/arm64'),
    ({'Os': 'linux', 'Architecture': 'arm64', 'Variant': 'v7'}, 'linux/arm64/v8', 'linux/arm64/v7'),
    ({'Os': 'Linux', 'Architecture': 'arm64'}, 'linux/arm64', 'Linux/arm64'),
    ({'Os': 'linux', 'Architecture': 'arm64', 'Variant': 'V8'}, 'linux/arm64', 'linux/arm64/V8'),
    ({'Os': 'linux', 'Architecture': 'arm64/v8'}, 'linux/arm64', 'linux/arm64/v8'),
])
def test_inspected_image_rejects_invalid_or_mismatched_platforms(fields, platform, got):
    message = re.escape(f'PRC image platform mismatch: {got} is not {platform}')
    with pytest.raises(ValueError, match=f'^{message}$'):
        L.check_image(_json.dumps({'Id': IMAGE, **fields}), IMAGE, platform)


def test_the_role_uid_and_gid_are_the_sites_and_this_processs():
    assert L.check_client({'client_uid': 1234, 'client_gid': 2345}, 1234, 2345) == (1234, 2345)
    for cfg, message in (({'client_uid': 1000, 'client_gid': 1000}, 'is not the launcher'),
                         ({'client_uid': 0, 'client_gid': 1234}, 'unprivileged'),
                         ({'client_uid': '1234', 'client_gid': 2345}, 'unprivileged'), ({}, 'unprivileged')):
        with pytest.raises(ValueError, match=message):
            L.check_client(cfg, 1234, 2345)


def test_the_generated_manifest_must_name_the_same_image_and_platform(tmp_path):
    from runtime.prc.test_deployment_manifest import Fixture

    fixture = Fixture(tmp_path)
    fixture.generate()
    manifest = _json.loads((tmp_path / 'out.json').read_bytes())
    image = fixture.values['jetson_coordinator_image_id']
    platform = fixture.values['jetson_coordinator_image_platform']
    L.check_manifest_image(manifest, image, platform)
    with pytest.raises(ValueError, match='different Jetson image'):
        L.check_manifest_image(manifest, IMAGE, platform)
    with pytest.raises(ValueError, match='platform'):
        L.check_manifest_image(manifest, image, 'linux/amd64')


def _release(parent, prefix, src=b'{"files":[]}', dep=b'{}'):
    s, d = _hashlib.sha256(src).hexdigest(), _hashlib.sha256(dep).hexdigest()
    release = parent / (prefix + _hashlib.sha256((s + d).encode()).hexdigest())
    (release / '.package').mkdir(parents=True)
    (release / '.package/source-manifest.json').write_bytes(src)
    (release / '.package/dependency-manifest.json').write_bytes(dep)
    release.chmod(0o555)
    parent.chmod(0o755)
    return release, s, d


@pytest.mark.parametrize('prefix', ['release-', 'stage-e-v6-'])
def test_each_release_name_is_accepted_with_its_derived_identity(tmp_path, prefix):
    release, s, d = _release(tmp_path, prefix)
    me = (os.getuid(), os.getgid())
    assert L.check_release(release, s, d, parent=tmp_path, owner=me) == release.name.split('-')[-1]


def test_release_refusals(tmp_path):
    me = (os.getuid(), os.getgid())
    release, s, d = _release(tmp_path, 'release-')
    with pytest.raises(ValueError, match='root-owned'):
        L.check_release(release, s, d, parent=tmp_path)                       # owned by this user, not root
    with pytest.raises(ValueError, match='publication directory'):
        L.check_release(release, s, d, owner=me)                              # not under /opt/manufacturing-cell
    with pytest.raises(ValueError, match='configured pins'):
        L.check_release(release, s, 'f' * 64, parent=tmp_path, owner=me)
    for name, message in (('release-' + '0' * 64, 'does not match its manifests'),
                          ('stage-e-v6-' + '0' * 64, 'does not match its manifests'),
                          (release.name.upper(), 'publication directory'), ('stage-e-v7-' + '0' * 64, 'publication directory')):
        moved = release.rename(tmp_path / name)
        with pytest.raises(ValueError, match=message):
            L.check_release(moved, s, d, parent=tmp_path, owner=me)
        release = moved.rename(release)
    release.chmod(0o775)
    with pytest.raises(ValueError, match='root-owned'):
        L.check_release(release, s, d, parent=tmp_path, owner=me)


def test_mounts_are_narrow_disjoint_and_never_cover_inputs_or_the_launcher(tmp_path):
    p = lambda n: tmp_path / n
    ro = [p('release'), p('scene'), p('keys/tls-key.pem'), p('public/policy.json')]
    rw = [p('data/aztec'), p('data/coordinator/instances/x/state'), p('data/coordinator/receipts'),
          p('data/coordinator/activations'), p('data/coordinator/control')]
    mounts = L.plan_mounts(readonly=ro, writable=rw, protected=[p('data/coordinator/instances/x/config.json'), p('keys')])
    assert mounts == [(x, True) for x in ro] + [(x, False) for x in rw]
    assert tmp_path not in [m for m, _ in mounts] and p('data') not in [m for m, _ in mounts]
    with pytest.raises(ValueError, match='overlap'):
        L.plan_mounts(readonly=ro, writable=[p('data'), p('data/aztec')], protected=[])
    with pytest.raises(ValueError, match='contains'):
        L.plan_mounts(readonly=ro, writable=[p('data/coordinator/instances/x')],
                      protected=[p('data/coordinator/instances/x/config.json')])
    with pytest.raises(ValueError, match='contains'):
        L.plan_mounts(readonly=ro, writable=[tmp_path], protected=[])         # the role root holds keys/


def test_the_launcher_has_no_enforced_constant_image_and_no_role_root_mount():
    text = (_Path(L.__file__)).read_text()
    assert "IMAGE='" not in text and not re.search(r"'sha256:[0-9a-f]{64}'", text)
    assert '(run,False)' not in text and "'run_root'" not in text
    assert "'AZTEC_TSX_EXTERNAL_ROOT':str(work)" in text
