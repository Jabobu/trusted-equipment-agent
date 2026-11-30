"""Host test of the packager's file selection (no release is built)."""
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location('jetson_package_source', Path(__file__).with_name('jetson_package_source.py'))
source = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source)


def test_only_the_reviewed_lab_tool_passes_the_test_path_exclusion():
    assert source.permitted('runtime/cell/tee/ta/prc/tests/lab_withhold_response.py')
    for name in ('runtime/cell/tee/ta/prc/tests/loss_relay.py',
                 'runtime/cell/tee/ta/prc/tests/test_lab_withhold_response.py',
                 'runtime/cell/coordinator/tests/anything.py'):
        assert not source.permitted(name), name


def test_ordinary_selection_is_unchanged():
    assert source.permitted('runtime/cell/coordinator/server.py')
    assert source.permitted('runtime/prc/transport.py')
    assert not source.permitted('runtime/cell/coordinator/test_auth_session.py')


def test_offline_authority_tools_are_not_in_the_device_release():
    repo = Path(__file__).resolve().parents[3]
    offline = [path.relative_to(repo).as_posix() for path in (repo / 'aztec/apps/admission_authority').iterdir()]
    offline += ['aztec/scripts/lib/admission_authority.ts', 'scripts/admission/derive_enrollment_policy.py']
    assert offline and not any(source.permitted(name) for name in offline)
    selected = source.selected_sources(repo)
    assert not any(name.startswith('aztec/apps/admission_authority/') or 'admission_authority' in Path(name).name for name in selected)
    # Nothing selected for the device imports the offline helper.
    for name in selected:
        if name.endswith(('.ts', '.mjs')) and (repo / name).is_file():
            assert 'lib/admission_authority' not in (repo / name).read_text(encoding='utf-8'), name


def test_provider_sources_are_selected_but_tests_are_excluded():
    repo = Path(__file__).resolve().parents[3]
    provider = repo / 'runtime/cell/provider'
    files = [path.relative_to(repo).as_posix() for path in provider.rglob('*') if path.is_file()]
    modules = [name for name in files if name.endswith('.py')
               and '/tests/' not in name and not Path(name).name.startswith('test_')]
    tests = [name for name in files if '/tests/' in name or Path(name).name.startswith('test_')]
    assert 'runtime/cell/provider/__main__.py' in modules
    assert 'runtime/cell/provider/settlement.py' in modules
    assert tests
    assert all(source.permitted(name) for name in modules)
    assert not any(source.permitted(name) for name in tests)


def _assemble(repo, out, helpers):
    import subprocess, sys
    subprocess.run([sys.executable, str(Path(__file__).with_name('jetson_package_source.py')), '--repo', str(repo),
                    '--output', str(out), '--tee-helper', str(helpers / 'tee_helper'),
                    '--prc-lease-helper', str(helpers / 'prc_lease_helper')], check=True, capture_output=True)
    return (out / 'manifest.json').read_bytes(), __import__('json').loads((out / 'provenance.json').read_text())


def test_release_identity_does_not_depend_on_the_recording_commit(tmp_path):
    """A commit that changes only unpackaged files (here the README naming the identity) keeps the manifest."""
    import hashlib, json, subprocess
    repo = tmp_path / 'repo'
    names = list(source.GENERATED) + list(source.PRC_IMAGE_RECIPE) + [
        'runtime/prc/transport.py', 'runtime/cell/installer/jetson_package_runtime.json'] + [
        'runtime/cell/installer/' + n for n in ('jetson_package_coordinator.py', 'jetson_package_transaction.py',
                                                 'jetson_package_inventory.py', 'jetson_package_source.py')]
    for name in names:
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(name + '\n')
    (repo / 'README.md').write_text('release: unknown\n')
    git = lambda *a: subprocess.run(['git', '-C', str(repo), *a], check=True, capture_output=True, text=True).stdout
    git('init', '-q'); git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'add', '-A')
    git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-qm', 'one')
    helpers = tmp_path / 'helpers'; helpers.mkdir()
    for n in ('tee_helper', 'prc_lease_helper'):
        (helpers / n).write_bytes(n.encode())
    first, prov1 = _assemble(repo, tmp_path / 'out1', helpers)
    (repo / 'README.md').write_text('release: ' + hashlib.sha256(first).hexdigest() + '\n')
    git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-qam', 'name the release')
    second, prov2 = _assemble(repo, tmp_path / 'out2', helpers)
    assert first == second
    manifest = json.loads(first)
    packaged = {row['path'] for row in manifest['files']}
    assert set(source.PRC_IMAGE_RECIPE) <= packaged and 'integration/prc/runtime_manifest.v6.json' in packaged
    assert 'base_commit' not in manifest and 'tracked_worktree_diff_sha256' not in manifest
    assert prov1['base_commit'] != prov2['base_commit']
    assert prov1['manifest_sha256'] == prov2['manifest_sha256'] == hashlib.sha256(first).hexdigest()


def test_the_release_ships_the_coordinator_recipe_and_pins_it_without_an_image_id():
    """runtime_manifest.v6.json carries the site-independent recipe digests; the site supplies the image ID."""
    import hashlib, json, re
    repo = Path(__file__).resolve().parents[3]
    selected = source.selected_sources(repo)
    assert set(source.PRC_IMAGE_RECIPE) <= set(selected)
    runtime = json.loads((repo / 'runtime/cell/installer/jetson_package_runtime.json').read_text())
    pins = {'jetson_prc_dockerfile_sha256': 'docker/PRC.Dockerfile',
            'jetson_prc_apt_lock_sha256': 'docker/arm64-apt.lock.json',
            'jetson_prc_wheel_lock_sha256': 'docker/arm64-wheels.lock.json',
            'jetson_prc_requirements_sha256': 'docker/prc-requirements.lock',
            'jetson_prc_image_check_sha256': 'docker/verify_prc_image.py'}
    for field, name in pins.items():
        assert runtime[field] == hashlib.sha256((repo / name).read_bytes()).hexdigest(), field
    apt = json.loads((repo / 'docker/arm64-apt.lock.json').read_text())
    assert runtime['ros_base_index'] == apt['base_image']['reference']
    assert runtime['ros_base_arm64_manifest'] == apt['base_image']['platform_manifest_digest']
    assert runtime['jetson_prc_image_platform'] == 'linux/arm64'
    assert runtime['jetson_prc_apt_snapshot'] == apt['snapshot']['url']
    assert 'jetson.coordinator.image_id' in runtime['jetson_prc_image_selection']
    # Site-independent: no local image ID, distribution or stale context digest.
    for stale in ('jetson_prc_image_id', 'jetson_prc_image_distribution', 'jetson_prc_context_sha256'):
        assert stale not in runtime
    image_ids = {v for v in runtime.values() if isinstance(v, str) and re.fullmatch(r'sha256:[0-9a-f]{64}', v)}
    assert image_ids == {runtime['ros_base_arm64_manifest'], runtime['aztec_image_arm64_manifest']}
