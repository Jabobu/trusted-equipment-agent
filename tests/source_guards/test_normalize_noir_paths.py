"""Compiled Noir artifacts carry no build-machine paths after aztec/scripts/normalize_noir_paths.py."""
import importlib.util
import json
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('normalize_noir_paths', REPO / 'aztec/scripts/normalize_noir_paths.py')
norm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(norm)


def artifact(tmp_path, paths):
    data = {'noir_version': 'x', 'hash': '1', 'abi': {'parameters': []}, 'bytecode': 'AAAA',
            'file_map': {str(i): {'source': f'src{i}', 'path': p} for i, p in enumerate(paths)}}
    f = tmp_path / 'a.json'
    f.write_text(json.dumps(data, separators=(',', ':')))
    return f, data


def test_only_file_map_paths_change_and_two_build_folders_agree(tmp_path):
    out = []
    for build in ('/home/alice/work', '/srv/ci/build-7'):
        d = tmp_path / build.strip('/').replace('/', '_'); d.mkdir()
        f, before = artifact(d, [f'{build}/aztec/circuit/src/main.nr', f'/home/x/nargo/github.com/n/p/src/lib.nr',
                                 'std/field/mod.nr'])
        assert norm.rewrite(f, f'{build}/aztec', '/home/x/nargo')
        after = json.loads(f.read_text())
        assert {k: v for k, v in after.items() if k != 'file_map'} == {k: v for k, v in before.items() if k != 'file_map'}
        assert [v['path'] for v in after['file_map'].values()] == [
            'aztec/circuit/src/main.nr', 'nargo/github.com/n/p/src/lib.nr', 'std/field/mod.nr']
        out.append(f.read_bytes())
    assert out[0] == out[1]
    assert not norm.rewrite(f, '/srv/ci/build-7/aztec', '/home/x/nargo')  # idempotent


def test_unknown_absolute_paths_are_refused(tmp_path):
    f, _ = artifact(tmp_path, ['/opt/elsewhere/src/main.nr'])
    with pytest.raises(ValueError, match='unexpected absolute source path'):
        norm.rewrite(f, '/home/alice/work/aztec', '/home/alice/nargo')


def test_build_script_normalizes_right_after_compiling():
    script = (REPO / 'aztec/scripts/build_native.sh').read_text()
    compile_at = script.index('"$nargo" compile')
    assert compile_at < script.index('scripts/normalize_noir_paths.py') < script.index('docker run')


def test_main_accepts_home_nargo_when_stale_nargo_home_env_differs(tmp_path, monkeypatch):
    import sys

    fake_home = tmp_path / 'clean-home'
    fake_home.mkdir()
    stale_nargo = tmp_path / 'stale-nargo'
    stale_nargo.mkdir()
    root_dir = tmp_path / 'checkout' / 'aztec'
    root_dir.mkdir(parents=True)
    target_dir = root_dir / 'circuit' / 'target'
    target_dir.mkdir(parents=True)

    f, before = artifact(
        target_dir,
        [
            f'{root_dir}/circuit/src/main.nr',
            f'{fake_home}/nargo/github.com/noir-lang/poseidon/v0.3.0/src/poseidon2.nr',
            'std/field/mod.nr',
        ],
    )
    monkeypatch.setenv('HOME', str(fake_home))
    monkeypatch.setenv('NARGO_HOME', str(stale_nargo))
    monkeypatch.setattr(sys, 'argv', ['normalize_noir_paths.py', str(target_dir), '--root', str(root_dir)])
    norm.main()

    after = json.loads(f.read_text())
    assert [v['path'] for v in after['file_map'].values()] == [
        'aztec/circuit/src/main.nr',
        'nargo/github.com/noir-lang/poseidon/v0.3.0/src/poseidon2.nr',
        'std/field/mod.nr',
    ]

    bad_target = tmp_path / 'bad-target'
    bad_target.mkdir()
    artifact(bad_target, ['/opt/elsewhere/src/main.nr'])
    monkeypatch.setattr(sys, 'argv', ['normalize_noir_paths.py', str(bad_target), '--root', str(root_dir)])
    with pytest.raises(ValueError, match='unexpected absolute source path'):
        norm.main()
