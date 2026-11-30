#!/usr/bin/env python3
"""Assemble a *candidate* v6 public release tree; never activate a service.

Input is the current integration checkout, including tracked worktree changes.
The resulting manifest binds every selected byte and records its base and diff.
Generated binaries/artifacts are explicit inputs and need independent review.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

ROOTS = ('aztec/apps/', 'aztec/scripts/', 'aztec/circuit/', 'aztec/contract/',
         'aztec/registry_contract/', 'runtime/client/', 'runtime/prc/',
         'runtime/cell/coordinator/', 'runtime/cell/provider/', 'protocol/',
         'scripts/', 'integration/prc/')
# The coordinator image recipe ships with its locks, stager and in-image check, so a site can
# rebuild and check its own image from the release (integration/prc/runtime_manifest.v6.json
# pins their digests); no image ID ships.
PRC_IMAGE_RECIPE = ('docker/PRC.Dockerfile', 'docker/arm64-apt.lock.json', 'docker/arm64-wheels.lock.json',
                    'docker/prc-requirements.lock', 'docker/stage_prc_context.py', 'docker/verify_prc_image.py')
SINGLES = ('aztec/package.json', 'aztec/yarn.lock', 'aztec/native-toolchain.json',
           'aztec/tsconfig.json', 'runtime/__init__.py', 'runtime/cell/__init__.py', *PRC_IMAGE_RECIPE,
           'lab/__init__.py', 'lab/measurement/event_log.py',
           'requirements-dev.txt', 'requirements-prc.txt')
# Lab tools shipped despite the test-path exclusion, each reviewed on its own.
# lab_withhold_response: opt-in coordinator wrapper for the response-loss
# acceptance case (jetson_package_coordinator.py ``lab_withhold_observer``).
LAB_SINGLES = ('runtime/cell/tee/ta/prc/tests/lab_withhold_response.py',)
GENERATED = ('aztec/circuit/target/accept_and_open.json', 'aztec/circuit/target/device_reg.json',
             'aztec/circuit/target/receipt_base_cosig_receipt_only.json',
             'aztec/circuit/target/terminal_release.json',
             'aztec/contract/target/ManufacturingChannel-ManufacturingChannel.json',
             'aztec/contract/artifacts/ManufacturingChannel.ts',
             'aztec/registry_contract/target/DeviceRegistry-DeviceRegistry.json',
             'aztec/registry_contract/artifacts/DeviceRegistry.ts',
             'aztec/data/device_reg_vk_public.json', 'aztec/data/vk_whitelist.json')


# Offline admission-authority tools run on the authority's workstation, never on
# the device; nothing in the release imports them.
OFFLINE_ONLY = ('aztec/apps/admission_authority/', 'aztec/scripts/lib/admission_authority.ts',
                'scripts/admission/')


def permitted(name):
    if name in LAB_SINGLES: return True
    if name.startswith(OFFLINE_ONLY): return False
    p = Path(name)
    if any(x in {'tests', 'fixtures', 'node_modules', '__pycache__', 'results', 'store'} for x in p.parts): return False
    if ('fixture' in p.name.lower() or p.name.startswith(('test_', 'generate_test_'))
            or p.name.endswith(('.test.ts', '.test.js', '.pem', '.key', '.der'))): return False
    return name in SINGLES or name.startswith(ROOTS)


def selected_sources(repo):
    """The tracked files of ``repo`` this packager selects, plus the generated inputs."""
    tracked = subprocess.check_output(['git', '-C', str(repo), 'ls-files', '-z']).decode().split('\0')
    return sorted({x for x in tracked if x and permitted(x)} | set(GENERATED))


def h(path):
    d = hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda: f.read(1024 * 1024), b''): d.update(b)
    return d.hexdigest()


def copy_file(src, dst):
    v = src.lstat()
    if not stat.S_ISREG(v.st_mode) or src.is_symlink(): raise ValueError(f'non-regular source: {src}')
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst, follow_symlinks=False)
    os.chmod(dst, 0o755 if v.st_mode & 0o111 else 0o644)
    return {'path': dst.as_posix(), 'sha256': h(dst), 'mode': stat.S_IMODE(dst.stat().st_mode)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--repo', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--tee-helper', type=Path, required=True)
    ap.add_argument('--prc-lease-helper', type=Path, required=True)
    ap.add_argument('--provider-site', type=Path,
                    help='provider Python site built by provider_site.py; packaged under provider-site/')
    args = ap.parse_args(); repo = args.repo.resolve(strict=True); out = args.output.absolute()
    if out.exists() or out.is_symlink(): raise ValueError('output already exists')
    if out == repo or repo in out.parents: raise ValueError('output must be outside the checkout')
    selected = selected_sources(repo)
    for x in selected:
        if not (repo / x).is_file() or (repo / x).is_symlink(): raise ValueError(f'missing input: {x}')
    for x in (args.tee_helper, args.prc_lease_helper):
        if not x.is_file() or x.is_symlink(): raise ValueError(f'missing helper: {x}')
    out.mkdir(mode=0o700, parents=False)
    release = out / 'release'; release.mkdir()
    entries=[]
    def add(src, rel):
        dst=release / rel
        if dst.exists(): raise ValueError(f'duplicate target: {rel}')
        row=copy_file(src,dst); row['path']=rel; entries.append(row)
    for x in selected:
        add(repo/x,x)
        if x.startswith('runtime/cell/coordinator/'):
            add(repo/x,'coordinator/'+x.removeprefix('runtime/cell/coordinator/'))
    add(args.tee_helper,'bin/tee_helper'); add(args.prc_lease_helper,'bin/prc_lease_helper')
    if args.provider_site is not None:
        site = args.provider_site.resolve(strict=True)
        if not (site / 'PROVENANCE.json').is_file():
            raise ValueError('provider site has no PROVENANCE.json')
        for path in sorted(site.rglob('*')):
            if path.is_symlink():
                raise ValueError(f'provider site contains a symlink: {path}')
            if path.is_file():
                add(path, 'provider-site/' + path.relative_to(site).as_posix())
    add(repo/'runtime/cell/installer/jetson_package_runtime.json','integration/prc/runtime_manifest.v6.json')
    for name in ('jetson_package_coordinator.py', 'jetson_package_transaction.py', 'jetson_package_inventory.py', 'jetson_package_source.py'):
        add(repo/'runtime/cell/installer'/name, 'install/'+name)
    entries.sort(key=lambda x:x['path'])
    head=subprocess.check_output(['git','-C',str(repo),'rev-parse','HEAD'],text=True).strip()
    diff=subprocess.check_output(['git','-C',str(repo),'diff','--binary','HEAD','--'])
    # The hashed manifest holds the release content only, so the release identity does not depend on
    # the commit that records it. Commit provenance is kept beside it, outside the identity.
    manifest={'schema_version':'stage_e_public_source_manifest/v6',
              'generated_inputs':list(GENERATED)+['bin/tee_helper','bin/prc_lease_helper'], 'files':entries}
    (out/'manifest.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
    provenance={'schema_version':'lease_source_provenance/v1','manifest_sha256':h(out/'manifest.json'),'base_commit':head,
                'tracked_worktree_diff_sha256':hashlib.sha256(diff).hexdigest()}
    (out/'provenance.json').write_text(json.dumps(provenance,indent=2,sort_keys=True)+'\n')
    print(f'ASSEMBLED files={len(entries)} manifest_sha256={h(out/"manifest.json")}')

if __name__=='__main__':
    try: main()
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        print(f'ERROR: {e}',file=sys.stderr); sys.exit(1)
