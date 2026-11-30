#!/usr/bin/env python3
"""Publish a v6 release in a new directory; never replace active state or services.

The directory is ``release-<identity>``, where identity is the SHA-256 of the
two lowercase hex manifest digests concatenated. Releases published earlier as
``stage-e-v6-<identity>`` keep that exact name (``RELEASE_PREFIXES``); this
publisher refuses to publish an identity that already exists under either name,
and refuses while any publication marker or partial directory of either naming
is present.

Requires externally reviewed SHA-256 pins for both source and dependency
inventories. Publication is atomic within the release filesystem. A failure
leaves the marker and staging directory for manual inspection; no retry or
cleanup is automatic. This is publication, not a coordinator cutover.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import sys

RELEASE_PREFIXES=('release-','stage-e-v6-')
MARKERS=('.release-publication-in-progress','.stage-e-v6-publication-in-progress')


def release_paths(releases,identity):
    """(marker, partial, destination) for a new publication, and every existing name it must not collide with."""
    marker=releases/MARKERS[0];temp=releases/('.release-'+identity+'.partial');dest=releases/('release-'+identity)
    taken=[releases/m for m in MARKERS]+[releases/('.'+p+identity+'.partial') for p in RELEASE_PREFIXES]+[releases/(p+identity) for p in RELEASE_PREFIXES]
    return marker,temp,dest,taken


def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024), b''): h.update(b)
    return h.hexdigest()


def valid_rel(s):
    if not isinstance(s,str) or not s or '\0' in s: raise ValueError('invalid manifest path')
    p=PurePosixPath(s)
    if p.is_absolute() or str(p)!=s or any(x in ('.','..') for x in p.parts): raise ValueError(f'unsafe path: {s}')
    return p


def safe_dir(p,create=False,trusted=False):
    p=p.absolute(); cur=Path(p.anchor)
    for component in p.parts[1:]:
        cur=cur/component
        if not os.path.lexists(cur):
            if not create: raise ValueError(f'directory missing: {cur}')
            cur.mkdir(mode=0o755)
            fd=os.open(cur.parent,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
        v=cur.lstat()
        if not stat.S_ISDIR(v.st_mode) or stat.S_ISLNK(v.st_mode): raise ValueError(f'unsafe directory: {cur}')
        if trusted and (v.st_uid != 0 or v.st_gid != 0 or v.st_mode & 0o022): raise ValueError(f'untrusted publication directory: {cur}')


def checked_json(path,pin,schema):
    if len(pin)!=64 or any(c not in '0123456789abcdef' for c in pin): raise ValueError('invalid manifest pin')
    if path.is_symlink() or not path.is_file() or digest(path)!=pin: raise ValueError(f'manifest mismatch: {path}')
    obj=json.loads(path.read_text())
    if obj.get('schema_version')!=schema: raise ValueError('manifest schema mismatch')
    return obj


def copy_checked(src,dst,sha,mode):
    safe_dir(src.parent); v=src.lstat()
    if not stat.S_ISREG(v.st_mode) or src.is_symlink(): raise ValueError(f'non-regular input: {src}')
    dst.parent.mkdir(parents=True,exist_ok=True)
    flags=os.O_RDONLY|getattr(os,'O_NOFOLLOW',0); fd=os.open(src,flags)
    try:
        with os.fdopen(fd,'rb') as fi, dst.open('xb') as fo:
            fd=-1; h=hashlib.sha256()
            for b in iter(lambda:fi.read(1024*1024),b''): h.update(b);fo.write(b)
            fo.flush();os.fsync(fo.fileno())
        if h.hexdigest()!=sha: raise ValueError(f'input digest mismatch: {src}')
        os.chmod(dst,0o555 if mode & 0o111 else 0o444)
        syncfd=os.open(dst,os.O_RDONLY);os.fsync(syncfd);os.close(syncfd)
    finally:
        if fd!=-1: os.close(fd)


def main():
    p=argparse.ArgumentParser(); p.add_argument('--source-root',type=Path,required=True);p.add_argument('--source-manifest',type=Path,required=True);p.add_argument('--source-sha256',required=True)
    p.add_argument('--dependency-root',type=Path,required=True);p.add_argument('--dependency-manifest',type=Path,required=True);p.add_argument('--dependency-sha256',required=True);p.add_argument('--target-root',type=Path,default=Path('/'))
    a=p.parse_args(); target=a.target_root.resolve(strict=True)
    if target==Path('/') and os.geteuid()!=0: raise ValueError('production publication requires root')
    sm=checked_json(a.source_manifest,a.source_sha256,'stage_e_public_source_manifest/v6'); dm=checked_json(a.dependency_manifest,a.dependency_sha256,'stage_e_arm64_candidate_inventory/v6')
    source_rows=sm.get('files'); dep_rows=dm.get('entries')
    if not isinstance(source_rows,list) or not source_rows or not isinstance(dep_rows,list): raise ValueError('invalid manifest entries')
    copies=[]; dirs=[]; links=[]; seen=set()
    for row in source_rows:
        rel=str(valid_rel(row['path']))
        if rel in seen: raise ValueError(f'duplicate target: {rel}')
        seen.add(rel); copies.append((a.source_root/rel,rel,row['sha256'],row['mode']))
    prefix='source/aztec/node_modules/'
    for row in dep_rows:
        original=str(valid_rel(row['path']))
        if original.startswith(prefix): rel='aztec/node_modules/'+original[len(prefix):]
        elif original in ('bin/node','bin/docker','noir/noir-execute','noir/nargo'): rel='toolchain/'+original
        else: continue
        valid_rel(rel)
        if rel in seen: raise ValueError(f'duplicate target: {rel}')
        seen.add(rel); typ=row.get('type')
        if typ=='file': copies.append((a.dependency_root/original,rel,row['sha256'],row['mode']))
        elif typ=='directory': dirs.append(rel)
        elif typ=='symlink':
            link=row.get('target')
            if not isinstance(link,str) or os.path.isabs(link): raise ValueError('invalid dependency symlink')
            links.append((rel,link))
        else: raise ValueError('invalid dependency entry type')
    required={'toolchain/bin/node','toolchain/bin/docker','toolchain/noir/noir-execute','toolchain/noir/nargo',
              'bin/tee_helper','bin/prc_lease_helper','coordinator/server.py','coordinator/prc_lease.py',
              'runtime/prc/setup.py','runtime/prc/transport.py','lab/measurement/event_log.py',
              'integration/prc/runtime_manifest.v6.json','aztec/scripts/run_native_actor.sh',
              'aztec/scripts/lib/native_witness.ts','aztec/scripts/lib/native_wallet.ts',
              'aztec/circuit/target/receipt_base_cosig_receipt_only.json','aztec/data/vk_whitelist.json',
              'aztec/node_modules/@aztec-foundation/ipc-runtime/build/arm64-linux/ipc_runtime_napi.node',
              'aztec/node_modules/@aztec-foundation/bb.js/build/arm64-linux/bb',
              'aztec/node_modules/@aztec-foundation/bb.js/build/arm64-linux/nodejs_module.node'}
    if not required.issubset(seen): raise ValueError('required native files missing')
    identity=hashlib.sha256((a.source_sha256+a.dependency_sha256).encode()).hexdigest()
    releases=target/'opt/manufacturing-cell/releases';safe_dir(releases,create=True,trusted=target==Path('/'))
    marker,temp,dest,taken=release_paths(releases,identity)
    if any(os.path.lexists(p) for p in taken): raise ValueError('existing marker, partial, or release')
    fd=os.open(marker,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
    with os.fdopen(fd,'w') as f: f.write(identity+'\n');f.flush();os.fsync(f.fileno())
    fd=os.open(releases,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
    temp.mkdir(mode=0o700)
    fd=os.open(releases,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
    for rel in sorted(dirs,key=lambda s:(len(PurePosixPath(s).parts),s)): (temp/rel).mkdir(parents=True,exist_ok=True)
    for src,rel,sha,mode in copies: copy_checked(src,temp/rel,sha,int(mode))
    for rel,link in links:
        pth=temp/rel;pth.parent.mkdir(parents=True,exist_ok=True);pth.symlink_to(link)
        if not pth.resolve(strict=False).is_relative_to(temp/'aztec/node_modules'): raise ValueError(f'escaping symlink: {rel}')
    meta=temp/'.package';meta.mkdir();shutil.copyfile(a.source_manifest,meta/'source-manifest.json');shutil.copyfile(a.dependency_manifest,meta/'dependency-manifest.json')
    if digest(meta/'source-manifest.json')!=a.source_sha256 or digest(meta/'dependency-manifest.json')!=a.dependency_sha256: raise ValueError('manifest changed during publication')
    for f in meta.iterdir():
        os.chmod(f,0o444)
        fd=os.open(f,os.O_RDONLY);os.fsync(fd);os.close(fd)
    for directory,subdirs,_files in os.walk(temp,topdown=False,followlinks=False):
        os.chmod(directory,0o555)
        fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
    os.rename(temp,dest)
    fd=os.open(releases,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
    marker.unlink();fd=os.open(releases,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
    print(json.dumps({'status':'published','release':str(dest),'identity':identity,'source_sha256':a.source_sha256,'dependency_sha256':a.dependency_sha256,'active_cutover':False}))

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,KeyError,TypeError,json.JSONDecodeError) as e: print(f'ERROR: {e}',file=sys.stderr);sys.exit(1)
