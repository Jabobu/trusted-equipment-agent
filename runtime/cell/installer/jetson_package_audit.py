#!/usr/bin/env python3
"""Read-only closed-world audit of a published v6 release.

Accepts exactly ``release-<identity>`` or the earlier ``stage-e-v6-<identity>``,
where identity is derived from the two pinned manifest digests, inside the
root-owned publication directory nobody else can write."""
import argparse,hashlib,json,os,re,stat,sys
from pathlib import Path,PurePosixPath


def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''):h.update(block)
    return h.hexdigest()


def relpath(s):
    if not isinstance(s,str) or not s or '\0' in s:raise ValueError('invalid path')
    p=PurePosixPath(s)
    if p.is_absolute() or str(p)!=s or any(x in ('.','..') for x in p.parts):raise ValueError('unsafe path')
    return s


RELEASE_PREFIXES=('release-','stage-e-v6-')
RELEASES_PARENT=Path('/opt/manufacturing-cell/releases')


def main():
    p=argparse.ArgumentParser();p.add_argument('--release',type=Path,required=True);p.add_argument('--source-sha256',required=True);p.add_argument('--dependency-sha256',required=True)
    p.add_argument('--releases-parent',type=Path,default=RELEASES_PARENT);a=p.parse_args()
    print(json.dumps(audit(a.release,a.source_sha256,a.dependency_sha256,parent=a.releases_parent)))


def audit(root,source_sha256,dependency_sha256,*,parent=RELEASES_PARENT,owner=(0,0)):
    a=argparse.Namespace(source_sha256=source_sha256,dependency_sha256=dependency_sha256)
    for pin in (source_sha256,dependency_sha256):
        if not isinstance(pin,str) or not re.fullmatch(r'[0-9a-f]{64}',pin):raise ValueError('invalid manifest pin')
    root=Path(root)
    if not root.is_absolute() or root.is_symlink() or root.resolve()!=root or not root.is_dir():raise ValueError('invalid release root')
    if root.parent!=Path(parent) or root.parent.is_symlink():raise ValueError('release is not in the publication directory')
    pv=root.parent.lstat()
    if (pv.st_uid,pv.st_gid)!=owner or pv.st_mode&0o022:raise ValueError('publication directory metadata mismatch')
    if (root.stat().st_uid,root.stat().st_gid)!=owner or stat.S_IMODE(root.stat().st_mode)!=0o555:raise ValueError('release root metadata mismatch')
    identity=hashlib.sha256((a.source_sha256+a.dependency_sha256).encode()).hexdigest()
    if root.name not in tuple(prefix+identity for prefix in RELEASE_PREFIXES):raise ValueError('release identity mismatch')
    sm=root/'.package/source-manifest.json';dm=root/'.package/dependency-manifest.json'
    if digest(sm)!=a.source_sha256 or digest(dm)!=a.dependency_sha256:raise ValueError('manifest digest mismatch')
    source=json.loads(sm.read_text());deps=json.loads(dm.read_text())
    if source.get('schema_version')!='stage_e_public_source_manifest/v6' or deps.get('schema_version')!='stage_e_arm64_candidate_inventory/v6':raise ValueError('manifest schema mismatch')
    expected={'.package':('directory',None,None),'.package/source-manifest.json':('file',a.source_sha256,0o444),'.package/dependency-manifest.json':('file',a.dependency_sha256,0o444)}
    def add(path,kind,value,mode):
        path=relpath(path)
        if path in expected:raise ValueError('duplicate manifest target: '+path)
        expected[path]=(kind,value,mode)
    for row in source['files']:add(row['path'],'file',row['sha256'],0o555 if row['mode']&0o111 else 0o444)
    prefix='source/aztec/node_modules/'
    for row in deps['entries']:
        name=relpath(row['path'])
        if name.startswith(prefix):target='aztec/node_modules/'+name[len(prefix):]
        elif name in ('bin/node','bin/docker','noir/noir-execute','noir/nargo'):target='toolchain/'+name
        else:continue
        kind=row['type'];mode=0o555 if kind=='file' and row['mode']&0o111 else 0o444 if kind=='file' else None
        add(target,kind,row.get('sha256') if kind=='file' else row.get('target'),mode)
    for name in list(expected):
        for parent in PurePosixPath(name).parents:
            if str(parent)!='.':expected.setdefault(str(parent),('directory',None,None))
    observed=set()
    for directory,dirs,files in os.walk(root,followlinks=False):
        for name in dirs+files:
            item=Path(directory)/name;relative=item.relative_to(root).as_posix();observed.add(relative)
            if relative not in expected:raise ValueError('unexpected release entry: '+relative)
            kind,value,mode=expected[relative];v=item.lstat()
            if (v.st_uid,v.st_gid)!=owner:raise ValueError('ownership mismatch: '+relative)
            if kind=='directory':
                if not stat.S_ISDIR(v.st_mode) or stat.S_IMODE(v.st_mode)!=0o555:raise ValueError('directory metadata mismatch: '+relative)
            elif kind=='file':
                if not stat.S_ISREG(v.st_mode) or stat.S_IMODE(v.st_mode)!=mode or digest(item)!=value:raise ValueError('file mismatch: '+relative)
            elif kind=='symlink':
                if not stat.S_ISLNK(v.st_mode) or os.readlink(item)!=value or not item.resolve(strict=False).is_relative_to(root/'aztec/node_modules'):raise ValueError('symlink mismatch: '+relative)
            else:raise ValueError('invalid entry type')
    if observed!=set(expected):raise ValueError('missing release entries: '+repr(sorted(set(expected)-observed)[:5]))
    return {'status':'exact','identity':identity,'release':str(root),'entries':len(observed),'source_sha256':a.source_sha256,'dependency_sha256':a.dependency_sha256}

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,TypeError,json.JSONDecodeError) as e:print('ERROR:',e,file=sys.stderr);sys.exit(1)
