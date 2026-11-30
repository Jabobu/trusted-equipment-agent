#!/usr/bin/env python3
"""Validate or start the scoped coordinator container; never manages services.

Default is a dry run. The explicit --execute runs in the foreground without an
automatic restart. The JSON config names role-owned paths and contains no keys.

Configuration ``lease_coordinator_config/v8``:

* The image is the site's: ``image_id`` and ``image_platform`` are checked with
  ``docker image inspect`` (ID and OS/architecture) before anything starts, and
  the container runs as the configured role ``client_uid:client_gid``, which must
  be this process's own unprivileged UID and GID.
* The release is ``/opt/manufacturing-cell/releases/release-<id>`` (or the earlier
  exact ``stage-e-v6-<id>``), root-owned and immutable in a root-owned directory,
  with ``id`` derived from its own two manifests, equal to the configured pins.
* Narrow mounts only, never the role root: the release, scene and CRS read-only;
  each input file (TLS certificate and key, policy, deployment manifest, DDS
  profile) read-only; and read-write only the cell wallet work root (wallet and
  tmp), this instance's state directory (archive, PXE queue, observer, event
  log), the receipt and activation directories, the control socket's own
  directory, and the Docker socket. Writable mounts are disjoint and contain no
  input, configuration or launcher file. Child actors get the work root only.

Lab only, off unless the config names ``lab_withhold_observer``: the same
coordinator runs under the release's ``lab_withhold_response`` wrapper, which
forwards the first EXECUTE once, keeps the controller's response in that new
observer directory instead of passing it to the TA, and then refuses every
further exchange. Nothing else (image, mounts, environment, pins) changes.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import ssl
import stat
import subprocess
import sys
from urllib.parse import urlsplit

# No image identity is built in: v8 takes the site-built image_id/image_platform
# (jetson.coordinator.image_*), built from docker/PRC.Dockerfile and its locks.
NODE='d0b9f94a9771bba3c30a54f0aee622fa0bee37be684cc1df6da2d3448606d98d'
DOCKER='cc53d3b464e1dc784eeea00608a6efb8a4bf98b7d849fc35305a93842ff05fff'
BB='d43cdeac2e1506ee751e4428ebec224884108957dfaedcf69170671548b35b97'
NOIR='5a1cb8f8b79a5d1485e848d5720f17828ac5e78b33088a08def1393e4edc8c33'
TEE_HELPER='683595d5c413562406c3418344d865ce7976f663903d7ae73ed2e630b5ecf27d'
PRC_HELPER='6177ad7e7429a168bc9a234f10181a6f974f009227de8d53be9236bd51bc0cc7'
LIBTEEC='1dce86ea87a2377d576967172bb072eb93edf50f690616156bcc835bb586d4b4'
SCHEMA='lease_coordinator_config/v8'
WITHHOLD_MODULE='runtime.cell.tee.ta.prc.tests.lab_withhold_response'
RELEASES=Path('/opt/manufacturing-cell/releases')
RELEASE_NAME=re.compile(r'(?:release|stage-e-v6)-([0-9a-f]{64})')
IMAGE_ID=re.compile(r'sha256:[0-9a-f]{64}')
PLATFORM=re.compile(r'[a-z0-9]+/[a-z0-9_]+(?:/[a-z0-9]+)?')
# Docker may omit Variant entirely, so read the object without accessing it in the template.
INSPECT_FORMAT='{{json .}}'


def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()


def absolute(value,kind):
    if not isinstance(value,str) or not value.startswith('/') or ',' in value or '\0' in value: raise ValueError(f'invalid {kind} path')
    p=Path(value)
    if str(p)!=value or p.is_symlink() or not p.exists() or p.resolve()!=p: raise ValueError(f'{kind} must be an existing canonical non-symlink path')
    return p


def sha256_pin(value,kind):
    if not isinstance(value,str) or not re.fullmatch(r'[0-9a-f]{64}',value): raise ValueError(f'{kind} must be a SHA-256 hex digest')
    return value


def check_binding(cfg):
    """The site's network values: a concrete IPv4 address, a port, a ROS domain and an http(s) node URL."""
    try: bind=ipaddress.IPv4Address(cfg.get('bind'))
    except (ipaddress.AddressValueError,ValueError) as e: raise ValueError('bind must be an IPv4 address') from e
    if bind.is_unspecified or bind.is_multicast: raise ValueError('bind must name one interface address')
    port,domain=cfg.get('port'),cfg.get('ros_domain')
    if type(port) is not int or not 1<=port<=65535: raise ValueError('port must be an integer from 1 to 65535')
    if type(domain) is not int or not 0<=domain<=232: raise ValueError('ros_domain must be an integer from 0 to 232')
    url=urlsplit(cfg.get('node_url') or '')
    if url.scheme not in ('http','https') or not url.hostname or url.path not in ('','/') or url.query or url.fragment: raise ValueError('node_url must be an http(s) origin')
    if not isinstance(cfg.get('wallet_alias'),str) or not cfg['wallet_alias']: raise ValueError('wallet alias is required')
    return str(bind),port,domain,cfg['node_url']


def check_role(uid,gid,groups):
    """The coordinator never runs as root or with the root group."""
    if uid==0 or gid==0 or 0 in groups: raise ValueError('the coordinator must not run as root or with the root group')


def check_client(cfg,uid,gid):
    """The site's role UID/GID: unprivileged integers, and the identity this launcher runs as."""
    cu,cg=cfg.get('client_uid'),cfg.get('client_gid')
    if type(cu) is not int or type(cg) is not int or not 1<=cu<=65533 or not 1<=cg<=65533: raise ValueError('client_uid and client_gid must be unprivileged integers')
    if (cu,cg)!=(uid,gid): raise ValueError(f'client_uid:client_gid {cu}:{cg} is not the launcher\'s role {uid}:{gid}')
    return cu,cg


def check_image_config(cfg):
    image,platform=cfg.get('image_id'),cfg.get('image_platform')
    if not isinstance(image,str) or not IMAGE_ID.fullmatch(image): raise ValueError('image_id must be sha256:<64 hex>')
    if not isinstance(platform,str) or not PLATFORM.fullmatch(platform): raise ValueError('image_platform must be os/architecture[/variant]')
    return image,platform


def check_image(inspected,image,platform):
    """``docker image inspect --format INSPECT_FORMAT`` output against the site's ID and platform."""
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f'duplicate JSON key {key!r}')
            result[key] = value
        return result

    def reject_constant(constant):
        raise ValueError(f'invalid JSON constant {constant}')

    try:
        data = json.loads(inspected, object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (ValueError, TypeError) as e:
        raise ValueError('PRC image identity mismatch') from e
    if type(data) is not dict or data.get('Id') != image:
        raise ValueError('PRC image identity mismatch')

    os_name, architecture, variant = data.get('Os'), data.get('Architecture'), data.get('Variant')
    if (not isinstance(os_name, str) or not os_name or not isinstance(architecture, str) or not architecture
            or (variant is not None and not isinstance(variant, str))):
        raise ValueError(f'PRC image platform mismatch: <invalid> is not {platform}')

    parts = (os_name, architecture, variant)
    got = '/'.join(part for part in parts if part)
    if (not PLATFORM.fullmatch(got) or any('/' in part for part in parts if part)
            or platform not in (got, f'{os_name}/{architecture}')):
        raise ValueError(f'PRC image platform mismatch: {got} is not {platform}')


def check_manifest_image(manifest,image,platform):
    """The reviewed deployment manifest, when it names the Jetson image, names this one."""
    runtime=(manifest or {}).get('runtime') or {}
    named=(runtime.get('normal_world_images') or {}).get('jetson')
    named_platform=(runtime.get('normal_world_image_platforms') or {}).get('jetson')
    if named is not None and named!=image: raise ValueError('deployment manifest names a different Jetson image')
    if named_platform is not None and named_platform!=platform: raise ValueError('deployment manifest names a different Jetson image platform')


def check_release(release,source_pin,dependency_pin,*,parent=RELEASES,owner=(0,0)):
    """The immutable publication named after the identity of its own manifests."""
    m=RELEASE_NAME.fullmatch(release.name)
    if release.parent!=parent or not m: raise ValueError('release must be release-<id> or stage-e-v6-<id> in the publication directory')
    for p in (release.parent,release):
        v=p.lstat()
        if stat.S_ISLNK(v.st_mode) or not stat.S_ISDIR(v.st_mode) or (v.st_uid,v.st_gid)!=owner or v.st_mode&0o022:
            raise ValueError('release must be the immutable root-owned v6 publication')
    src=release/'.package/source-manifest.json';dep=release/'.package/dependency-manifest.json'
    if src.is_symlink() or dep.is_symlink(): raise ValueError('release manifests must not be symlinks')
    s,d=digest(src),digest(dep)
    if (s,d)!=(source_pin,dependency_pin): raise ValueError('release manifests differ from the configured pins')
    if hashlib.sha256((s+d).encode()).hexdigest()!=m.group(1): raise ValueError('release name does not match its manifests')
    return m.group(1)


def check_socket(info,gid,groups):
    if not stat.S_ISSOCK(info.st_mode): raise ValueError('Docker endpoint is not a socket')
    if info.st_gid!=gid and info.st_gid not in groups: raise ValueError('Docker socket group is not one of the coordinator\'s groups')
    if info.st_mode & 0o002: raise ValueError('Docker socket must not be world-writable')


def check_tee_device(info):
    """A root-owned character device; returns its major and minor number for the cgroup rule."""
    if not stat.S_ISCHR(info.st_mode) or (info.st_uid,info.st_gid)!=(0,0): raise ValueError('unexpected TEE device')
    return os.major(info.st_rdev),os.minor(info.st_rdev)


def check_archive(path):
    # The executor validates the retained operation archive before reopening it.
    # Here also reject links and paths owned by another user before mounting it.
    if path.is_symlink(): raise ValueError('PRC archive must not be a symlink')
    if path.exists():
        if absolute(str(path),'PRC archive') != path or not path.is_dir() or path.stat().st_uid != os.getuid() or stat.S_IMODE(path.stat().st_mode) != 0o700:
            raise ValueError('PRC archive must be an owner-only directory')


def owner_only_dir(p,kind,*,create=False):
    if create and not os.path.lexists(p):
        absolute(str(p.parent),kind+' parent');p.mkdir(mode=0o700)
    p=absolute(str(p),kind)
    if not p.is_dir() or p.stat().st_uid!=os.getuid() or stat.S_IMODE(p.stat().st_mode)&0o077: raise ValueError(f'{kind} must be an owner-only directory')
    return p


def plan_mounts(*,readonly,writable,protected):
    """Bind mounts: read-only sources and read-write directories. Writable mounts are
    pairwise disjoint and hold no read-only input or protected file (config, launcher)."""
    def nested(a,b): return a==b or a.is_relative_to(b) or b.is_relative_to(a)
    w=list(writable)
    for i,a in enumerate(w):
        for b in w[i+1:]:
            if nested(a,b): raise ValueError(f'writable mounts overlap: {a} and {b}')
    for a in w:
        for b in list(readonly)+list(protected):
            if b.is_relative_to(a): raise ValueError(f'writable mount {a} contains {b}')
    return [(p,True) for p in readonly]+[(p,False) for p in w]


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--config',type=Path,required=True);ap.add_argument('--execute',action='store_true');a=ap.parse_args()
    cfg=json.loads(a.config.read_text());
    if cfg.get('schema_version')!=SCHEMA: raise ValueError('unexpected configuration schema')
    bind,port,domain,node_url=check_binding(cfg)
    image,platform=check_image_config(cfg)
    check_role(os.getuid(),os.getgid(),os.getgroups());uid,gid=check_client(cfg,os.getuid(),os.getgid())
    policy_pin=sha256_pin(cfg.get('policy_sha256'),'policy pin');dds_pin=sha256_pin(cfg.get('dds_profile_sha256'),'DDS profile pin')
    fingerprint=sha256_pin(cfg.get('policy_fingerprint'),'policy fingerprint')
    source_pin=sha256_pin(cfg.get('release_source_manifest_sha256'),'release source manifest pin')
    dependency_pin=sha256_pin(cfg.get('release_dependency_manifest_sha256'),'release dependency manifest pin')
    release=absolute(cfg['release'],'release');role=absolute(cfg['role_root'],'role root');scene=absolute(cfg['scene'],'scene');crs=absolute(cfg['crs_dir'],'CRS')
    if not all(p.is_dir() for p in (release,role,scene,crs)): raise ValueError('release, role root, scene and CRS must be directories')
    check_release(release,source_pin,dependency_pin)
    if role.stat().st_uid!=os.getuid() or stat.S_IMODE(role.stat().st_mode)!=0o700: raise ValueError('role root must be owner-only')
    def rolepath(name,*,exists=True,within=None):
        p=Path(cfg[name]);base=within or role
        if not p.is_absolute() or not p.is_relative_to(base) or p==base or '..' in p.parts: raise ValueError(f'{name} must be scoped to {base}')
        if exists: return absolute(str(p),name)
        absolute(str(p.parent),name+' parent');return p
    cert=rolepath('tls_cert');key=rolepath('tls_key');policy=rolepath('policy');manifest=rolepath('prc_manifest');profile=rolepath('dds_profile')
    work=owner_only_dir(rolepath('work_root'),'work root')
    wallet=owner_only_dir(rolepath('wallet_workdir',within=work),'wallet workdir');tmp=owner_only_dir(rolepath('tmp_dir',within=work),'tmp directory')
    state=owner_only_dir(rolepath('state_dir'),'instance state directory')
    archive=rolepath('prc_archive',exists=False,within=state);queue=rolepath('pxe_queue',exists=False,within=state)
    receipts=owner_only_dir(rolepath('receipt_dir',exists=False),'receipt directory',create=True)
    activations=owner_only_dir(rolepath('activation_dir',exists=False),'activation directory',create=True)
    control_socket=rolepath('control_socket',exists=False)
    control=owner_only_dir(control_socket.parent,'control socket directory',create=True)
    if {x.name for x in control.iterdir()}-{control_socket.name}: raise ValueError('control socket directory must hold only the control socket')
    check_archive(archive)
    observer=None
    if 'lab_withhold_observer' in cfg:
        observer=rolepath('lab_withhold_observer',exists=False,within=state)
        if observer.exists(): raise ValueError('lab withhold observer must be new')
        if observer.parent.stat().st_uid!=os.getuid() or stat.S_IMODE(observer.parent.stat().st_mode)&0o077: raise ValueError('lab withhold observer parent must be owner-only')
        wrapper=release/(WITHHOLD_MODULE.replace('.','/')+'.py')
        if wrapper.is_symlink() or not wrapper.is_file(): raise ValueError('release does not carry the lab withhold wrapper')
    if not key.is_file() or key.stat().st_uid!=os.getuid() or key.stat().st_mode & 0o077: raise ValueError('TLS private key must be owner-only')
    for f in (cert,policy,manifest,profile):
        if not f.is_file(): raise ValueError(f'{f} must be a regular file')
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(str(cert),str(key))
    if digest(policy)!=policy_pin or digest(profile)!=dds_pin: raise ValueError('policy or DDS profile hash mismatch')
    if digest(manifest)!=cfg.get('prc_manifest_sha256'): raise ValueError('deployment manifest hash mismatch')
    if json.loads(policy.read_text()).get('policy_fingerprint_sha256')!=fingerprint: raise ValueError('policy fingerprint mismatch')
    check_manifest_image(json.loads(manifest.read_text()),image,platform)
    node=release/'toolchain/bin/node';docker=release/'toolchain/bin/docker';noir=release/'toolchain/noir/noir-execute';bb=release/'aztec/node_modules/@aztec-foundation/bb.js/build/arm64-linux/bb'
    for path,pin in ((node,NODE),(docker,DOCKER),(noir,NOIR),(bb,BB)):
        if path.is_symlink() or not path.is_file() or digest(path)!=pin: raise ValueError(f'tool pin mismatch: {path}')
    for name,pin in (('tee_helper',TEE_HELPER),('prc_lease_helper',PRC_HELPER)):
        p=release/'bin'/name
        if not p.is_file() or p.is_symlink() or not os.access(p,os.X_OK) or digest(p)!=pin: raise ValueError(f'helper pin mismatch: {name}')
    sock=absolute(cfg['docker_socket'],'Docker socket');lib=absolute(cfg['libteec'],'libteec')
    check_socket(sock.stat(),os.getgid(),os.getgroups())
    if not lib.is_file() or digest(lib)!=LIBTEEC: raise ValueError('libteec pin mismatch')
    tee=Path('/dev/tee0');major,minor=check_tee_device(tee.lstat())
    if not os.access(tee,os.R_OK|os.W_OK): raise ValueError('coordinator UID lacks TEE device access')
    env={**os.environ,'DOCKER_HOST':'unix://'+str(sock)}
    check_image(subprocess.check_output([str(docker),'image','inspect',image,'--format',INSPECT_FORMAT],env=env,text=True,timeout=30),image,platform)
    events=None
    if os.environ.get('LEASE_COORDINATOR_EVENT_LOG'):
      events=Path(os.environ['LEASE_COORDINATOR_EVENT_LOG'])
      if not events.is_absolute() or '..' in events.parts or not events.parent.resolve().is_relative_to(state):
        raise ValueError('LEASE_COORDINATOR_EVENT_LOG must lie inside the instance state directory')
    mounts=plan_mounts(readonly=[release,scene,crs,cert,key,policy,manifest,profile],
                       writable=[work,state,receipts,activations,control],
                       protected=[a.config.resolve(),Path(__file__).resolve(),*(d for d in (role/'keys',role/'private') if d.exists())])
    root=str(release);az=root+'/aztec';exe=az+'/scripts/run_tsx_aztec_runtime.sh'
    entry=['-m','coordinator.server'] if observer is None else ['-m',WITHHOLD_MODULE,'--lab-observer-dir',str(observer),'--']
    coordinator=['/opt/prc/bin/python',*entry,'--host',bind,'--port',str(port),
      '--certfile',str(cert),'--keyfile',str(key),'--tee-helper',root+'/bin/tee_helper','--prc-helper',root+'/bin/prc_lease_helper',
      '--prc-scene',str(scene),'--prc-policy',str(policy),'--prc-policy-fingerprint',fingerprint,'--prc-manifest',str(manifest),'--prc-archive',str(archive),
      '--receipt-dir',str(receipts),'--pxe-queue',str(queue),'--control-socket',str(control_socket),'--activation-dir',str(activations),
      '--aztec-open-status-command',shlex.join(['bash',exe,'--wallet-lock',str(wallet/'.wallet.lock')]),'--aztec-open-status-script',az+'/apps/neutral/coordinator_open_status_provider.ts',
      '--aztec-channel-initialization-script',az+'/apps/cell/coordinator_channel_initialization.ts',
      '--aztec-terms-check-script',az+'/apps/cell/coordinator_terms_check.ts',
      '--aztec-node-url',node_url,'--aztec-wallet-alias',cfg['wallet_alias'],'--aztec-open-status-workdir',str(wallet),
      '--auth-session-ttl','14400','--auth-challenge-ttl','300','--open-status-timeout','960','--initialization-timeout','2160']
    command=[str(docker),'run','--rm','--network','host','--user',f'{uid}:{gid}',
      '--group-add',str(sock.stat().st_gid),
      '--cap-drop','ALL','--security-opt','no-new-privileges','--read-only',
      '--device-cgroup-rule',f'c {major}:{minor} rw','--mount','type=bind,src=/dev/tee0,dst=/dev/tee0']
    for src,readonly in mounts: command+=['--mount',f'type=bind,src={src},dst={src}'+(',readonly' if readonly else '')]
    command+=['--mount',f'type=bind,src={sock},dst={sock}','--mount',f'type=bind,src={lib},dst=/usr/local/lib/libteec.so.2,readonly']
    envs={'DOCKER_HOST':'unix://'+str(sock),'PATH':root+'/toolchain/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
      'PYTHONPATH':root+':/opt/prc_ros/prc_interfaces/lib/python3.12/site-packages:/opt/ros/jazzy/lib/python3.12/site-packages:/opt/ros/jazzy/local/lib/python3.12/dist-packages',
      'LD_LIBRARY_PATH':'/usr/local/lib:/opt/prc_ros/prc_interfaces/lib:/opt/ros/jazzy/lib','ROS_DOMAIN_ID':str(domain),'ROS_LOG_DIR':str(tmp),
      'FASTRTPS_DEFAULT_PROFILES_FILE':str(profile),'TMPDIR':str(tmp),'AZTEC_NODE_URL':node_url,'AZTEC_TSX_WORKDIR':str(wallet),
      'AZTEC_TSX_EXTERNAL_ROOT':str(work),'NATIVE_ACTOR_NODE':str(node),'NATIVE_NOIR_EXECUTE':str(noir),'NATIVE_BB':str(bb),'NATIVE_ACTOR_CRS_DIR':str(crs)}
    if events is not None: envs['LEASE_COORDINATOR_EVENT_LOG']=str(events)
    for name,value in envs.items(): command+=['--env',name+'='+value]
    command+=['--entrypoint',coordinator[0],image,*coordinator[1:]]
    result={'status':'validated_not_started','schema_version':SCHEMA,'image_id':image,'image_platform':platform,
            'client':f'{uid}:{gid}','release':str(release),'lab_withhold_observer':None if observer is None else str(observer),
            'mounts':[{'source':str(src),'readonly':ro} for src,ro in mounts],'argv':command}
    if not a.execute: print(json.dumps(result,indent=2));return
    os.execve(str(docker),command,env)

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e: print(f'ERROR: {e}',file=sys.stderr);sys.exit(1)
