#!/usr/bin/env python3
"""Guarded, separately rooted local v6 stack; no migration or reset action.

L1 is local Anvil, with the explicitly documented synthetic lab L1 verifier.
The persistent node journal validates L1/L2 identity and a durable blob store;
this launcher pins the image, binaries, source and network before any start.

Two generation layouts, selected by the generation record and never changed
for an existing generation:

* ``legacy`` (``local_v6_persistent_generation/v1``): the hash-bound node entry
  point ``local_network_v6_persistent.mjs`` with the internal forge mount
  ``/opt/stage-e-serial-forge`` and the ``stage-e-generation`` label. The node
  hashes these exact files and paths into its journal ``sourceSha``, so their
  bytes and the mount stay as they were for every existing generation.
* ``neutral`` (``local_v6_persistent_generation/v2``, every new generation):
  ``local_network_v6_persistent_node.mjs``, ``/opt/local-v6-serial-forge`` and
  the ``local-v6-generation`` label.

The state root is a child of the repository's ``results/runtime`` or ``/tmp``,
or an explicitly configured external root
(``LOCAL_V6_PERSISTENT_STACK_EXTERNAL_ROOT=1``, see ``validate_state_root``).
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import sys
import uuid

import local_v6_stack as stack

stack.ENV_PREFIX='LOCAL_V6_PERSISTENT'
stack.ANVIL_PORT=int(os.environ.get('LOCAL_V6_PERSISTENT_ANVIL_PORT','18545'))
stack.AZTEC_PORT=int(os.environ.get('LOCAL_V6_PERSISTENT_AZTEC_PORT','18080'))
stack.CONTAINER_NAME=os.environ.get('LOCAL_V6_PERSISTENT_CONTAINER','lease-execution-aztec-v6-persistent')
stack.SHARED_HOST=os.environ.get('LOCAL_V6_PERSISTENT_STACK_HOST','').strip()
stack.SHARED_ENDPOINTS={'anvil':f'http://{stack.SHARED_HOST}:{stack.ANVIL_PORT}',
    'aztec':f'http://{stack.SHARED_HOST}:{stack.AZTEC_PORT}'}
stack.DEFAULT_STATE_ROOT=stack.REPO_ROOT/'results/runtime/local_v6_persistent/stack'
HERE=Path(__file__).resolve().parent
MODULES='/usr/src/yarn-project/aztec/dest/local-network'
SHARED_COMPONENTS=('local_network_v6_upstream_persistent.mjs',
    'local_network_v6_persistence.mjs','local_network_v6_blob_store.mjs',
    'local_network_v6_blob_factory.mjs','local_network_v6_checkpoint.mjs')
LAYOUTS={
    'legacy':{'schema':'local_v6_persistent_generation/v1','entry':'local_network_v6_persistent.mjs',
              'forge_mount':'/opt/stage-e-serial-forge','label':'stage-e-generation'},
    'neutral':{'schema':'local_v6_persistent_generation/v2','entry':'local_network_v6_persistent_node.mjs',
               'forge_mount':'/opt/local-v6-serial-forge','label':'local-v6-generation'},
}
SCHEMAS={v['schema']:k for k,v in LAYOUTS.items()}
NEW_LAYOUT='neutral'
# The node's own journal schema (local_network_v6_persistence.mjs); a stable identifier.
JOURNAL_SCHEMA='stage-e-persistent-node/v1'
# Host orchestration hashes, recorded in every generation for history. They do not
# decide what the chain is, so an updated launcher may resume an existing generation;
# everything else in the pins must match exactly.
IMPLEMENTATION_PINS=('launcher_sha256','stack_implementation_sha256','profile_sha256')
COMPONENTS=(LAYOUTS['legacy']['entry'],)+SHARED_COMPONENTS
IMAGE_ID='sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d'
FORGE_SHA='e566b8d96a3053d3fc84a1b2d3068b7cf587c6ff13fb3232ba45132f0ae2fccf'
FORGE_TIMEOUT_MS=600000
STARTUP_TIMEOUT_S=720
_original_status=stack.status


def layout_of(generation):
    """The layout of an existing generation record. A record without a schema
    predates the neutral layout."""
    schema=(generation or {}).get('schema')
    if schema is None:return 'legacy'
    if schema not in SCHEMAS:raise stack.StackError(f'unknown persistent generation schema {schema!r}')
    return SCHEMAS[schema]


def components(layout):
    return (LAYOUTS[layout]['entry'],)+SHARED_COMPONENTS


def source_files(layout):
    """Host files in the order the node entry point hashes them (its ``sourceFiles``),
    with the container path each one is mounted at."""
    entry=LAYOUTS[layout]['entry']
    rows=[(HERE/entry,'/opt/'+entry)]+[(HERE/name,f'{MODULES}/{name}') for name in SHARED_COMPONENTS]
    rows+=[(stack.REPO_ROOT/'aztec/scripts/lib/native_http_fetch.mjs','/opt/native_http_fetch.mjs'),
           (HERE/'local_network_v6_serial_forge.sh',LAYOUTS[layout]['forge_mount'])]
    return rows


def source_sha(layout):
    """The journal ``sourceSha`` the node computes from its mounted sources:
    SHA-256 over the concatenated binary SHA-256 of each file."""
    joined=b''.join(bytes.fromhex(stack._sha256(path)) for path,_ in source_files(layout))
    return hashlib.sha256(joined).hexdigest()


def identity_pins(value):
    return {k:v for k,v in (value or {}).items() if k not in IMPLEMENTATION_PINS}


def pins(layout=NEW_LAYOUT):
    genesis=stack.genesis_configuration()
    node=Path(os.environ.get('LOCAL_V6_PERSISTENT_NODE_ROOT',str(stack.DEFAULT_NODE_ROOT)))/'bin/node'
    docker=Path(stack._docker()).resolve()
    return {'image':stack.AZTEC_IMAGE,'image_id':IMAGE_ID,'genesis_sha256':genesis['sha256'],
        'components':{name:stack._sha256(HERE/name) for name in components(layout)},
        'http_fetch_sha256':stack._sha256(stack.REPO_ROOT/'aztec/scripts/lib/native_http_fetch.mjs'),
        'serial_forge_sha256':stack._sha256(HERE/'local_network_v6_serial_forge.sh'),
        'forge_binary_sha256':FORGE_SHA,'forge_binary_path':'/opt/foundry/bin/forge',
        'forge_timeout_ms':FORGE_TIMEOUT_MS,'startup_timeout_s':STARTUP_TIMEOUT_S,
        'launcher_sha256':stack._sha256(Path(__file__)),
        'stack_implementation_sha256':stack._sha256(Path(stack.__file__)),
        'profile_sha256':stack._sha256(HERE/'stack_profiles.py'),
        'anvil_path':stack._anvil(),'anvil_sha256':stack._sha256(Path(stack._anvil())),
        'node_path':str(node.resolve()),'node_sha256':stack._sha256(node),
        'docker_path':str(docker),'docker_sha256':stack._sha256(docker),
        'host':stack.SHARED_HOST,'anvil_port':stack.ANVIL_PORT,'aztec_port':stack.AZTEC_PORT,
        'container':stack.CONTAINER_NAME}

def prepare_paths(paths):
    paths['root'].mkdir(parents=True,exist_ok=True,mode=0o700)
    paths['root'].chmod(0o700)
    for name in ('anvil_dir','aztec_dir'):
        paths[name].mkdir(parents=True,exist_ok=True,mode=0o700)
        paths[name].chmod(0o700)
    (paths['aztec_dir']/'home').mkdir(mode=0o700,exist_ok=True)


def ensure_generation(paths):
    path=paths['generation']
    if path.exists():
        old=json.loads(path.read_text());layout=layout_of(old)
        if (old.get('schema')!=LAYOUTS[layout]['schema'] or identity_pins(old.get('pins'))!=identity_pins(pins(layout))
                or old.get('state_root')!=str(paths['root'])):
            raise stack.StackError('persistent generation pins differ; no migration or reset is permitted')
        return old
    generation={'schema':LAYOUTS[NEW_LAYOUT]['schema'],'layout':NEW_LAYOUT,'generation_id':str(uuid.uuid4()),
                'pins':pins(NEW_LAYOUT),'created_at_utc':stack._utc_now(),'state_root':str(paths['root'])}
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:json.dump(generation,f,sort_keys=True);f.write('\n');f.flush();os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    return generation


def docker_start(docker,paths,genesis):
    generation=json.loads(paths['generation'].read_text());dir=paths['aztec_dir'];journal=dir/'guarded-generation/journal.json'
    spec=LAYOUTS[layout_of(generation)]
    mode='resume' if journal.exists() else 'fresh'
    cmd=[docker,'run','-d','--network','bridge','--name',stack.CONTAINER_NAME,'--publish',f'{stack.SHARED_HOST}:{stack.AZTEC_PORT}:8080/tcp',
         '--user',f'{os.getuid()}:{os.getgid()}','--label',f'{spec["label"]}={generation["generation_id"]}','--entrypoint','node',
         '-e',f'ETHEREUM_HOSTS={stack.SHARED_ENDPOINTS["anvil"]}','-e','HOME=/data/home',
         '-e','LOCAL_V6_GENESIS_ADDRESSES_FILE=/opt/genesis-addresses.json',
         '-e',f'FORGE_BIN={spec["forge_mount"]}','-e',f'FORGE_BROADCAST_TIMEOUT_MS={FORGE_TIMEOUT_MS}',
         '-e',f'LOCAL_V6_PERSIST_MODE={mode}','-e',f'LOCAL_V6_PERSIST_GENERATION={generation["generation_id"]}',
         '-v',f'{dir}:/data','-v',f'{genesis["path"]}:/opt/genesis-addresses.json:ro']
    for host,container in source_files(layout_of(generation)):cmd+=['-v',f'{host}:{container}:ro']
    return cmd+[stack.AZTEC_IMAGE,'/opt/'+spec['entry']]


def persistent_status(*,include_image=True):
    result=_original_status(include_image=include_image)
    generation=result.get('generation');match=False
    try:
        layout=layout_of(generation) if isinstance(generation,dict) else None
        match=(layout is not None and generation.get('schema')==LAYOUTS[layout]['schema']
            and generation.get('state_root')==str(stack.validate_state_root(stack._state_root()))
            and identity_pins(generation.get('pins'))==identity_pins(pins(layout)))
    except (OSError,stack.StackError,ValueError):pass
    owned=False
    if match and result['container'].get('running'):
        try:
            paths=stack._paths(stack.validate_state_root(stack._state_root()))
            owned=owned_container_id(paths,generation)==result['container'].get('container_id')
        except (OSError,ValueError,stack.StackError):
            owned=False
    result['generation_matches_source_and_config']=match
    result['container_owned_by_generation']=owned
    result['ready']=bool(match and owned and result['any_running'] and all(x.get('running') for x in result['processes'].values())
        and result['container'].get('running') and result['container'].get('image_id')==IMAGE_ID
        and result['container'].get('image_reference')==stack.AZTEC_IMAGE
        and result['container'].get('network_mode')=='bridge'
        and result['container'].get('configured_port_binding') and all(x.get('ok') for x in result['health'].values())
        and result['runtime']['exact'])
    result['schema']='local_v6_persistent_stack_status/v1';result.pop('reset_command',None)
    return result


def owned_container_id(paths, generation):
    result=stack._run([stack._docker(),'container','inspect',stack.CONTAINER_NAME],check=False)
    if result.returncode!=0:return None
    objects=json.loads(result.stdout)
    if len(objects)!=1:raise stack.StackError('invalid container inspection')
    info=objects[0]; labels=(info.get('Config') or {}).get('Labels') or {}
    matches=[x for x in info.get('Mounts',[]) if x.get('Destination')=='/data']
    label=LAYOUTS[layout_of(generation)]['label']
    if (info.get('Image')!=IMAGE_ID or labels.get(label)!=generation['generation_id']
        or len(matches)!=1 or Path(matches[0].get('Source','')).resolve()!=paths['aztec_dir'].resolve()
        or not isinstance(info.get('Id'),str)):
        raise stack.StackError('container identity, generation label, image or data mount mismatch')
    return info['Id']


def stop():
    stack._require_configured_host();root=stack.validate_state_root(stack._state_root());paths=stack._paths(root)
    if not paths['generation'].is_file():raise stack.StackError('persistent generation does not exist')
    generation=ensure_generation(paths)
    container=stack._container_status()
    container_id=owned_container_id(paths,generation)
    if container['running']:
        if container_id is None:raise stack.StackError('running container could not be verified')
        stack._run([stack._docker(),'stop','--time','30',container_id],timeout=45)
    journal=paths['aztec_dir']/'guarded-generation/journal.json';lock=journal.parent/'owner.lock'
    if not journal.is_file() or lock.exists() or json.loads(journal.read_text()).get('state')!='clean':
        raise stack.StackError('node did not stop cleanly; leave Anvil running and inspect retained state')
    if container_id:stack._run([stack._docker(),'rm',container_id],timeout=30)
    stack._terminate_owned(paths['anvil_pid'],('anvil',f'--port {stack.ANVIL_PORT}',str(paths['anvil_state'])),'Anvil')
    return persistent_status(include_image=False)

_original_wait_ready=stack._wait_ready
stack._wait_ready=lambda timeout=STARTUP_TIMEOUT_S: _original_wait_ready(timeout=STARTUP_TIMEOUT_S)
stack._prepare_paths=prepare_paths
stack._ensure_generation=ensure_generation
stack.docker_start_command=docker_start
stack.status=persistent_status
stack.stop=stop
# Avoid recursive stack.start call from our wrapper.
_original_start=stack.start
def guarded_start():
    root=stack.validate_state_root(stack._state_root());paths=stack._paths(root)
    if paths['generation'].exists():
        ensure_generation(paths)
        # Already healthy is safe to inspect; never start a second owner.
        existing=persistent_status(include_image=False)
        if existing['ready']:return existing
        journal=paths['aztec_dir']/'guarded-generation/journal.json';lock=journal.parent/'owner.lock'
        if not journal.is_file() or lock.exists() or not paths['anvil_state'].is_file():raise stack.StackError('resume requires clean journal, no owner lock, and retained L1 state')
        doc=json.loads(journal.read_text())
        if doc.get('state')!='clean' or doc.get('generation')!=json.loads(paths['generation'].read_text())['generation_id']:
            raise stack.StackError('persistent journal is not clean for this generation')
    elif root.exists() and any(root.iterdir()):
        raise stack.StackError('fresh persistent generation requires an empty dedicated root; legacy state is never migrated')
    collision=stack._run([stack._docker(),'container','inspect',stack.CONTAINER_NAME],check=False)
    if collision.returncode==0:raise stack.StackError('container name already exists; inspect it before starting Anvil')
    image=stack._run([stack._docker(),'image','inspect',stack.AZTEC_IMAGE,'--format','{{.Id}}']).stdout.strip()
    if image!=IMAGE_ID:raise stack.StackError('persistent image ID differs from pinned digest')
    return _original_start()
stack.start=guarded_start
if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='reset':
        print('LOCAL_V6_PERSISTENT_STACK_ERROR=reset is prohibited',file=sys.stderr);raise SystemExit(2)
    raise SystemExit(stack.main())
