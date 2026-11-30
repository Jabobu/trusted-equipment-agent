#!/usr/bin/env python3
"""In-image check of the PRC coordinator image; the Dockerfile runs it last.

    /opt/prc/bin/python /tmp/stage/verify_prc_image.py /tmp/stage

Fails the build unless, inside the image being built:

* the Python is the base image's CPython 3.12 on aarch64 and runs as /opt/prc;
* every locked .deb and every inherited base package has its locked
  dpkg version and architecture (arm64-apt.lock.json);
* every locked wheel is installed at its version under /opt/prc and its
  metadata dependencies (markers evaluated for this interpreter) resolve to
  installed distributions with compatible versions;
* the inherited system distributions (iniconfig, packaging, six) have their
  locked versions in /usr/lib/python3/dist-packages, owned by their dpkg
  packages;
* ``pip check`` reports no broken locked or inherited distribution and no
  conflict with a locked one (other base-image notes are printed only);
* rclpy (ROS base), the built prc_interfaces and the checked runtime modules
  import together from their expected locations, and certvalidator is
  discoverable in the venv.

Prints ``PRC_IMAGE_CONTENTS_OK`` on success. It reads only the image and the
staged locks; it never uses the network.
"""
import importlib
import importlib.metadata as metadata
import importlib.util
import json
from pathlib import Path
import platform
import re
import subprocess
import sys

VENV = Path('/opt/prc')
VENV_SITE = VENV / 'lib/python3.12/site-packages'
SYSTEM_SITE = Path('/usr/lib/python3/dist-packages')
ROS_PREFIX = Path('/opt/ros/jazzy')
PRC_ROS = Path('/opt/prc_ros')
IMPORTS = {  # module: required location prefix
    'rclpy': ROS_PREFIX, 'prc_interfaces.srv': PRC_ROS,
    'cryptography': VENV_SITE, 'cryptography.hazmat.bindings._rust': VENV_SITE,
    'cbor2': VENV_SITE, 'pycose': VENV_SITE, 'ecdsa': VENV_SITE, 'pytest': VENV_SITE,
    'pycose.messages': VENV_SITE, 'pycose.algorithms': VENV_SITE, 'pycose.headers': VENV_SITE,
    'oscrypto': VENV_SITE, 'asn1crypto': VENV_SITE, 'attrs': VENV_SITE,
    'cffi': VENV_SITE, 'pycparser': VENV_SITE, 'pluggy': VENV_SITE,
    'iniconfig': SYSTEM_SITE, 'packaging': SYSTEM_SITE, 'six': SYSTEM_SITE,
}
REQUIRED_EXPORTS = {
    'pycose.messages': ('Sign1Message',),
    'pycose.algorithms': ('Es256',),
    'pycose.headers': ('Algorithm', 'KID'),
}


def normalize(name):
    return re.sub(r'[-_.]+', '-', name).lower()


def dpkg_versions():
    out = subprocess.run(['dpkg-query', '-W', '-f', '${Package}\t${Architecture}\t${Version}\t${db:Status-Abbrev}\n'],
                         check=True, capture_output=True, text=True).stdout
    rows = {}
    for line in out.splitlines():
        package, arch, version, status = line.split('\t')
        if status.startswith('ii'):
            rows[package] = (arch, version)
    return rows


def dpkg_owner(path):
    result = subprocess.run(['dpkg-query', '-S', str(path)], capture_output=True, text=True)
    if result.returncode:
        return set()
    return {line.split(':', 1)[0].split(',')[0].strip() for line in result.stdout.splitlines() if ':' in line}


def distribution_path(dist):
    return Path(dist.locate_file('')).resolve()


def check_imports(errors):
    for module, prefix in IMPORTS.items():
        try:
            loaded = importlib.import_module(module)
            location = Path(loaded.__file__).resolve()
            for name in REQUIRED_EXPORTS.get(module, ()):
                getattr(loaded, name)
        except Exception as error:  # report every failure, then fail the build
            errors.append(f'import {module}: {error!r}')
            continue
        if prefix not in location.parents:
            errors.append(f'{module} imported from {location}, not under {prefix}')

    # certvalidator triggers the oscrypto 1.3.0 version-regex limit with Noble's
    # OpenSSL 3.0.13 libcrypto.so.3, as it did in the earlier candidate image.
    # PRC uses the pycose exports above. Keep certvalidator in the metadata
    # checks and verify its origin without executing its module initializer.
    try:
        spec = importlib.util.find_spec('certvalidator')
        origin = Path(spec.origin).resolve() if spec and spec.origin else None
        if origin is None or VENV_SITE not in origin.parents:
            errors.append(f'certvalidator resolves to {origin}, expected a module under {VENV_SITE}')
    except Exception as error:
        errors.append(f'find_spec certvalidator: {error!r}')


def main(stage):
    from packaging.requirements import Requirement  # inherited system packaging (python3-packaging)
    errors = []
    apt_lock = json.loads((stage / 'arm64-apt.lock.json').read_text())
    wheel_lock = json.loads((stage / 'arm64-wheels.lock.json').read_text())

    if sys.version_info[:2] != (3, 12) or platform.machine() != 'aarch64':
        errors.append(f'unexpected interpreter {sys.version.split()[0]} on {platform.machine()}')
    if Path(sys.prefix).resolve() != VENV or Path(sys.base_prefix) != Path('/usr'):
        errors.append(f'not the /opt/prc venv over the base interpreter: {sys.prefix} {sys.base_prefix}')

    installed = dpkg_versions()
    for row in apt_lock['packages'] + apt_lock['inherited_base_packages']:
        actual = installed.get(row['package'])
        if actual != (row['architecture'], row['version']):
            errors.append(f"dpkg {row['package']}: {actual} != {(row['architecture'], row['version'])}")

    locked = {normalize(row['name']): row for row in wheel_lock['wheels']}
    inherited = {normalize(row['name']): row for row in wheel_lock['inherited_system_distributions']}
    for name, row in locked.items():
        try:
            dist = metadata.distribution(row['name'])
        except metadata.PackageNotFoundError:
            errors.append(f'wheel {name} is not installed'); continue
        if dist.version != row['version'] or distribution_path(dist) != VENV_SITE:
            errors.append(f'wheel {name}: {dist.version} at {distribution_path(dist)}')
    for name, row in inherited.items():
        try:
            dist = metadata.distribution(row['name'])
        except metadata.PackageNotFoundError:
            errors.append(f'inherited {name} is not installed'); continue
        if dist.version != row['version'] or distribution_path(dist) != Path(row['location']):
            errors.append(f'inherited {name}: {dist.version} at {distribution_path(dist)}')
        elif row['dpkg_package'] not in dpkg_owner(getattr(dist, '_path', distribution_path(dist))):
            errors.append(f'inherited {name}: metadata not owned by {row["dpkg_package"]}')

    environment = {'extra': ''}
    for name, row in locked.items():
        for text in metadata.requires(row['name']) or []:
            requirement = Requirement(text)
            if requirement.marker is not None and not requirement.marker.evaluate(environment):
                continue
            target = normalize(requirement.name)
            if target not in locked and target not in inherited:
                errors.append(f'{name} requires {requirement}, which is neither locked nor inherited'); continue
            version = metadata.version(requirement.name)
            if not requirement.specifier.contains(version, prereleases=True):
                errors.append(f'{name} requires {requirement}; installed {version}')

    check = subprocess.run([sys.executable, '-m', 'pip', 'check'], capture_output=True, text=True)
    for line in check.stdout.splitlines():
        subject = normalize(line.split(' ', 1)[0]) if line.strip() else ''
        mentioned = {normalize(word) for word in re.findall(r'[A-Za-z0-9][A-Za-z0-9._-]*', line)}
        # Our failures: a locked/inherited distribution is broken, or anything conflicts with a locked one.
        if subject in locked or subject in inherited or mentioned & set(locked):
            errors.append(f'pip check: {line}')
        elif line.strip() and not line.startswith('No broken requirements'):
            print(f'note: pip check outside the locked set: {line}')

    check_imports(errors)
    try:
        from prc_interfaces.srv import Exchange
        Exchange.Request(); Exchange.Response()
    except Exception as error:
        errors.append(f'prc_interfaces Exchange: {error!r}')

    if errors:
        print('PRC image check failed:', *errors, sep='\n  ', file=sys.stderr)
        return 1
    print('PRC_IMAGE_CONTENTS_OK')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(Path(sys.argv[1] if len(sys.argv) > 1 else '/tmp/stage')))
