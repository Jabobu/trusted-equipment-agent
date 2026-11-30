"""Run a provider module or script with only the release and its pinned site importable.

Usage (on the Jetson host, from anywhere):
    python3 -I -S <release>/runtime/cell/provider/launch.py <module or script.py> [args...]

``-I`` drops the script directory, user site and PYTHON* variables; ``-S`` drops the
system site-packages, so the host's own packages (for example its old
``cryptography``) are never imported. The release root and ``<release>/provider-site``
(built by ``runtime/cell/installer/provider_site.py`` from hash-pinned wheels) are put
first on ``sys.path``. Only the standard library is used here.
"""
import os
import runpy
import sys


def main():
    if not (sys.flags.isolated and sys.flags.no_site):
        sys.exit('launch.py must run as: python3 -I -S launch.py <module> [args...]')
    if len(sys.argv) < 2:
        sys.exit('usage: launch.py <module or script.py> [args...]')
    here = os.path.dirname(os.path.realpath(__file__))
    release = os.path.dirname(os.path.dirname(os.path.dirname(here)))
    site = os.path.join(release, 'provider-site')
    if not os.path.isfile(os.path.join(site, 'PROVENANCE.json')):
        sys.exit(f'provider-site is missing from {release}')
    sys.path[:0] = [release, site]
    target, args = sys.argv[1], sys.argv[2:]
    if target.endswith('.py'):
        sys.argv = [target, *args]
        runpy.run_path(target, run_name='__main__')
    else:
        sys.argv = [target, *args]
        runpy.run_module(target, run_name='__main__', alter_sys=True)


if __name__ == '__main__':
    main()
