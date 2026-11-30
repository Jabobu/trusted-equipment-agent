"""Host test of the TEE ACL transaction's role UID argument (no device is touched)."""
import argparse
import contextlib
import importlib.util
import io
import json
import re
from pathlib import Path
import pwd
from unittest import mock

import pytest

spec = importlib.util.spec_from_file_location('tee_acl_transaction', Path(__file__).with_name('tee_acl_transaction.py'))
acl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acl)

BASE = ['grant', '--id', 'v1-grant', '--major', '237', '--minor', '0']
DEVICE = {'device': 5, 'inode': 9, 'major': 237, 'minor': 0, 'uid': 0, 'gid': 0, 'mode': 0o600}


def test_no_hard_coded_uid_remains():
    assert not hasattr(acl, 'UID')
    assert not re.search(r'(?<![A-Z_])UID=1000', Path(acl.__file__).read_text())


def test_uid_is_required():
    with pytest.raises(SystemExit) as e, contextlib.redirect_stderr(io.StringIO()) as err:
        acl.parse_args(BASE)
    assert e.value.code == 2 and '--uid' in err.getvalue()


@pytest.mark.parametrize('value', ['0', '999', '65534', '-1', 'abc', '1000.5', ''])
def test_privileged_system_or_malformed_uids_are_refused(value):
    with pytest.raises(SystemExit) as e, contextlib.redirect_stderr(io.StringIO()):
        acl.parse_args([*BASE, '--uid', value])
    assert e.value.code == 2
    with pytest.raises(argparse.ArgumentTypeError):
        acl.client_uid(value)


def test_uid_without_an_account_is_refused():
    with mock.patch.object(acl.pwd, 'getpwuid', side_effect=KeyError(1001)):
        with pytest.raises(ValueError, match='no account'):
            acl.role_account(1001)


def run_preflight(argv, entry):
    out = io.StringIO()
    acl_lines = '# file: /dev/tee0\nuser::rw-\ngroup::---\nother::---\n'
    with mock.patch.object(acl.os, 'geteuid', return_value=0), \
            mock.patch.object(acl, 'checked_tool'), mock.patch.object(acl, 'identity', return_value=DEVICE), \
            mock.patch.object(acl, 'read_acl', return_value=acl_lines), \
            mock.patch.object(acl.os.path, 'lexists', return_value=False), \
            mock.patch.object(acl.pwd, 'getpwuid', return_value=entry), \
            mock.patch.object(acl.subprocess, 'run') as setfacl, mock.patch.object(acl, 'durable') as durable, \
            contextlib.redirect_stdout(out):
        acl.main(argv)
    setfacl.assert_not_called()
    durable.assert_not_called()
    return json.loads(out.getvalue())


def test_a_role_uid_passes_the_grant_preflight_without_changing_anything():
    entry = pwd.struct_passwd(('cellrole', 'x', 1001, 1001, '', '/home/cellrole', '/bin/sh'))
    assert acl.parse_args([*BASE, '--uid', '1001']).uid == 1001
    report = run_preflight([*BASE, '--uid', '1001'], entry)
    assert report == {'status': 'grant_preflight_only', 'device': DEVICE, 'uid': 1001}
