#!/usr/bin/env python3
"""Reversible role-only ACL for /dev/tee0. No TA command is issued.

Run grant/restore only in the coordinated window. Without --execute, validate
and report the proposed action without changing the device or creating files.
--uid is the TEE client role account (the site's tee.client_uid); it has no
default and must be an existing unprivileged account (UID 1000-65533).
"""
import argparse,json,os,pwd,re,stat,subprocess,sys
from pathlib import Path

DEVICE=Path('/dev/tee0');JOURNALS=Path('/var/lib/manufacturing-cell/stage-e-acl')
GET='/usr/bin/getfacl';SET='/usr/bin/setfacl'
MIN_UID=1000;MAX_UID=65533  # below: system accounts; 65534 is nobody


def client_uid(text):
 if not re.fullmatch(r'[0-9]{1,10}',text):raise argparse.ArgumentTypeError('UID must be a decimal integer')
 uid=int(text)
 if uid==0 or not MIN_UID<=uid<=MAX_UID:raise argparse.ArgumentTypeError(f'UID {uid} is not an unprivileged role account ({MIN_UID}-{MAX_UID})')
 return uid


def role_account(uid):
 try:entry=pwd.getpwuid(uid)
 except KeyError:raise ValueError(f'UID {uid} has no account on this host') from None
 if entry.pw_uid!=uid or entry.pw_uid==0:raise ValueError('unexpected account for UID '+str(uid))
 return entry.pw_name


def parse_args(argv=None):
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('grant','restore'));p.add_argument('--id',required=True);p.add_argument('--uid',type=client_uid,required=True,help='TEE client role UID (site tee.client_uid)');p.add_argument('--major',type=int,required=True);p.add_argument('--minor',type=int,required=True);p.add_argument('--execute',action='store_true')
 return p.parse_args(argv)


def checked_tool(p):
 s=os.stat(p)
 if s.st_uid!=0 or s.st_mode & 0o022 or not stat.S_ISREG(s.st_mode):raise ValueError('untrusted ACL tool '+p)


def read_acl():
 return subprocess.check_output([GET,'--absolute-names','--numeric',str(DEVICE)],text=True,timeout=10)


def identity():
 s=DEVICE.lstat()
 if not stat.S_ISCHR(s.st_mode) or s.st_uid!=0 or s.st_gid!=0:raise ValueError('unexpected device type or owner')
 return {'device':s.st_dev,'inode':s.st_ino,'major':os.major(s.st_rdev),'minor':os.minor(s.st_rdev),'uid':s.st_uid,'gid':s.st_gid,'mode':stat.S_IMODE(s.st_mode)}


def durable(path,text):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
 with os.fdopen(fd,'w') as f:f.write(text);f.flush();os.fsync(f.fileno())


def syncdir(p):
 fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|getattr(os,'O_NOFOLLOW',0));os.fsync(fd);os.close(fd)


def secure_dir(p,create=False):
 p=p.absolute();cur=Path('/')
 for name in p.parts[1:]:
  cur/=name
  if not os.path.lexists(cur):
   if not create:raise ValueError('journal directory missing')
   cur.mkdir(mode=0o700);syncdir(cur.parent)
  s=cur.lstat()
  if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_gid!=0 or s.st_mode&0o022:raise ValueError('unsafe journal directory '+str(cur))


def main(argv=None):
 a=parse_args(argv);UID=a.uid
 if os.geteuid()!=0:raise ValueError('root required')
 if not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,63}',a.id):raise ValueError('invalid transaction id')
 role_account(UID)
 checked_tool(GET);checked_tool(SET);now=identity()
 if (now['major'],now['minor'])!=(a.major,a.minor):raise ValueError('device major/minor mismatch')
 journal=JOURNALS/a.id
 if a.action=='grant':
  if os.path.lexists(journal):raise ValueError('transaction id already exists')
  before=read_acl();lines=[x for x in before.splitlines() if x and not x.startswith('#')]
  if now['mode']!=0o600 or lines!=['user::rw-','group::---','other::---']:raise ValueError('device ACL is not the expected restrictive baseline')
  if not a.execute:print(json.dumps({'status':'grant_preflight_only','device':now,'uid':UID}));return
  secure_dir(JOURNALS,create=True);journal.mkdir(mode=0o700);syncdir(JOURNALS)
  durable(journal/'identity.json',json.dumps(now,sort_keys=True)+'\n');durable(journal/'acl.before',before);syncdir(journal)
  subprocess.run([SET,'--modify',f'u:{UID}:rw',str(DEVICE)],check=True,timeout=10)
  after_device=identity()
  if any(after_device[k]!=now[k] for k in ('device','inode','major','minor','uid','gid')):raise ValueError('device changed during grant; leave journal for review')
  after=read_acl();after_lines=[x for x in after.splitlines() if x and not x.startswith('#')]
  if after_lines!=['user::rw-',f'user:{UID}:rw-','group::---','mask::rw-','other::---']:raise ValueError('granted ACL differs from exact role-only policy; leave journal for review')
  durable(journal/'acl.after',after);durable(journal/'granted','granted\n');syncdir(journal)
  print(json.dumps({'status':'granted','device':identity(),'uid':UID,'journal':str(journal)}))
 else:
  secure_dir(journal);s=journal.stat()
  if stat.S_IMODE(s.st_mode)!=0o700:raise ValueError('journal must be mode 0700')
  for name in ('identity.json','acl.before','acl.after','granted'):
   q=journal/name;v=q.lstat()
   if not stat.S_ISREG(v.st_mode) or (v.st_uid,v.st_gid)!=(0,0) or stat.S_IMODE(v.st_mode)!=0o600:raise ValueError('invalid journal entry: '+name)
  original=json.loads((journal/'identity.json').read_text())
  if any(now[k]!=original[k] for k in ('device','inode','major','minor','uid','gid')):raise ValueError('device identity changed since grant')
  if read_acl()!=(journal/'acl.after').read_text():raise ValueError('device ACL drifted since grant')
  if f'user:{UID}:rw-' not in (journal/'acl.after').read_text().splitlines():raise ValueError('transaction granted a different UID')
  if os.path.lexists(journal/'restored'):raise ValueError('transaction already restored')
  if not a.execute:print(json.dumps({'status':'restore_preflight_only','device':now,'uid':UID}));return
  subprocess.run([SET,'--restore='+str(journal/'acl.before')],check=True,timeout=10)
  if read_acl()!=(journal/'acl.before').read_text() or identity()['mode']!=original['mode']:raise ValueError('restored ACL differs from baseline')
  durable(journal/'restored','restored\n');syncdir(journal)
  print(json.dumps({'status':'restored','device':identity(),'journal':str(journal)}))

if __name__=='__main__':
 try:main()
 except (OSError,ValueError,KeyError,subprocess.SubprocessError,json.JSONDecodeError) as e:print('ERROR:',e,file=sys.stderr);sys.exit(1)
