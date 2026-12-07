#!/usr/bin/env python3
"""Prepare an isolated R36.5.2 OP-TEE core build, never flash or touch EKS.

Inputs are hash-locked; the pristine source tree and BSP remain unchanged.
The resulting build script stops after NVIDIA's final early-TA core link,
before the separately incompatible legacy xtest stage. Review before use.
"""
import argparse,hashlib,json,os,shutil,stat,struct,subprocess,sys
from pathlib import Path

EXPECTED_TREE='9999000c0d3c5fdba1bcac013186bc1a78b612fe02aa341f9e00aae6eaecd758'
PINS={
 'core/pta/attestation.c':'63d1e9d1c13909599000c03a13544f3643aefd3b78241b0ac6c4b010b906ac1c',
 'lib/libutee/include/pta_attestation.h':'97ca42ee44dfc21c94b00917f5c126aecee5f9bb4e9dd8e8a8751b32206325e6',
 'core/pta/tegra/jetson_ftpm_helper_pta.c':'6b3ba20ecb2a5b50c37283b5386d19170468ff810ff059f4eaedfa47bcfe2991',
 'core/arch/arm/plat-tegra/conf.mk':'dcfe91eb79a13cd0b94e57eaddcb3aaa36b1f853cac3f7a021c7df49561977ce',
 'core/pta/tegra/sub.mk':'c005aa2a94891801e8d5988f732f42a3a2dcaaa7baf32c5630b8265d9f0bb4aa',
}
OVERLAYS={
 'runtime/cell/tee/pta/atomic_attestation_optee/overlay/core/pta/attestation.c':('core/pta/attestation.c','043b53ce2357a3ea71077d736486328da8c2d17fbfcb5c599b76b8d9140ecde6'),
 'runtime/cell/tee/pta/atomic_attestation_optee/overlay/lib/libutee/include/pta_attestation.h':('lib/libutee/include/pta_attestation.h','6ad7b42db8b9d365a6a5061333c029e2f01ce961ab5b476d4307954a693fdb16'),
}


def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()


def tree_hash(root):
 rows=[]
 for p in sorted(root.rglob('*')):
  if p.is_symlink():rows.append([p.relative_to(root).as_posix(),'link',os.readlink(p)])
  elif p.is_file():rows.append([p.relative_to(root).as_posix(),'file',stat.S_IMODE(p.stat().st_mode),sha(p)])
 return len(rows),hashlib.sha256(json.dumps(rows,separators=(',',':')).encode()).hexdigest()


def replace_once(path,old,new):
 data=path.read_text()
 if data.count(old)!=1:raise ValueError(f'unexpected build input: {path}')
 path.write_text(data.replace(old,new))


def main():
 ap=argparse.ArgumentParser();ap.add_argument('--repo',type=Path,required=True);ap.add_argument('--pristine',type=Path,required=True);ap.add_argument('--bsp',type=Path,required=True);ap.add_argument('--source-archive',type=Path,required=True);ap.add_argument('--output',type=Path,required=True);a=ap.parse_args()
 repo=a.repo.resolve(strict=True);pristine=a.pristine.resolve(strict=True);bsp=a.bsp.resolve(strict=True);out=a.output.absolute()
 if out.exists() or out.is_symlink():raise ValueError('output path already exists')
 if sha(a.source_archive)!='4347a718e828edebee0d776d2110870d02a1d5766665d06c0abd3f325b1801d5':raise ValueError('official public archive hash mismatch')
 count,tree=tree_hash(pristine/'optee')
 if (count,tree)!=(4213,EXPECTED_TREE):raise ValueError('pristine NVIDIA OP-TEE source tree mismatch')
 if sha(pristine/'optee_src_build.sh')!='dd82d92edb22081dae77e38aa5ac9360206360832eec39b3dab885e1b8a6d774':raise ValueError('vendor build script mismatch')
 if sha(pristine/'nvcommon_build.sh')!='2a964c18789e68f105af4ef3a31c19065ccd068a2dfd5f0c16ea40a41e3fe17e':raise ValueError('vendor build helper mismatch')
 for name,pin in PINS.items():
  if sha(pristine/'optee/optee_os'/name)!=pin:raise ValueError('base mismatch: '+name)
 for name,(_target,pin) in OVERLAYS.items():
  if sha(repo/name)!=pin:raise ValueError('repository overlay mismatch: '+name)
 patch=repo/'runtime/cell/tee/pta/atomic_attestation_optee/ftpm_boot_guard.patch'
 if sha(patch)!='174a1d8a76fc49820b0637a05cd784c9dd6992aad3fe19fde949dd4e61f75ff2':raise ValueError('fTPM patch mismatch')
 tos=bsp/'bootloader/tos-optee_t234.img';stmm=bsp/'bootloader/standalonemm_optee_t234.bin';pack=bsp/'nv_tegra/tos-scripts/gen_tos_part_img.py'
 for p,pin in ((tos,'160c14ba54d9f5c2273b23b4bfd66b7d9594613d8910e1a76b89a64ce5c0a5c3'),(stmm,'4c1da840738fd2029c91526022ae7e6d258a09fe5a91d1c3be0d7409c92aa8f7'),(pack,'631be2683323a74809cca1e99b0d09c831ffedecbba7d3e56741bfc565da297e')):
  if sha(p)!=pin:raise ValueError('matching BSP input mismatch: '+str(p))
 data=tos.read_bytes();hdr=struct.unpack('<7s9sIIIII16sIII',data[:64]);name,_total,mo,ms,_oo,_osz,typ,_iv,tt,do,ds=hdr
 if name.rstrip(b'\0')!=b'NVTOSP' or typ!=0x50 or tt!=4 or 512+do+ds>len(data):raise ValueError('unexpected vendor TOS structure')
 monitor=data[512+mo:512+mo+ms];dtb=data[512+do:512+do+ds]
 if hashlib.sha256(monitor).hexdigest()!='f6c1e657d849b89dacacf59c85dee2835b98f1fbb20023dbd892ac4e12bb0c1c' or hashlib.sha256(dtb).hexdigest()!='0adff760d7b1589e09a9afe322b1d744f395319fb8283974a037d962861a3f09':raise ValueError('vendor monitor or DTB mismatch')
 shutil.copytree(pristine,out,symlinks=True)
 tree=out/'optee/optee_os'
 for name,(target,_pin) in OVERLAYS.items():
  dst=tree/target;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(repo/name,dst);os.chmod(dst,0o644)
 subprocess.run(['patch','-d',str(tree),'-p1','--forward','--batch','--fuzz=0','-i',str(patch)],check=True)
 if sha(tree/'core/pta/tegra/jetson_ftpm_helper_pta.c')!='569fc1b5eaa43b8bb52604531c67d716211ff4975a74f293bb1202d58343977c':raise ValueError('fTPM guard output mismatch')
 # The platform configuration stays as NVIDIA ships it: no UART PTA.
 for name in ('core/arch/arm/plat-tegra/conf.mk','core/pta/tegra/sub.mk'):
  if sha(tree/name)!=PINS[name]:raise ValueError('platform configuration changed: '+name)
 build=out/'optee_src_build.sh'
 replace_once(build,'\t\tif [ "${ENABLE_FTPM_BUILD}" == "yes" ]; then\n\t\t\toptee_config="CFG_CORE_TPM_EVENT_LOG=y', '\t\toptee_config="CFG_ATTESTATION_PTA=y CFG_JETSON_FTPM_HELPER_PTA=y"\n\t\tif [ "${ENABLE_FTPM_BUILD}" == "yes" ]; then\n\t\t\toptee_config="${optee_config} CFG_CORE_TPM_EVENT_LOG=y')
 replace_once(build,'\n\tsource_dir="${SCRIPT_DIR}/optee/optee_test"\n','\n\tif [ "${CORE_ONLY:-0}" = 1 ]; then\n\t\techo "CORE_LINK_COMPLETE; optional legacy xtest not run"\n\t\treturn 0\n\tfi\n\tsource_dir="${SCRIPT_DIR}/optee/optee_test"\n')
 (out/'monitor-36.5.2.bin').write_bytes(monitor);(out/'tegra234-optee-vendor.dtb').write_bytes(dtb)
 record={'schema_version':'core_build_preparation/v1','source_archive_sha256':sha(a.source_archive),'optee_tree_sha256':EXPECTED_TREE,'vendor_tos_sha256':sha(tos),'vendor_monitor_sha256':hashlib.sha256(monitor).hexdigest(),'vendor_dtb_sha256':hashlib.sha256(dtb).hexdigest(),'stmm_sha256':sha(stmm),'build_script_sha256':sha(build),'overlay_sha256':{k:v[1] for k,v in OVERLAYS.items()},'ftpm_guard_sha256':'569fc1b5eaa43b8bb52604531c67d716211ff4975a74f293bb1202d58343977c','excluded':'No flash, device access, EKS or secure storage modification'}
 (out/'build-inputs.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
 print('CORE_PREPARATION_OK',out)

if __name__=='__main__':
 try:main()
 except (OSError,ValueError,KeyError,subprocess.SubprocessError,struct.error) as e:print('ERROR:',e,file=sys.stderr);sys.exit(1)
