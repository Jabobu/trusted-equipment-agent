#!/usr/bin/env python3
"""Offline routing smoke: immutable source, role-owned registration outputs."""
import os
from pathlib import Path
import subprocess
import tempfile

script=Path(__file__).resolve().parents[3]/'aztec/apps/cell/cell_live_registration.sh'
with tempfile.TemporaryDirectory() as td:
    root=Path(td);az=root/'aztec'; run=root/'run'; state=run/'state'; bindir=root/'bin'
    for d in (az/'scripts/lib',az/'apps/cell',az/'circuit/target',az/'data',run,bindir):d.mkdir(parents=True,exist_ok=True)
    for name in ('scripts/lib/disable_wasm.mjs','scripts/validate_device_reg_vk_public.ts','scripts/validate_device_admission_artifacts.ts','circuit/target/device_reg.json','data/device_reg_vk_public.json'):(az/name).touch()
    (az/'scripts/run_tsx_aztec_runtime.sh').write_text('''#!/bin/bash
set -eu
for ((i=1;i<=$#;i++)); do if [[ ${!i} == --context-out ]]; then j=$((i+1)); printf '{}' > "${!j}"; fi; done
for ((i=1;i<=$#;i++)); do if [[ ${!i} == --bundle ]]; then j=$((i+1)); test -f "${!j}"; fi; done
''');(az/'scripts/run_tsx_aztec_runtime.sh').chmod(0o755)
    node=bindir/'node';node.write_text('''#!/bin/bash
set -eu
case "$*" in
 *derive_registration_context_operator.ts*) printf '0x%064d\\n' 1 ;;
 *capture_registration_commitment.ts*) for ((i=1;i<=$#;i++)); do if [[ ${!i} == --out ]]; then j=$((i+1)); printf '{}' > "${!j}"; fi; done ;;
 *generate_reg_proof.ts*) test "$PWD" = "$TEST_STATE"; printf '{}' > data/reg_proof.json ;;
 *assemble_registration_bundle.ts*) for ((i=1;i<=$#;i++)); do if [[ ${!i} == --proof ]]; then j=$((i+1)); test "${!j}" = "$TEST_STATE/data/reg_proof.json"; test -f "${!j}"; fi; if [[ ${!i} == --out ]]; then j=$((i+1)); printf '{}' > "${!j}"; fi; done ;;
esac
''');node.chmod(0o755)
    env={**os.environ,'PATH':str(bindir)+':'+os.environ['PATH'],'TEST_STATE':str(state)}
    proc=subprocess.run(['bash',str(script),'--run-id','routing-smoke','--deploy-manifest','--aztec-dir',str(az),'--out',str(run/'deployment.json'),'--private-state-out',str(run/'private.json'),'--runtime-state-dir',str(state),'--device-cert',str(run/'cert'),'--registration-witness',str(run/'witness'),'--tee-helper',str(run/'helper'),'--no-sudo'],env=env,capture_output=True,text=True)
    if proc.returncode: raise RuntimeError(proc.stdout+'\n'+proc.stderr)
    assert (state/'data/reg_proof.json').is_file() and (state/'data/live_device_bundle.json').is_file()
    assert not (az/'data/reg_proof.json').exists() and not (az/'data/live_device_bundle.json').exists()
    second=run/'state-relative'; env['TEST_STATE']=str(second)
    proc=subprocess.run(['bash',str(script),'--run-id','routing-relative','--deploy-manifest','--aztec-dir',str(az),'--out','../run/relative/deployment.json','--private-state-out',str(run/'private-relative.json'),'--runtime-state-dir','../run/state-relative','--device-cert',str(run/'cert'),'--registration-witness',str(run/'witness'),'--tee-helper',str(run/'helper'),'--no-sudo'],env=env,capture_output=True,text=True)
    if proc.returncode: raise RuntimeError(proc.stdout+'\n'+proc.stderr)
    assert (second/'data/reg_proof.json').is_file() and (second/'data/live_device_bundle.json').is_file()
    assert (run/'relative/registration_commitment_statement.json').is_file()
    print('REGISTRATION_OUTPUT_ROUTING_OK absolute_and_relative')
