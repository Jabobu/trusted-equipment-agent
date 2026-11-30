"""Cross-language guard test with real P-256 verification, no TA or signer."""
import ctypes as C
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes

ROOT = Path(__file__).resolve().parents[6]
TA = ROOT / 'runtime/cell/tee/ta'
KIT = Path(os.environ['TA_DEV_KIT_DIR'])
U8 = C.c_ubyte
class Expected(C.Structure):
    _fields_ = [(n, U8 * size) for n, size in [('job',32),('origin',32),('customer_xy',64),('policy',32),('agreement_hash',32),('run_nonce',16),('static_command_hash',32),('binding_hash',32)]] + [('receipt_sequence',C.c_uint32),('scope_mask',U8),('scenario',U8),('operation',U8)]
class Bounds(C.Structure):
    _fields_ = [('operation_id',U8*16),('execution_id',U8*16),('lo',C.c_uint64),('hi',C.c_uint64),('expiry',C.c_uint64)]
def arr(data): return (U8 * len(data)).from_buffer_copy(data)
def put(obj, field, value): setattr(obj, field, type(getattr(obj,field)).from_buffer_copy(value))
HASH=C.CFUNCTYPE(C.c_uint32,C.c_void_p,C.c_uint32,C.POINTER(U8))
VERIFY=C.CFUNCTYPE(C.c_uint32,C.POINTER(U8),C.POINTER(U8),C.POINTER(U8))
@HASH
def sha(ptr, size, out):
    C.memmove(out, hashlib.sha256(C.string_at(ptr,size)).digest(),32); return 0
@VERIFY
def verify(pub, digest, sig):
    try:
        p=C.string_at(pub,64); s=C.string_at(sig,64)
        r=int.from_bytes(s[:32],'big'); v=int.from_bytes(s[32:],'big')
        order=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
        if not 0<r<order or not 0<v<=order//2: return 0xffff000f
        key=ec.EllipticCurvePublicNumbers(int.from_bytes(p[:32],'big'),int.from_bytes(p[32:],'big'),ec.SECP256R1()).public_key()
        key.verify(utils.encode_dss_signature(r,v),C.string_at(digest,32),ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return 0
    except Exception: return 0xffff000f
with tempfile.TemporaryDirectory() as d:
    so=Path(d)/'guard.so'
    subprocess.run(['cc','-shared','-fPIC','-Wall','-Wextra','-Werror',f'-I{KIT}/include',f'-I{TA}/include',f'-I{TA}/prc/include',str(TA/'prc/prc_lease_auth.c'),str(TA/'prc/tests/lease_auth_shim.c'),'-o',str(so)],check=True)
    lib=C.CDLL(str(so));lib.lease_test_callbacks(sha,verify)
    vectors=json.loads((ROOT/'integration/prc-lease-scope/lease-v1-vectors.json').read_text())
    a=vectors['agreement']; i=vectors['intent']; af=a['fields']; f=i['fields']
    agreement=bytes.fromhex(a['encoded_hex']); agsig=bytes.fromhex(a['signature_hex']); intent=bytes.fromhex(i['encoded_hex']); isig=bytes.fromhex(i['signature_hex'])
    job=arr(bytes.fromhex(af['job_id'])); pub=arr(bytes.fromhex(af['customer_xy'])); policy=arr(bytes.fromhex(af['policy_fingerprint'])); scope=U8(); ah=(U8*32)()
    check_ag=lambda body,sig:lib.prc_lease_check_agreement(arr(body),len(body),arr(sig),len(sig),job,pub,policy,C.byref(scope),ah)
    assert check_ag(agreement,agsig)==0 and scope.value==3 and bytes(ah).hex()==a['sha256']
    bad=bytearray(agsig);bad[-1]^=1;assert check_ag(agreement,bad)!=0
    e=Expected()
    for field,source in [('job','job_id'),('origin','receipt0_hash'),('customer_xy','customer_xy'),('policy','policy_fingerprint'),('agreement_hash','agreement_hash'),('run_nonce','run_nonce'),('static_command_hash','static_command_sha256'),('binding_hash','binding_sha256')]: put(e,field,bytes.fromhex(f[source]))
    e.receipt_sequence=f['receipt_sequence'];e.scope_mask=3;e.scenario=f['scenario'];e.operation=f['operation_index']; bounds=Bounds()
    check=lambda body,sig:lib.prc_lease_check_intent(arr(body),len(body),arr(sig),len(sig),C.byref(e),C.byref(bounds))
    assert check(intent,isig)==0 and (bounds.lo,bounds.hi,bounds.expiry)==(17,19,123456789)
    e.scope_mask=1; assert check(intent,isig)!=0
    e.scope_mask=3
    for offset in (0,20,52,84,148,180,212,216,232,248,249,250,282,314,322,330):
        mutated=bytearray(intent);mutated[offset]^=1;assert check(mutated,isig)!=0,offset
    assert check(intent,isig[:-1])!=0
print('PASS: C agreement/intent guards and actual P-256 signed cross-language vectors (not a dispatcher test)')
