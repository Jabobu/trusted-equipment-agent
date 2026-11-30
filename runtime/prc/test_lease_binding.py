"""Native C checker against the published scene's canonical v3 projection."""
import ctypes
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VECTOR = json.loads((ROOT / 'integration/prc-lease-scope/scene-v3-vector.json').read_text())

class SecureBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix='prc-binding-test-')
        lib = Path(cls.tmp.name) / 'binding.so'
        inc = ROOT / 'runtime/cell/tee/ta/prc/include'
        src = ROOT / 'runtime/cell/tee/ta/prc'
        subprocess.run(['cc', '-std=c11', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
                        '-I', str(inc), str(src / 'prc_cbor.c'), str(src / 'prc_lease_binding.c'),
                        '-o', str(lib)], check=True)
        cls.lib = ctypes.CDLL(str(lib))
        cls.hash_type = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p)
        def digest(ptr, length, out):
            ctypes.memmove(out, hashlib.sha256(ctypes.string_at(ptr, length)).digest(), 32)
            return 1
        cls.hash_fn = cls.hash_type(digest)
        cls.check = cls.lib.prc_lease_validate_binding
        cls.check.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
                              ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint8, ctypes.c_uint8,
                              ctypes.c_void_p, cls.hash_type]
        cls.check.restype = ctypes.c_int

    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()

    def validate(self, binding=None, runtime=None, static=None, expected=None, scenario=0, operation=1, nonce=None):
        b = binding if binding is not None else bytes.fromhex(VECTOR['binding_cbor_hex'])
        r = runtime if runtime is not None else bytes.fromhex(VECTOR['runtime_json_hex'])
        s = static if static is not None else bytes.fromhex(VECTOR['static_binding_sha256'])
        d = expected if expected is not None else bytes.fromhex(VECTOR['binding_sha256'])
        n = nonce if nonce is not None else bytes.fromhex(VECTOR['nonce_hex'])
        return self.check(b,len(b),r,len(r),s,d,scenario,operation,n,self.hash_fn)

    def test_real_scene_binding_and_rejections(self):
        b = bytes.fromhex(VECTOR['binding_cbor_hex'])
        self.assertEqual(self.validate(), 1)
        for kw in ({'runtime':bytes.fromhex(VECTOR['runtime_json_hex'])+b' '}, {'static':b'\x77'*32},
                   {'expected':b'\x77'*32}, {'scenario':1}, {'operation':0}, {'nonce':b'\x77'*16},
                   {'binding':b[:-1]}, {'binding':b+b'\x00'}, {'runtime':b''}):
            with self.subTest(kw=kw): self.assertEqual(self.validate(**kw), 0)

    def test_static_replacement_rejects_even_with_resigned_digest(self):
        # Alter one admitted semantic value and recompute host-provided signed
        # digest; measured profile projection must still reject the result.
        b = bytes.fromhex(VECTOR['binding_cbor_hex'])
        old = VECTOR['binding']['model_sha256'].encode()
        replacement = (b'0' if old[:1] != b'0' else b'1') + old[1:]
        self.assertIn(old, b)
        changed = b.replace(old,replacement,1)
        self.assertEqual(self.validate(binding=changed,expected=hashlib.sha256(changed).digest()), 0)

if __name__ == '__main__': unittest.main()
