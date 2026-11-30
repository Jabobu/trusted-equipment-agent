"""First-time setup of a blank device through the actual TA dispatchers.

Each image (key-commission, state-commission, production) is the real
lease_execution_ta.c and its sources built with that profile and linked to the
GP API emulator. The emulated secure storage is moved from image to image as a
device keeps it across TA images. Synthetic public scalars only; this exercises
dispatch, storage formats and refusal rules, not real OP-TEE storage.
"""
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

ROOT = Path(__file__).resolve().parents[6]
sys.path.insert(0, str(ROOT))
from protocol.prc import lease

POLICY = Path(os.environ['PRC_POLICY_DIR'])
PRODUCTION = os.environ['PRC_EMULATOR_SO']
KEY_COMMISSION = os.environ['PRC_KEY_COMMISSION_SO']
STATE_COMMISSION = os.environ['PRC_STATE_COMMISSION_SO']

ACCESS_CONFLICT = 0xFFFF0003
BAD_STATE = 0xFFFF0007
ITEM_NOT_FOUND = 0xFFFF0008
NOT_SUPPORTED = 0xFFFF000A
SECURITY = 0xFFFF000F
SHORT_BUFFER = 0xFFFF0010
MEMREF_INPUT, MEMREF_OUTPUT = 5, 6
CMD_GET_PUBKEY, CMD_CELL_COMMITMENT_STATEMENT = 0, 8
CMD_IDENTITY, CMD_CREATE, CMD_LEASE_BEGIN = 21, 25, 28
COMMAND, RECEIPT, SALT, STATE = 1, 2, 4, 8
ALL = COMMAND | RECEIPT | SALT | STATE


class Mem(C.Structure): _fields_ = [('buffer', C.c_void_p), ('size', C.c_size_t)]
class Value(C.Structure): _fields_ = [('a', C.c_uint32), ('b', C.c_uint32)]
class Param(C.Union): _fields_ = [('memref', Mem), ('value', Value)]


scratch = Path(tempfile.mkdtemp(prefix='lease-commission-'))
loads = 0


def load(path):
    """A fresh TA instance: its own copy, so no cached key survives."""
    global loads
    loads += 1
    copy = scratch / f'image-{loads}.so'
    shutil.copyfile(path, copy)
    lib = C.CDLL(str(copy), mode=os.RTLD_LAZY)
    lib.TA_InvokeCommandEntryPoint.argtypes = [C.c_void_p, C.c_uint32, C.c_uint32, C.POINTER(Param)]
    lib.TA_InvokeCommandEntryPoint.restype = C.c_uint32
    lib.TA_CreateEntryPoint.restype = C.c_uint32
    lib.lease_test_store_size.restype = C.c_size_t
    lib.lease_test_set_random_byte.argtypes = [C.c_uint8]
    lib.lease_test_queue_generated_key.argtypes = [C.c_uint]
    assert lib.TA_CreateEntryPoint() == 0
    return lib


def export(lib):
    out = C.create_string_buffer(lib.lease_test_store_size())
    lib.lease_test_store_export(out)
    return out.raw


def import_store(lib, store, mask):
    lib.lease_test_store_import(C.create_string_buffer(store, len(store)), C.c_uint(mask))


def present(lib):
    return tuple(export(lib)[:4])  # command key, receipt key, salt, lease state


def identity(lib, size=128):
    out = C.create_string_buffer(size)
    p = (Param * 4)()
    p[0].memref = Mem(C.addressof(out), size)
    rc = lib.TA_InvokeCommandEntryPoint(None, CMD_IDENTITY, MEMREF_OUTPUT, p)
    return rc, out.raw[:p[0].memref.size], p[0].memref.size


def create(lib):
    return lib.TA_InvokeCommandEntryPoint(None, CMD_CREATE, 0, (Param * 4)())


def pubxy(key):
    return key.public_key().public_bytes(serialization.Encoding.X962,
                                         serialization.PublicFormat.UncompressedPoint)[1:]


def verify(xy, digest, signature):
    key = ec.EllipticCurvePublicNumbers(int.from_bytes(xy[:32], 'big'), int.from_bytes(xy[32:], 'big'),
                                        ec.SECP256R1()).public_key()
    key.verify(utils.encode_dss_signature(int.from_bytes(signature[:32], 'big'),
                                          int.from_bytes(signature[32:], 'big')),
               digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))


command_key = ec.derive_private_key(72, ec.SECP256R1())  # matches the policy's command pin
receipt_key = ec.derive_private_key(73, ec.SECP256R1())
SALT_VALUE = b'\x05' * 32  # emulated TEE_GenerateRandom output, a canonical BN254 field

# Blank storage: nothing to read back, nothing created by reading.
key_image = load(KEY_COMMISSION)
blank = export(key_image)
assert present(key_image) == (0, 0, 0, 0)
assert identity(key_image)[0] == ITEM_NOT_FOUND and export(key_image) == blank
print('PASS blank device has no commissioning identity')

# Key-commission CREATE: receipt key, salt, command key, in that order.
key_image.lease_test_set_random_byte(0x05)
key_image.lease_test_queue_generated_key(73)
key_image.lease_test_queue_generated_key(72)
assert create(key_image) == 0
commissioned = export(key_image)
assert present(key_image) == (1, 1, 1, 0)
assert key_image.lease_test_receipt_generates() == 2 and key_image.lease_test_receipt_creates() == 1
receipt_record = commissioned[52:148]  # struct lease_test_store: 4 flags, 4 u32, 32-byte scalar, receipt
assert receipt_record == pubxy(receipt_key) + receipt_key.private_numbers().private_value.to_bytes(32, 'big')
print('PASS key-commission CREATE created the receipt key (x||y||d), the salt and the command key')

rc, out, size = identity(key_image)
assert rc == 0 and size == 128 and out == pubxy(command_key) + pubxy(receipt_key)
rc, _, size = identity(key_image, 64)
assert rc == SHORT_BUFFER and size == 128
fresh = load(KEY_COMMISSION)
import_store(fresh, commissioned, ALL)
assert identity(fresh)[1] == pubxy(command_key) + pubxy(receipt_key)
print('PASS IDENTITY returns the command public key then the receipt public key (128 bytes)')

generates = key_image.lease_test_receipt_generates()
assert create(key_image) == ACCESS_CONFLICT
assert export(key_image) == commissioned and key_image.lease_test_receipt_generates() == generates
print('PASS second CREATE is refused and changes nothing')

# A later step that fails leaves what exists; a repeated CREATE is refused.
partial = load(KEY_COMMISSION)  # default random 0xa5..: never a canonical salt
partial.lease_test_queue_generated_key(73)
partial.lease_test_queue_generated_key(72)
assert create(partial) == SECURITY
after_failure = export(partial)
assert present(partial) == (0, 1, 0, 0)
assert identity(partial)[0] == ITEM_NOT_FOUND
assert create(partial) == ACCESS_CONFLICT and export(partial) == after_failure
print('PASS failure after the receipt key keeps it, and CREATE is not repeatable')

# A receipt key whose x or y has a leading zero byte would be misread by
# CMD_GET_PUBKEY; commissioning regenerates instead (scalars 379, 444).
regenerated = load(KEY_COMMISSION)
regenerated.lease_test_set_random_byte(0x05)
for scalar in (379, 444, 73, 72):
    regenerated.lease_test_queue_generated_key(scalar)
assert create(regenerated) == 0 and regenerated.lease_test_receipt_generates() == 4
assert identity(regenerated)[1] == pubxy(command_key) + pubxy(receipt_key)
print('PASS receipt key with a short public coordinate is regenerated before storage')

# State-commission: requires the command key, creates the lease state.
state_image = load(STATE_COMMISSION)
import_store(state_image, commissioned, ALL)
assert identity(state_image)[1] == pubxy(command_key) + pubxy(receipt_key)
assert create(state_image) == 0
full = export(state_image)
assert present(state_image) == (1, 1, 1, 1)
assert create(state_image) == ACCESS_CONFLICT and export(state_image) == full
missing_command = load(STATE_COMMISSION)
import_store(missing_command, commissioned, RECEIPT | SALT)
assert create(missing_command) == ITEM_NOT_FOUND and present(missing_command) == (0, 1, 1, 0)
missing_receipt = load(STATE_COMMISSION)
import_store(missing_receipt, commissioned, COMMAND)
assert identity(missing_receipt)[0] == ITEM_NOT_FOUND
print('PASS state-commission creates the lease state once and still requires the command key')

# Key-commission CREATE refuses when any one object already exists.
for mask in (COMMAND, RECEIPT, SALT, STATE):
    image = load(KEY_COMMISSION)
    image.lease_test_set_random_byte(0x05)
    import_store(image, full, mask)
    before = export(image)
    assert create(image) == ACCESS_CONFLICT, mask
    assert export(image) == before, mask
    assert (image.lease_test_receipt_generates(), image.lease_test_receipt_creates()) == (0, 0), mask
print('PASS key-commission CREATE refused when the command key, receipt key, salt or state exists')

# Production on the commissioned storage loads the receipt key and the salt.
production = load(PRODUCTION)
import_store(production, full, ALL)
out = C.create_string_buffer(64)
p = (Param * 4)()
p[0].memref = Mem(C.addressof(out), 64)
assert production.TA_InvokeCommandEntryPoint(None, CMD_GET_PUBKEY, MEMREF_OUTPUT, p) == 0
assert p[0].memref.size == 64 and out.raw == identity(state_image)[1][64:] == pubxy(receipt_key)
salt = C.create_string_buffer(32)
epoch = C.c_uint64()
assert production.salt_load(salt, C.byref(epoch)) == 0 and salt.raw == SALT_VALUE and epoch.value == 1
handle = C.c_void_p()
assert production.prc_key_open(C.byref(handle)) == 0, 'production command-key pin must accept the key'

request = bytearray(168)
request[0] = 1  # registration
for offset, value in ((8, 11), (40, 12), (72, 13), (136, 14)):
    request[offset + 31] = value
request[104:136] = b'\x42' * 32
inp = C.create_string_buffer(bytes(request), 168)
response = C.create_string_buffer(330)
p = (Param * 4)()
p[0].memref = Mem(C.addressof(inp), 168)
p[1].memref = Mem(C.addressof(response), 330)
assert production.TA_InvokeCommandEntryPoint(None, CMD_CELL_COMMITMENT_STATEMENT,
                                             MEMREF_INPUT | (MEMREF_OUTPUT << 4), p) == 0
statement, body = response.raw[:266], response.raw[26:266]
assert statement[:22] == b'MFG_CELL_COMMITMENT_V2' and body[0] == 1
expected_commitment = C.create_string_buffer(32)
assert production.mfg_poseidon2_bn254_hash2(bytes(request[72:104]), SALT_VALUE, expected_commitment) == 0
assert body[104:136] == expected_commitment.raw
assert int.from_bytes(body[136:144], 'big') == 1
assert body[176:208] == hashlib.sha256(pubxy(receipt_key)).digest()
verify(pubxy(receipt_key), hashlib.sha256(statement).digest(), response.raw[266:330])
print('PASS production loads the commissioned receipt key and salt (GET_PUBKEY, cell commitment statement)')

# Production GET_PUBKEY pads a short coordinate (a receipt key stored by an
# earlier release may have one; OP-TEE returns coordinates in minimal length).
old_record = pubxy(receipt_key) + receipt_key.private_numbers().private_value.to_bytes(32, 'big')
assert full.count(old_record) == 1
for scalar in (379, 444):
    short = ec.derive_private_key(scalar, ec.SECP256R1())
    record = pubxy(short) + short.private_numbers().private_value.to_bytes(32, 'big')
    assert 0 in (record[0], record[32]), scalar  # x or y has a leading zero byte
    image = load(PRODUCTION)
    import_store(image, full.replace(old_record, record), ALL)
    out = C.create_string_buffer(64)
    p = (Param * 4)()
    p[0].memref = Mem(C.addressof(out), 64)
    assert image.TA_InvokeCommandEntryPoint(None, CMD_GET_PUBKEY, MEMREF_OUTPUT, p) == 0
    assert p[0].memref.size == 64 and out.raw == pubxy(short), scalar
print('PASS production GET_PUBKEY left-pads a receipt-key coordinate with a leading zero byte')

fingerprint = bytes.fromhex(json.loads((POLICY / 'policy.json').read_text())['policy_fingerprint_sha256'])
customer = ec.derive_private_key(74, ec.SECP256R1())
agreement = lease.encode_agreement(job_id=b'C' * 32, customer_xy=pubxy(customer),
                                   policy_fingerprint=fingerprint, scope_mask=3)
signed = agreement + lease.sign(agreement, customer)
inp = C.create_string_buffer(signed, len(signed))
receipt0 = C.create_string_buffer(334)
p = (Param * 4)()
p[0].memref = Mem(C.addressof(inp), len(signed))
p[1].memref = Mem(C.addressof(receipt0), 334)
assert production.TA_InvokeCommandEntryPoint(None, CMD_LEASE_BEGIN, MEMREF_INPUT | (MEMREF_OUTPUT << 4), p) == 0
verify(pubxy(receipt_key), hashlib.sha256(receipt0.raw[:206]).digest(), receipt0.raw[206:270])
print('PASS production opens a lease and signs Receipt0 with the commissioned receipt key')

before = export(production)
for command in (CMD_IDENTITY, CMD_CREATE):
    assert production.TA_InvokeCommandEntryPoint(None, command, 0, (Param * 4)()) == NOT_SUPPORTED
assert export(production) == before
print('PASS production refuses the commissioning commands')
shutil.rmtree(scratch)
