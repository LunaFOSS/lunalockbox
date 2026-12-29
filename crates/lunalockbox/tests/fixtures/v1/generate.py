"""Regenerate the public v1 snapshots using libargon2, libsodium and cryptography.

Run python3 crates/lunalockbox/tests/fixtures/v1/generate.py from the project root. The Rust test
reads the checked-in files directly. All keys, nonces and inputs here are fixed
test values. Never use this script to store private data.
"""

import ctypes as c
from ctypes.util import find_library
from hashlib import sha256
from pathlib import Path
from struct import pack

from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand


argon2 = c.CDLL(find_library("argon2"))
argon2.argon2id_hash_raw.argtypes = [
    c.c_uint32, c.c_uint32, c.c_uint32, c.c_void_p, c.c_size_t,
    c.c_void_p, c.c_size_t, c.c_void_p, c.c_size_t,
]
sodium = c.CDLL(find_library("sodium"))
if sodium.sodium_init() < 0:
    raise RuntimeError("sodium_init failed")
encrypt = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt
encrypt.argtypes = [
    c.c_void_p, c.c_void_p, c.c_void_p, c.c_ulonglong, c.c_void_p,
    c.c_ulonglong, c.c_void_p, c.c_void_p, c.c_void_p,
]

password = b"public v1 test vector"
salt = bytes(range(128, 144))
master = bytes(range(144, 176))
file_id = bytes(range(48, 80))
CHACHA, AES, CASCADE = 1, 2, 3


def expand(root, info):
    return HKDFExpand(algorithm=SHA256(), length=32, info=info).derive(root)


def xchacha(key, nonce, aad, plaintext):
    output = c.create_string_buffer(len(plaintext) + 16)
    if encrypt(output, None, plaintext, len(plaintext), aad, len(aad), None, nonce, key):
        raise RuntimeError("libsodium encryption failed")
    return output.raw


def text(value):
    data = value.encode("utf-8")
    return pack("<H", len(data)) + data


wrap = c.create_string_buffer(32)
if argon2.argon2id_hash_raw(3, 65536, 4, password, len(password), salt, len(salt), wrap, 32):
    raise RuntimeError("argon2id_hash_raw failed")


def generate(suite, label):
    suite_id = bytes([suite])
    identity = b"LLBOX\0\x01" + suite_id + salt
    objects = {}

    def record(purpose, index, aad, data):
        start = 80 + 24 * index
        nonce = bytes(range(start, start + 24))
        root = wrap.raw if purpose == b"wrap" else master
        info = b"LunaLockbox/v1/" + suite_id + b"/" + purpose + b"/"
        if suite in (AES, CASCADE):
            layer = expand(root, info + b"aes")
            key = expand(layer, b"LunaLockbox/v1/aes-record/" + nonce[:12])
            data = AESGCMSIV(key).encrypt(nonce[12:], data, aad)
        if suite in (CHACHA, CASCADE):
            data = xchacha(expand(root, info + b"xchacha"), nonce, aad, data)
        return data + nonce

    prefix = identity + record(b"wrap", 0, identity, master)

    def snapshot(directory, generation, manifest):
        number = pack("<Q", generation)
        head = prefix + record(b"head", generation, prefix, number + manifest)
        digest = sha256(head).digest()
        checkpoint = number + digest
        target = Path(__file__).resolve().parent / (label + directory)
        target.mkdir(exist_ok=True)
        for name, data in objects.items():
            (target / name).write_bytes(data)
        (target / "head.llb").write_bytes(head)
        print(target.name, checkpoint.hex())
        return digest

    def page(kind, index, plaintext):
        sealed = record(b"page", index, identity + bytes([kind]), plaintext)
        digest = sha256(sealed).digest()
        objects[digest.hex()] = sealed
        return digest + pack("<I", len(sealed))

    parent = snapshot("empty", 1, pack("<II", 0, 0))
    body = b"LunaLockbox v1\n\x00\xff"
    size = pack("<Q", len(body))
    chunk = pack("<Q", 0)
    name = sha256(file_id + chunk).hexdigest()
    objects[name] = record(b"content", 5, identity + file_id + size + chunk, body)
    entry = file_id + size + pack("<BqI", 1, -1, 500_000_000) + text("notes/été.txt")
    dictionary = page(0, 3, text("favorite") + text("place:Ísland"))
    files = page(1, 4, entry + pack("<HBB", 2, 0, 0))
    snapshot("tagged", 2, parent + pack("<II", 2, 1) + dictionary + files)


if __name__ == "__main__":
    generate(CHACHA, "")
    generate(AES, "aes-")
    generate(CASCADE, "cascade-")
