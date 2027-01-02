#!/usr/bin/env python3
"""Writes tests/vectors/openssl/rsa_eme.txt: encoded messages made by OpenSSL (through the cryptography module).

Each message is encrypted by OpenSSL and decrypted again with the plain RSA operation, which gives the encoded
message OpenSSL built. The random part (OAEP's seed, PKCS#1 v1.5's padding string) is read back out of it, so that a
test can make the same encoding with it."""
import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HASHES = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha512": hashes.SHA512}


def mgf1(name, seed, length):
    out, counter = b"", 0
    while len(out) < length:
        out += hashlib.new(name, seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


print("# kind hash label message random encoded-message (hex, - if empty); made by scripts/generate_rsa_eme_vectors.py")
for bits in (2048, 3072):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    d, n, k = key.private_numbers().d, key.public_key().public_numbers().n, bits // 8

    def raw(ciphertext):
        return pow(int.from_bytes(ciphertext, "big"), d, n).to_bytes(k, "big")

    for name, algorithm in HASHES.items():
        h = hashlib.new(name).digest_size
        for length in (0, 1, 32, k - 2 * h - 2):
            if length < 0:
                continue
            for label in (b"", b"label"):
                message = bytes((i * 7 + 3) & 255 for i in range(length))
                em = raw(key.public_key().encrypt(message, padding.OAEP(padding.MGF1(algorithm()), algorithm(), label or None)))
                masked_seed, masked_db = em[1:1 + h], em[1 + h:]
                seed = xor(masked_seed, mgf1(name, masked_db, h))
                print("oaep", name, label.hex() or "-", message.hex() or "-", seed.hex(), em.hex())
    for length in (0, 1, 32, k - 11):
        message = bytes((i * 7 + 3) & 255 for i in range(length))
        em = raw(key.public_key().encrypt(message, padding.PKCS1v15()))
        print("pkcs1", "-", "-", message.hex() or "-", em[2:k - length - 1].hex(), em.hex())
