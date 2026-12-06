# rsa_sign.py - RSA digital signatures, written from scratch (same maths as Appendix B).
# Sign:   s = H(m)^d mod n     (private key)
# Verify: H(m) == s^e mod n    (public key)
# The RSA key pairs themselves are created and stored by the PKI library (pki_setup.py).

import hashlib

from cryptography.hazmat.primitives import serialization   # PKI library: only used to read key files


def digest(message):
    # SHA-256 hash of the message, as a number
    return int.from_bytes(hashlib.sha256(message).digest(), "big")


def sign(message, d, n):
    return pow(digest(message), d, n)               # s = H(m)^d mod n


def verify(message, signature, e, n):
    return pow(signature, e, n) == digest(message)  # H(m) == s^e mod n ?


# ===== Reading the numbers (n, e, d) out of the PKI key files =====

def load_private(path):
    with open(path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    nums = key.private_numbers()
    return nums.d, nums.public_numbers.n            # (d, n)


def load_public(path):
    with open(path, "rb") as f:
        key = serialization.load_pem_public_key(f.read())
    nums = key.public_numbers()
    return nums.e, nums.n                           # (e, n)
