# dh.py - Ephemeral Diffie-Hellman key exchange, written from scratch.
# Uses the standard 2048-bit prime from RFC 3526 (Group 14) with generator g = 2.

import hashlib
import secrets

P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
G = 2


def generate_keypair():
    # Ephemeral = a brand-new random private key for every session
    private = secrets.randbelow(P - 3) + 2          # secret number a (or b), 2 <= a <= P-2
    public = pow(G, private, P)                     # public value A = g^a mod p
    return private, public


def shared_secret(private, other_public):
    # Reject invalid public values (1, p-1 or out of range) that would force a weak secret
    if not 1 < other_public < P - 1:
        raise ValueError("Invalid DH public value")
    return pow(other_public, private, P)             # s = B^a mod p = A^b mod p


def session_key(secret):
    # Turn the shared secret into a 256-bit AES key with SHA-256
    return hashlib.sha256(secret.to_bytes(256, "big")).digest()


def to_bytes(value):
    return value.to_bytes(256, "big")               # 2048-bit number -> 256 bytes (for signing/sending)
