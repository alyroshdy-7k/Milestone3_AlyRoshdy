# mitm_demo.py - the four attacks on the Milestone 2 design, and how Milestone 3 stops each one.
#
#   python mitm_demo.py ecb        Attack 1: ECB leaks patterns         -> AES-256-GCM hides them (offline)
#   python mitm_demo.py tamper     Attack 1b: ciphertext modified       -> GCM tag rejects it (proxy)
#   python mitm_demo.py pfs        Attack 2: stolen key reads old data  -> ephemeral DH protects it (offline)
#   python mitm_demo.py mitm       Attack 3: MITM swaps the DH key      -> server signature exposes it (proxy)
#   python mitm_demo.py imposter   Attack 4: forged transaction         -> client signature rejects it (needs server)
#
# Proxy modes (tamper, mitm): start server.py, then this, then: python client.py --port 5001
# imposter: start server.py, then this.

import json
import secrets
import socket
import sys

import aes_gcm
import dh
import rsa_sign
from net import recv_msg, send_msg

LISTEN_PORT, SERVER_PORT = 5001, 5000
AAD = b"LegacyBank-M3"


def banner(title):
    print("=" * 64)
    print(" " + title)
    print("=" * 64)


# ---------------------------------------------------------------- Attack 1: ECB patterns
def attack_ecb():
    banner("ATTACK 1 - ECB MODE LEAKS PATTERNS")
    key = secrets.token_bytes(32)
    tx = b"ACCT:1234567890 " * 2                      # two identical 16-byte blocks
    print(f"Plaintext: {tx.decode()}  (block 1 == block 2)\n")

    round_keys = aes_gcm.expand_key(key)
    blocks = [aes_gcm.aes_encrypt_block(tx[i:i + 16], round_keys) for i in range(0, len(tx), 16)]
    print("[M2 style] ECB - each block encrypted on its own with the same key:")
    for i, b in enumerate(blocks, 1):
        print(f"  block {i}: {b.hex()}")
    print(f"  -> identical blocks: {blocks[0] == blocks[1]}  (attacker sees the repetition without the key)\n")

    print("[M3] AES-256-GCM - same transaction sent twice, fresh nonce each time:")
    c1, _ = aes_gcm.encrypt(key, secrets.token_bytes(12), tx, AAD)
    c2, _ = aes_gcm.encrypt(key, secrets.token_bytes(12), tx, AAD)
    print(f"  send 1: {c1.hex()}")
    print(f"  send 2: {c2.hex()}")
    print(f"  -> any repetition visible: {c1[:16] == c1[16:] or c1 == c2}  (patterns hidden)")


# ---------------------------------------------------------------- Attack 2: no forward secrecy
def attack_pfs():
    banner("ATTACK 2 - STOLEN KEY DECRYPTS RECORDED TRAFFIC")
    tx = b"1234567890 | 5000"

    print("[M2 style] One fixed key used for every session:")
    fixed_key = secrets.token_bytes(32)
    n = secrets.token_bytes(12)
    ct, tag = aes_gcm.encrypt(fixed_key, n, tx)
    print(f"  Attacker records ciphertext: {ct.hex()}")
    print("  ...a year later the attacker steals the fixed key from the server...")
    print(f"  Attacker decrypts: {aes_gcm.decrypt(fixed_key, n, ct, tag).decode()}  -> PAST TRAFFIC EXPOSED\n")

    print("[M3] Ephemeral Diffie-Hellman, new keys every session:")
    a, A = dh.generate_keypair()                       # client's one-time secret
    b, B = dh.generate_keypair()                       # server's one-time secret
    key = dh.session_key(dh.shared_secret(a, B))
    n = secrets.token_bytes(12)
    ct, tag = aes_gcm.encrypt(key, n, tx, AAD)
    print(f"  Attacker records A, B and ciphertext: {ct.hex()}")
    del a, b, key                                      # session ends: secrets are destroyed
    print("  Session ends: a, b and the session key are deleted.")
    print("  ...a year later the attacker steals the server's RSA private key...")

    d, rsa_n = rsa_sign.load_private("pki/server_key.pem")
    guess = dh.session_key(pow(B, d % dh.P, dh.P))     # best attempt using the stolen RSA key
    try:
        aes_gcm.decrypt(guess, n, ct, tag, AAD)
        print("  Decrypted?!")
    except ValueError:
        print("  Attacker tries to rebuild the key with the RSA key -> GCM tag FAILS")
    print("  The RSA key only ever SIGNED. The session key came from a and b, which no longer exist.")
    print("  -> PAST TRAFFIC STAYS SECRET (Perfect Forward Secrecy)")


# ---------------------------------------------------------------- Attack 3: MITM on DH
def mitm_math():
    p, g = 23, 5
    a, b, m = 6, 15, 13                                # Alice, Bob, Mallory's secrets
    A, B, M = pow(g, a, p), pow(g, b, p), pow(g, m, p)
    print("Why the signature is needed - MITM on UNSIGNED DH (p=23, g=5):")
    print(f"  Alice sends A = {A}  -> Mallory intercepts, gives Bob M = {M}")
    print(f"  Bob   sends B = {B} -> Mallory intercepts, gives Alice M = {M}")
    print(f"  Alice's key {pow(M, a, p)} = Mallory's key with Alice {pow(A, m, p)}")
    print(f"  Bob's key   {pow(M, b, p)} = Mallory's key with Bob   {pow(B, m, p)}")
    print("  -> Mallory reads and re-encrypts everything, neither side notices.\n")


def attack_mitm():
    banner("ATTACK 3 - MAN-IN-THE-MIDDLE ON THE KEY EXCHANGE")
    mitm_math()
    print("Now the same attack against the real M3 system:")
    proxy("mitm")


# ---------------------------------------------------------------- Attack 4: forged transactions
def attack_imposter():
    banner("ATTACK 4 - FORGED TRANSACTION FROM AN UNKNOWN SENDER")
    import client                                      # reuse the real client code
    from cryptography.hazmat.primitives.asymmetric import rsa
    nums = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_numbers()
    client.CLIENT_D, client.CLIENT_N = nums.d, nums.public_numbers.n   # attacker's own key
    print("Attacker generated their own RSA key (NOT in the server's truststore)\n")
    with socket.create_connection(("127.0.0.1", SERVER_PORT)) as sock:
        key = client.handshake(sock)
        client.send_transaction(sock, key, "9999999999 | 100000")
    print("\n-> The encryption is fine, but the signature is not from a known customer: REJECTED")


# ---------------------------------------------------------------- proxy for tamper / mitm
def proxy(mode):
    with socket.socket() as lst:
        lst.bind(("127.0.0.1", LISTEN_PORT))
        lst.listen()
        print(f"[MITM] Proxy listening on {LISTEN_PORT}, forwarding to {SERVER_PORT}")
        print("[MITM] Now run: python client.py --port 5001")
        client_sock, _ = lst.accept()
        server = socket.create_connection(("127.0.0.1", SERVER_PORT))
        with client_sock, server:
            send_msg(server, recv_msg(client_sock))            # hello / nonce
            reply = recv_msg(server)                            # cert + signed DH key
            if mode == "mitm":
                _, fake = dh.generate_keypair()
                print(f"[MITM] Replacing server DH key {reply['dh_pub'][:18]}... with mine {hex(fake)[:18]}...")
                reply["dh_pub"] = hex(fake)                     # signature no longer matches
            send_msg(client_sock, reply)
            try:
                send_msg(server, recv_msg(client_sock))         # client's DH key
                while True:
                    msg = recv_msg(client_sock)
                    if mode == "tamper" and "ct" in msg:
                        ct = bytearray(bytes.fromhex(msg["ct"]))
                        ct[0] ^= 0x01                           # flip one bit
                        msg["ct"] = ct.hex()
                        print("[MITM] Flipped 1 bit of the ciphertext")
                    send_msg(server, msg)
                    send_msg(client_sock, recv_msg(server))
            except ConnectionError:
                print("[MITM] Connection closed")


def attack_tamper():
    banner("ATTACK 1b - MODIFYING THE CIPHERTEXT IN TRANSIT")
    proxy("tamper")


MODES = {"ecb": attack_ecb, "tamper": attack_tamper, "pfs": attack_pfs,
         "mitm": attack_mitm, "imposter": attack_imposter}

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode not in MODES:
        print("Usage: python mitm_demo.py [ecb | tamper | pfs | mitm | imposter]")
    else:
        MODES[mode]()
