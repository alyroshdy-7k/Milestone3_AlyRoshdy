# server.py - Legacy Bank mainframe (Milestones 3 and 4).
# Milestone 3:
#   1. Signed ephemeral DH handshake: signs its DH public key with its RSA key (proves its identity)
#   2. Derives a fresh AES-256 session key per connection (Perfect Forward Secrecy)
#   3. Decrypts each transaction with AES-256-GCM (tampering is detected by the tag)
#   4. Verifies the client's RSA signature on every transaction using the truststore
# Milestone 4 (NIS2 audit):
#   4.1 Runs the crypto policy check at start-up and refuses to start if anything is outdated
#   4.2 Rotates the session key every ROTATE_EVERY transactions and refuses to use an expired key
#   4.3 Writes every transaction to a hash-chained, signed log (logs/transactions.log)
# Run: python server.py   (after pki_setup.py; stop with Ctrl+C)

import json
import socket
import sys

import aes_gcm
import crypto_policy
import dh
import rsa_sign
import txlog
from net import recv_msg, send_msg

HOST, PORT = "127.0.0.1", 5000
AAD = b"LegacyBank-M3"                                       # extra data authenticated by GCM
ROTATE_EVERY = 3                                             # max transactions per session key (4.2)

SERVER_D, SERVER_N = rsa_sign.load_private("pki/server_key.pem")
CLIENT_E, CLIENT_N = rsa_sign.load_public("pki/truststore/client_pub.pem")
with open("pki/server_cert.pem") as f:
    SERVER_CERT = f.read()


def fingerprint(key):
    return dh.hashlib.sha256(key).hexdigest()[:16]


def key_exchange(conn, client_nonce):
    b, B = dh.generate_keypair()                             # new DH key pair for THIS key only
    signature = rsa_sign.sign(client_nonce + dh.to_bytes(B), SERVER_D, SERVER_N)
    send_msg(conn, {"cert": SERVER_CERT, "dh_pub": hex(B), "sig": hex(signature)})
    A = int(recv_msg(conn)["dh_pub"], 16)                    # client's DH public key
    return dh.session_key(dh.shared_secret(b, A))


def handshake(conn):
    hello = recv_msg(conn)                                   # client's random nonce (stops replays)
    key = key_exchange(conn, bytes.fromhex(hello["nonce"]))
    print("[>] Sent certificate + DH public key, signed with the server's RSA key")
    print(f"[*] Session key derived (fingerprint {fingerprint(key)})")
    return key


def rotate(conn, old_key, msg, number):
    new_key = key_exchange(conn, bytes.fromhex(msg["nonce"]))   # same signed DH exchange, new secrets
    send_msg(conn, {"status": "rekeyed"})
    print(f"[↻] KEY ROTATION #{number}: {fingerprint(old_key)} -> {fingerprint(new_key)}  (old key destroyed)\n")
    return new_key


def handle_transaction(conn, key, msg):
    """Returns (transaction text, status) - both are written to the integrity log."""
    try:
        payload = aes_gcm.decrypt(key, bytes.fromhex(msg["nonce"]), bytes.fromhex(msg["ct"]),
                                  bytes.fromhex(msg["tag"]), AAD)
    except ValueError:
        print("[!] AES-GCM tag mismatch: ciphertext was TAMPERED with -> REJECTED")
        return "<unreadable>", "REJECTED: integrity check failed"

    data = json.loads(payload)
    tx, signature = data["tx"], int(data["sig"], 16)
    if not rsa_sign.verify(tx.encode(), signature, CLIENT_E, CLIENT_N):
        print(f"[!] Signature INVALID for '{tx}': unknown signatory -> REJECTED")
        return tx, "REJECTED: invalid signature"

    print(f"[✓] Signature valid (client in truststore)")
    print(f"[✓] Transaction accepted: {tx}")
    return tx, "ACK: transaction accepted"


def main():
    print("=" * 64)
    print(" LEGACY BANK MAINFRAME - MILESTONE 4 SERVER")
    print("=" * 64)
    if not crypto_policy.audit(".", quiet=True):             # 4.1: refuse to run with weak crypto
        print("[!] Crypto policy check FAILED - run python crypto_policy.py for details. Server not started.")
        sys.exit(1)
    print("[*] Crypto policy: COMPLIANT (no DES, MD5, SHA-1, RC4 or ECB)")
    print("[*] Key exchange : Ephemeral Diffie-Hellman (2048-bit, RFC 3526), RSA-signed")
    print("[*] Encryption   : AES-256-GCM")
    print("[*] Signatures   : RSA-2048 + SHA-256")
    print(f"[*] Key rotation : every {ROTATE_EVERY} transactions")
    print(f"[*] Integrity log: {txlog.LOG_FILE} (hash-chained, signed)")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind((HOST, PORT))
        srv.listen()
        print(f"[*] Listening on {HOST}:{PORT} ...\n")
        while True:
            conn, addr = srv.accept()
            with conn:
                print(f"[+] Connection from {addr[0]}:{addr[1]}")
                try:
                    key = handshake(conn)
                    used, rotations = 0, 0
                    while True:                              # transactions in this session
                        msg = recv_msg(conn)
                        if msg.get("type") == "rekey":       # 4.2: client asks for a fresh key
                            rotations += 1
                            key, used = rotate(conn, key, msg, rotations), 0
                            continue
                        print(f"[<] Received encrypted transaction ({len(msg['ct']) // 2} bytes, "
                              f"tag {msg['tag'][:16]}...)")
                        if used >= ROTATE_EVERY:             # 4.2: never keep using an expired key
                            tx, status = "<unreadable>", "REJECTED: session key expired, rotate first"
                            print(f"[!] {status}")
                        else:
                            tx, status = handle_transaction(conn, key, msg)
                            used += 1
                        entry = txlog.append(tx, status.split(":")[0], SERVER_D, SERVER_N)   # 4.3
                        print(f"[#] Logged entry #{entry['seq']} (hash {entry['hash'][:16]}...)\n")
                        send_msg(conn, {"status": status})
                except (ConnectionError, ValueError, KeyError) as err:
                    print(f"[-] Session ended ({err})\n")


if __name__ == "__main__":
    main()
