# client.py - Legacy Bank mobile app (Milestones 3 and 4).
#   1. Verifies the server's certificate with the pre-trusted CA root certificate (PKI library)
#   2. Verifies the server's RSA signature on its DH public key -> blocks MITM key substitution
#   3. Ephemeral DH -> fresh AES-256 session key for this session
#   4. Signs every transaction with the client's RSA key, then encrypts it with AES-256-GCM
#   M4: rotates the session key every ROTATE_EVERY transactions with a new signed DH exchange (Task 4.2)
# Run: python client.py              (normal)
#      python client.py --imposter   (signs with a key NOT in the server's truststore)
#      python client.py --port 5001  (connect through mitm_demo.py)

import datetime
import json
import secrets
import socket
import sys

from cryptography import x509                               # PKI library: certificate checks only
from cryptography.hazmat.primitives.asymmetric import rsa

import aes_gcm
import dh
import rsa_sign
from net import recv_msg, send_msg

HOST = "127.0.0.1"
PORT = int(sys.argv[sys.argv.index("--port") + 1]) if "--port" in sys.argv else 5000
AAD = b"LegacyBank-M3"
SERVER_NAME = "Legacy Bank Mainframe"
ROTATE_EVERY = 3                                             # must match the server (4.2)

with open("pki/ca_cert.pem", "rb") as f:
    CA_CERT = x509.load_pem_x509_certificate(f.read())     # the pre-trusted root certificate

if "--imposter" in sys.argv:                                 # attacker's own key, unknown to the server
    nums = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_numbers()
    CLIENT_D, CLIENT_N = nums.d, nums.public_numbers.n
else:
    CLIENT_D, CLIENT_N = rsa_sign.load_private("pki/client_key.pem")


def verify_server(reply, client_nonce, quiet=False):
    # Step 1: is the certificate genuinely issued by our CA, valid now, and for the right server?
    cert = x509.load_pem_x509_certificate(reply["cert"].encode())
    cert.verify_directly_issued_by(CA_CERT)                  # raises an error if the CA did not sign it
    now = datetime.datetime.now(datetime.timezone.utc)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise ValueError("certificate expired")
    cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
    if cn != SERVER_NAME:
        raise ValueError(f"certificate is for '{cn}', not '{SERVER_NAME}'")
    if not quiet:
        print(f"[✓] Certificate valid: '{cn}', issued by Legacy Bank Root CA")

    # Step 2: did that server sign THIS DH public key (and our nonce)?
    nums = cert.public_key().public_numbers()
    B = int(reply["dh_pub"], 16)
    if not rsa_sign.verify(client_nonce + dh.to_bytes(B), int(reply["sig"], 16), nums.e, nums.n):
        raise ValueError("DH public key signature INVALID - possible man-in-the-middle")
    if not quiet:
        print("[✓] Server's signature on its DH public key is valid")
    return B


def handshake(sock):
    client_nonce = secrets.token_bytes(16)
    send_msg(sock, {"nonce": client_nonce.hex()})
    B = verify_server(recv_msg(sock), client_nonce)

    a, A = dh.generate_keypair()                             # new DH key pair for THIS session only
    send_msg(sock, {"dh_pub": hex(A)})
    key = dh.session_key(dh.shared_secret(a, B))
    print(f"[*] Session key derived (fingerprint {dh.hashlib.sha256(key).hexdigest()[:16]})")
    return key


def fingerprint(key):
    return dh.hashlib.sha256(key).hexdigest()[:16]


def rotate_key(sock, old_key, number):
    """4.2: run a fresh signed DH exchange inside the session and switch to the new key."""
    nonce = secrets.token_bytes(16)
    send_msg(sock, {"type": "rekey", "nonce": nonce.hex()})
    B = verify_server(recv_msg(sock), nonce, quiet=True)    # same certificate + signature checks
    a, A = dh.generate_keypair()                             # brand-new DH secret
    send_msg(sock, {"dh_pub": hex(A)})
    new_key = dh.session_key(dh.shared_secret(a, B))
    recv_msg(sock)                                           # server confirms the switch
    print(f"\n[↻] KEY ROTATION #{number}: {fingerprint(old_key)} -> {fingerprint(new_key)}  "
          f"(server re-verified, old key destroyed)")
    return new_key


def send_transaction(sock, key, tx):
    signature = rsa_sign.sign(tx.encode(), CLIENT_D, CLIENT_N)   # signatory proof
    payload = json.dumps({"tx": tx, "sig": hex(signature)}).encode()
    nonce = secrets.token_bytes(12)                              # unique for every message
    ciphertext, tag = aes_gcm.encrypt(key, nonce, payload, AAD)

    print(f"[*] Transaction : {tx}")
    print(f"[*] Signed with client RSA key (sig {hex(signature)[2:18]}...)")
    print(f"[*] AES-256-GCM : nonce {nonce.hex()}, {len(ciphertext)} bytes, tag {tag.hex()}")
    send_msg(sock, {"nonce": nonce.hex(), "ct": ciphertext.hex(), "tag": tag.hex()})
    print(f"[<] Server reply: {recv_msg(sock)['status']}")


def main():
    print("=" * 64)
    print(" LEGACY BANK MOBILE APP - MILESTONE 4 CLIENT" + ("  [IMPOSTER KEY]" if "--imposter" in sys.argv else ""))
    print("=" * 64)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((HOST, PORT))
        try:
            key = handshake(sock)
        except Exception as err:                             # any failed check = do not continue
            print(f"[!] HANDSHAKE ABORTED: {err}")
            return
        print(f"[*] Key rotation every {ROTATE_EVERY} transactions. Type 'exit' to quit")
        sent, rotations = 0, 0
        while True:
            account = input("\n[?] Account number : ").strip()
            if account.lower() == "exit":
                break
            amount = input("[?] Amount (EGP)   : ").strip()
            send_transaction(sock, key, f"{account} | {amount}")
            sent += 1
            if sent % ROTATE_EVERY == 0:                     # 4.2: rotate before the key expires
                rotations += 1
                key = rotate_key(sock, key, rotations)


if __name__ == "__main__":
    main()
