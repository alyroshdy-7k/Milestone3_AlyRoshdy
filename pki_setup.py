# pki_setup.py - Creates the bank's PKI with the PKI library (run once before the server/client):
#   1. A Certificate Authority (CA) with a self-signed root certificate   -> trusted by the client
#   2. The server's RSA key + a certificate signed by the CA               -> proves the server's identity
#   3. The client's RSA key, with its public key in the server's truststore -> proves the signatory
# Run: python pki_setup.py

import datetime
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

PKI_DIR = "pki"
DAYS_VALID = 365


def new_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def name(common_name):
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Legacy Bank"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])


def make_cert(subject, subject_key, issuer, issuer_key, is_ca):
    now = datetime.datetime.now(datetime.timezone.utc)
    return (x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(subject_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=DAYS_VALID))
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
            .sign(issuer_key, hashes.SHA256()))           # the issuer (CA) signs the certificate


def save_key(key, path):
    with open(path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))


def save_pem(data, path):
    with open(path, "wb") as f:
        f.write(data)


def main():
    os.makedirs(os.path.join(PKI_DIR, "truststore"), exist_ok=True)

    # 1. Certificate Authority: self-signed root certificate
    ca_key = new_key()
    ca_name = name("Legacy Bank Root CA")
    ca_cert = make_cert(ca_name, ca_key, ca_name, ca_key, is_ca=True)
    save_key(ca_key, f"{PKI_DIR}/ca_key.pem")
    save_pem(ca_cert.public_bytes(serialization.Encoding.PEM), f"{PKI_DIR}/ca_cert.pem")
    print("[+] CA root certificate        : pki/ca_cert.pem   (pre-trusted by the client)")

    # 2. Server: key pair + certificate signed by the CA
    server_key = new_key()
    server_cert = make_cert(name("Legacy Bank Mainframe"), server_key, ca_name, ca_key, is_ca=False)
    save_key(server_key, f"{PKI_DIR}/server_key.pem")
    save_pem(server_cert.public_bytes(serialization.Encoding.PEM), f"{PKI_DIR}/server_cert.pem")
    print("[+] Server certificate (by CA) : pki/server_cert.pem")

    # 3. Client (transaction signatory): key pair, public key goes in the server's truststore
    client_key = new_key()
    save_key(client_key, f"{PKI_DIR}/client_key.pem")
    save_pem(client_key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo),
             f"{PKI_DIR}/truststore/client_pub.pem")
    print("[+] Client public key          : pki/truststore/client_pub.pem   (trusted by the server)")
    print("\nPKI ready. Start the server, then the client.")


if __name__ == "__main__":
    main()
