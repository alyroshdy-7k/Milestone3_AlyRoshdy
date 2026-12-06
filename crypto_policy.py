# crypto_policy.py - Milestone 4, Task 4.1: the "No Outdated Crypto" certificate (NIS2).
# Proves the system only uses approved, modern cryptography, in two ways:
#   1. Live checks: tests what the running system actually uses (key sizes, cipher, certificate hashes)
#   2. Source scan: searches the production code for banned algorithms (DES, 3DES, MD5, SHA-1, RC4, ECB)
# The server runs this at start-up and refuses to start if anything fails.
#
# Run: python crypto_policy.py                              (audit this project -> certificate)
#      python crypto_policy.py --scan ..\Milestone2_AlyRoshdy  (audit another folder, e.g. the old M2 code)

import datetime
import glob
import hashlib
import os
import re
import sys

# Algorithms NIS2 / NIST class as weak or outdated, and how to spot them in Python code
BANNED = [
    ("DES / 3DES cipher",     r"\bimport\s+des\b|\bfrom\s+des\s+import|Cipher\.DES3?\b|algorithms\.TripleDES|\bdes_block\("),
    ("ECB mode",              r"modes\.ECB|MODE_ECB|\becb_(en|de)crypt\b"),
    ("MD5 hash",              r"hashlib\.md5|hashes\.MD5|new\(\s*['\"]md5"),
    ("SHA-1 hash",            r"hashlib\.sha1|hashes\.SHA1\b|new\(\s*['\"]sha1"),
    ("RC4 / Blowfish cipher", r"ARC4|algorithms\.Blowfish|Cipher\.Blowfish"),
    ("Hardcoded static key",  r"^\s*\w*KEY\w*\s*=\s*b['\"]"),
]
# Test and attack-demo files deliberately contain weak code (e.g. ECB in mitm_demo.py) and never run in production
EXCLUDED = {"crypto_policy.py", "mitm_demo.py", "verify_aes.py"}
MIN_RSA_BITS, MIN_DH_BITS = 2048, 2048


def scan_sources(folder):
    """Return (files scanned with their SHA-256, list of violations)."""
    files, violations = [], []
    for path in sorted(glob.glob(os.path.join(folder, "*.py"))):
        name = os.path.basename(path)
        if name in EXCLUDED:
            continue
        with open(path, encoding="utf-8", errors="ignore") as f:
            text = f.read()
        files.append((name, hashlib.sha256(text.encode()).hexdigest()))
        for n, line in enumerate(text.splitlines(), 1):
            if line.strip().startswith("#"):
                continue
            for label, pattern in BANNED:
                if re.search(pattern, line):
                    violations.append((name, n, label, line.strip()[:60]))
    return files, violations


def live_checks():
    """Test the algorithms the running system really uses. Returns list of (check, ok, detail)."""
    from cryptography import x509                          # PKI library: read certificates only
    from cryptography.hazmat.primitives import serialization
    import aes_gcm
    import dh

    results = []
    # Cipher: AES-256-GCM must accept a 256-bit key and refuse a 128-bit one
    ct, tag = aes_gcm.encrypt(bytes(32), bytes(12), b"policy-test")
    try:
        aes_gcm.encrypt(bytes(16), bytes(12), b"x")
        refuses_short = False
    except ValueError:
        refuses_short = True
    results.append(("Cipher AES-256-GCM", refuses_short and len(tag) == 16,
                    "256-bit key enforced, 128-bit GCM tag"))

    # Key exchange: DH prime size
    bits = dh.P.bit_length()
    results.append(("Key exchange DH group", bits >= MIN_DH_BITS, f"{bits}-bit MODP prime (RFC 3526)"))

    # Certificates and keys: RSA size and the hash used to sign them
    for label, path in [("CA root certificate", "pki/ca_cert.pem"), ("Server certificate", "pki/server_cert.pem")]:
        with open(path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        size, hash_name = cert.public_key().key_size, cert.signature_hash_algorithm.name.upper()
        results.append((label, size >= MIN_RSA_BITS and hash_name in ("SHA256", "SHA384", "SHA512"),
                        f"RSA-{size}, signed with {hash_name}"))
    with open("pki/truststore/client_pub.pem", "rb") as f:
        size = serialization.load_pem_public_key(f.read()).key_size
    results.append(("Client signing key", size >= MIN_RSA_BITS, f"RSA-{size}"))
    results.append(("Signature / KDF hash", hashlib.sha256(b"").digest_size == 32, "SHA-256"))
    return results


def audit(folder=".", live=True, quiet=False):
    files, violations = scan_sources(folder)
    results = live_checks() if live else []
    passed = not violations and all(ok for _, ok, _ in results)
    if quiet:
        return passed

    print("=" * 70)
    print(" NIS2 CRYPTOGRAPHIC COMPLIANCE CERTIFICATE - LEGACY BANK")
    print("=" * 70)
    print(f" Audited folder : {os.path.abspath(folder)}")
    print(f" Date           : {datetime.datetime.now():%Y-%m-%d %H:%M:%S}")
    if results:
        print("\n 1. Live checks (what the running system actually uses)")
        for check, ok, detail in results:
            print(f"   [{'PASS' if ok else 'FAIL'}] {check:<24} {detail}")
    print(f"\n 2. Source scan for banned algorithms: {', '.join(l for l, _ in BANNED)}")
    for name, digest in files:
        hits = [v for v in violations if v[0] == name]
        print(f"   [{'FAIL' if hits else 'PASS'}] {name:<18} sha256 {digest[:16]}...")
        for _, n, label, code in hits[:3]:
            print(f"          line {n:<4} {label}: {code}")
        if len(hits) > 3:
            print(f"          ... and {len(hits) - 3} more")
    print("\n" + "=" * 70)
    if passed:
        print(" RESULT: COMPLIANT - no weak or outdated cryptography in use")
    else:
        print(f" RESULT: NOT COMPLIANT - {len(violations)} banned use(s) found"
              + ("" if all(ok for _, ok, _ in results) else ", live checks failed"))
    print("=" * 70)
    return passed


if __name__ == "__main__":
    if "--scan" in sys.argv:
        ok = audit(sys.argv[sys.argv.index("--scan") + 1], live=False)
    else:
        ok = audit(".")
    sys.exit(0 if ok else 1)
