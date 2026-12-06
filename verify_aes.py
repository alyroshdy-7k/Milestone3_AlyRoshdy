# verify_aes.py - Checks the from-scratch AES-256 and AES-256-GCM against official test vectors.
# Run: python verify_aes.py

from aes_gcm import aes_encrypt_block, decrypt, encrypt, expand_key

h = bytes.fromhex
ok = True

# FIPS-197 Appendix C.3: AES-256 single block
key = h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
ct = aes_encrypt_block(h("00112233445566778899aabbccddeeff"), expand_key(key))
passed = ct.hex() == "8ea2b7ca516745bfeafc49904b496089"
ok &= passed
print(f"AES-256 block (FIPS-197 C.3)     -> {ct.hex()}  {'PASS' if passed else 'FAIL'}")

# GCM specification (McGrew & Viega) test cases 13, 14 and 16 for AES-256
VECTORS = [
    ("13", "00" * 32, "00" * 12, "", "", "", "530f8afbc74536b9a963b4f1c4cb738b"),
    ("14", "00" * 32, "00" * 12, "00" * 16, "", "cea7403d4d606b6e074ec5d3baf39d18",
     "d0d1c8a799996bf0265b98b5d48ab919"),
    ("16", "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
     "cafebabefacedbaddecaf888",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
     "feedfacedeadbeeffeedfacedeadbeefabaddad2",
     "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
     "76fc6ece0f4e1768cddf8853bb2d551b"),
]
for name, k, iv, pt, aad, exp_ct, exp_tag in VECTORS:
    c, t = encrypt(h(k), h(iv), h(pt), h(aad))
    back = decrypt(h(k), h(iv), c, t, h(aad))
    passed = c.hex() == exp_ct and t.hex() == exp_tag and back == h(pt)
    ok &= passed
    print(f"AES-256-GCM test case {name:<10} -> tag {t.hex()}  {'PASS' if passed else 'FAIL'}")

# Tamper test: flipping one ciphertext bit must be detected by the tag
c, t = encrypt(h(VECTORS[2][1]), h(VECTORS[2][2]), h(VECTORS[2][3]))
tampered = bytes([c[0] ^ 1]) + c[1:]
try:
    decrypt(h(VECTORS[2][1]), h(VECTORS[2][2]), tampered, t)
    passed = False
except ValueError:
    passed = True
ok &= passed
print(f"Tamper detection (1 bit flipped) -> {'rejected' if passed else 'NOT detected'}  {'PASS' if passed else 'FAIL'}")

print(f"\nOVERALL: {'ALL TESTS PASSED' if ok else 'FAILURES FOUND'}")
