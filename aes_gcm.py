# aes_gcm.py - AES-256 in GCM mode (authenticated encryption), written from scratch.
# AES-256: 128-bit blocks, 256-bit key, 14 rounds.  GCM = counter-mode encryption + GHASH tag.

import hmac


# ===== GF(2^8) maths used by AES =====

def gmul(a, b):
    # Multiply two bytes in GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x1B
        b >>= 1
    return result


def build_sbox():
    # S-box = multiplicative inverse in GF(2^8), then the AES affine transformation
    sbox = []
    for x in range(256):
        inv = 0
        if x:
            inv = 1
            for _ in range(254):          # x^254 = x^-1 in GF(2^8)
                inv = gmul(inv, x)
        s = inv
        for shift in range(1, 5):         # affine: b ^ rotl(b,1) ^ rotl(b,2) ^ rotl(b,3) ^ rotl(b,4) ^ 0x63
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        sbox.append(s ^ 0x63)
    return sbox


SBOX = build_sbox()
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]   # round constants for the key expansion


# ===== AES-256 key expansion: 32-byte key -> 15 round keys of 16 bytes =====

def expand_key(key):
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]   # 8 words of 4 bytes
    for i in range(8, 60):
        temp = list(words[i - 1])
        if i % 8 == 0:
            temp = temp[1:] + temp[:1]                  # RotWord
            temp = [SBOX[b] for b in temp]              # SubWord
            temp[0] ^= RCON[i // 8 - 1]                 # add round constant
        elif i % 8 == 4:
            temp = [SBOX[b] for b in temp]              # extra SubWord (AES-256 only)
        words.append([a ^ b for a, b in zip(words[i - 8], temp)])
    return [sum(words[r * 4:r * 4 + 4], []) for r in range(15)]


# ===== AES-256 block encryption (only encryption is needed for GCM) =====

def shift_rows(s):
    # State is stored column by column: s[col*4 + row]. Row r shifts left by r.
    return [s[((c + r) % 4) * 4 + r] for c in range(4) for r in range(4)]


def mix_columns(s):
    out = []
    for c in range(4):
        a = s[c * 4:c * 4 + 4]
        out += [gmul(a[0], 2) ^ gmul(a[1], 3) ^ a[2] ^ a[3],
                a[0] ^ gmul(a[1], 2) ^ gmul(a[2], 3) ^ a[3],
                a[0] ^ a[1] ^ gmul(a[2], 2) ^ gmul(a[3], 3),
                gmul(a[0], 3) ^ a[1] ^ a[2] ^ gmul(a[3], 2)]
    return out


def aes_encrypt_block(block, round_keys):
    s = [b ^ k for b, k in zip(block, round_keys[0])]          # initial AddRoundKey
    for r in range(1, 15):                                      # 14 rounds
        s = [SBOX[b] for b in s]                                # SubBytes   (confusion)
        s = shift_rows(s)                                       # ShiftRows  (diffusion)
        if r != 14:
            s = mix_columns(s)                                  # MixColumns (diffusion), not in last round
        s = [b ^ k for b, k in zip(s, round_keys[r])]           # AddRoundKey
    return bytes(s)


# ===== GCM: counter mode + GHASH authentication tag =====

def gf128_mul(x, y):
    # Multiply two 128-bit blocks in GF(2^128) (GCM's field), bit order as in NIST SP 800-38D
    r = 0xE1 << 120
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ r if v & 1 else v >> 1
    return z


def ghash(h, aad, ciphertext):
    # Authenticate AAD and ciphertext: pad each to 16 bytes, add lengths, multiply by H
    def blocks(data):
        data += b"\x00" * (-len(data) % 16)
        return [int.from_bytes(data[i:i + 16], "big") for i in range(0, len(data), 16)]

    lengths = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    y = 0
    for b in blocks(aad) + blocks(ciphertext) + [int.from_bytes(lengths, "big")]:
        y = gf128_mul(y ^ b, h)
    return y


def ctr_xor(data, round_keys, counter):
    # Counter mode: encrypt counter blocks to make a keystream, XOR it with the data
    out = b""
    for i in range(0, len(data), 16):
        keystream = aes_encrypt_block(counter.to_bytes(16, "big"), round_keys)
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], keystream))
        counter = (counter & ~0xFFFFFFFF) | ((counter + 1) & 0xFFFFFFFF)   # increment last 32 bits
    return out


def _setup(key, nonce):
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("AES-256-GCM needs a 32-byte key and a 12-byte nonce")
    round_keys = expand_key(key)
    h = int.from_bytes(aes_encrypt_block(bytes(16), round_keys), "big")   # hash key H = E(K, 0)
    j0 = int.from_bytes(nonce + b"\x00\x00\x00\x01", "big")              # first counter block
    return round_keys, h, j0


def encrypt(key, nonce, plaintext, aad=b""):
    round_keys, h, j0 = _setup(key, nonce)
    ciphertext = ctr_xor(plaintext, round_keys, j0 + 1)                  # encrypt from counter J0 + 1
    s = ghash(h, aad, ciphertext)
    tag = (s ^ int.from_bytes(aes_encrypt_block(j0.to_bytes(16, "big"), round_keys), "big")).to_bytes(16, "big")
    return ciphertext, tag


def decrypt(key, nonce, ciphertext, tag, aad=b""):
    round_keys, h, j0 = _setup(key, nonce)
    s = ghash(h, aad, ciphertext)
    expected = (s ^ int.from_bytes(aes_encrypt_block(j0.to_bytes(16, "big"), round_keys), "big")).to_bytes(16, "big")
    if not hmac.compare_digest(expected, tag):                           # check the tag BEFORE decrypting
        raise ValueError("Authentication tag mismatch - data was tampered with")
    return ctr_xor(ciphertext, round_keys, j0 + 1)
