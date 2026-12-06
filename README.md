# Milestone 3 – Attack & Remediation (Aly Roshdy, 2400602)

Legacy Bank client/server upgraded from DES-ECB to a signed, ephemeral, authenticated channel.

| Attack (M2) | Fix (M3) | File |
|---|---|---|
| Weak cipher / ECB patterns (DES-ECB) | AES-256-GCM, written from scratch | `aes_gcm.py` |
| Stolen key decrypts old traffic | Ephemeral Diffie-Hellman (2048-bit) → Perfect Forward Secrecy | `dh.py` |
| Man-in-the-middle on key exchange | Server RSA-signs its DH key; client checks the cert against the CA root | `server.py`, `client.py` |
| Forged transactions | Client RSA-signs every transaction; server checks truststore | `rsa_sign.py` |

Only the PKI library (`cryptography`) is used, and only for creating/checking X.509 certificates and reading key files. AES, GCM, DH and RSA signing are manual; SHA-256 comes from `hashlib`.

## Run
```
pip install cryptography
python pki_setup.py          # once: creates CA, server cert, client key, truststore
python verify_aes.py         # AES/GCM test vectors
python server.py             # terminal 1
python client.py             # terminal 2
```

## Attack demos (`mitm_demo.py`)
```
python mitm_demo.py ecb        # Attack 1: ECB leaks patterns, AES-GCM hides them
python mitm_demo.py tamper     # Attack 1b: then python client.py --port 5001 -> GCM tag rejects
python mitm_demo.py pfs        # Attack 2: stolen key vs ephemeral DH (forward secrecy)
python mitm_demo.py mitm       # Attack 3: then python client.py --port 5001 -> client aborts
python mitm_demo.py imposter   # Attack 4: forged transaction -> server rejects signature
```
`tamper`, `mitm` and `imposter` need `server.py` running first.

## Milestone 4 – NIS2 audit evidence
| Task | Feature | Run |
|---|---|---|
| 4.1 No outdated crypto | `crypto_policy.py` live checks + source scan; server refuses to start if non-compliant | `python crypto_policy.py` (M3) and `python crypto_policy.py --scan ..\Milestone2_AlyRoshdy` (M2, fails) |
| 4.2 Key rotation | Client and server run a new signed DH exchange every 3 transactions; the server rejects an expired key | `python server.py`, then `python client.py` and send 7 transactions |
| 4.3 Integrity log | `txlog.py` writes a hash-chained, RSA-signed entry per transaction to `logs/transactions.log` | `python verify_log.py`, then `--tamper 2` or `--forge 2` |
