# txlog.py - Milestone 4, Task 4.3: tamper-evident transaction log (NIS2 Article 23).
# Every transaction the server handles is appended to logs/transactions.log as one JSON line.
# Each entry is chained to the one before it and signed by the server:
#     hash = SHA-256(seq | time | tx | status | prev_hash)
#     sig  = hash ^ d mod n          (server's RSA private key, same maths as Appendix B)
# Editing, deleting or reordering any entry breaks the chain; recomputing the hashes does not help,
# because the attacker cannot re-sign them without the server's private key.

import datetime
import hashlib
import json
import os

import rsa_sign

LOG_FILE = os.path.join("logs", "transactions.log")
GENESIS = "0" * 64                                          # "previous hash" of the first entry


def entry_hash(e):
    data = f"{e['seq']}|{e['time']}|{e['tx']}|{e['status']}|{e['prev']}"
    return hashlib.sha256(data.encode()).hexdigest()


def read_entries(path=LOG_FILE):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def append(tx, status, d, n):
    """Add one signed, chained entry to the log. Returns the new entry."""
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    entries = read_entries()
    e = {
        "seq": entries[-1]["seq"] + 1 if entries else 1,
        "time": datetime.datetime.now().isoformat(timespec="seconds"),
        "tx": tx,
        "status": status,
        "prev": entries[-1]["hash"] if entries else GENESIS,
    }
    e["hash"] = entry_hash(e)
    e["sig"] = hex(rsa_sign.sign(e["hash"].encode(), d, n))
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(e) + "\n")
    return e


def verify(entries, e_pub, n_pub):
    """Check every entry. Returns list of (seq, problem) - empty means the log is intact."""
    problems, prev, expected_seq = [], GENESIS, 1
    for e in entries:
        if e["seq"] != expected_seq:
            problems.append((e["seq"], f"sequence gap: expected #{expected_seq} (entry deleted or reordered)"))
        if e["prev"] != prev:
            problems.append((e["seq"], "chain broken: prev_hash does not match the entry before"))
        if entry_hash(e) != e["hash"]:
            problems.append((e["seq"], "hash mismatch: entry contents were modified"))
        elif not rsa_sign.verify(e["hash"].encode(), int(e["sig"], 16), e_pub, n_pub):
            problems.append((e["seq"], "invalid signature: entry was not written by the server"))
        prev, expected_seq = e["hash"], e["seq"] + 1
    return problems
