# verify_log.py - Milestone 4, Task 4.3: the auditor's integrity check for the transaction log.
# Re-checks every hash, chain link and server signature in logs/transactions.log.
# Any problem is reported immediately and recorded in logs/alerts.log (NIS2 Article 23).
#
# Run: python verify_log.py              check the log
#      python verify_log.py --tamper 2   simulate a hacker editing entry #2's amount
#      python verify_log.py --forge 2    simulate a smarter hacker who edits #2 AND recomputes every hash

import datetime
import json
import os
import sys

from cryptography import x509                              # PKI library: read the server certificate only

import txlog

ALERT_FILE = os.path.join("logs", "alerts.log")


def server_public_key():
    with open("pki/server_cert.pem", "rb") as f:
        nums = x509.load_pem_x509_certificate(f.read()).public_key().public_numbers()
    return nums.e, nums.n


def hack(seq, recompute):
    entries = txlog.read_entries()
    target = next(e for e in entries if e["seq"] == seq)
    account = target["tx"].split(" | ")[0]
    old = target["tx"]
    target["tx"] = f"{account} | 999999"                     # change the amount
    print(f"[HACKER] Entry #{seq}: '{old}'  ->  '{target['tx']}'")
    if recompute:                                            # re-chain everything from that entry onward
        prev = txlog.GENESIS
        for e in entries:
            e["prev"] = prev
            e["hash"] = txlog.entry_hash(e)
            prev = e["hash"]
        print("[HACKER] Recomputed every hash so the chain links up again")
    with open(txlog.LOG_FILE, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(e) + "\n" for e in entries)
    print("[HACKER] Log file overwritten\n")


def main():
    if "--tamper" in sys.argv:
        hack(int(sys.argv[sys.argv.index("--tamper") + 1]), recompute=False)
    if "--forge" in sys.argv:
        hack(int(sys.argv[sys.argv.index("--forge") + 1]), recompute=True)

    entries = txlog.read_entries()
    print("=" * 70)
    print(" TRANSACTION LOG INTEGRITY CHECK - LEGACY BANK")
    print("=" * 70)
    if not entries:
        print("No log entries yet - run the server and send some transactions first.")
        return
    problems = txlog.verify(entries, *server_public_key())
    bad = {seq for seq, _ in problems}
    print(f" {'#':<4}{'Time':<21}{'Transaction':<22}{'Status':<10}{'Hash':<18}Check")
    for e in entries:
        mark = "TAMPERED" if e["seq"] in bad else "OK"
        print(f" {e['seq']:<4}{e['time']:<21}{e['tx']:<22}{e['status']:<10}{e['hash'][:14]}... {mark}")
    print("=" * 70)

    if not problems:
        print(f" RESULT: LOG INTACT - {len(entries)} entries, chain and signatures verified")
        print("=" * 70)
        return
    print(" RESULT: TAMPERING DETECTED")
    for seq, why in problems:
        print(f"   entry #{seq}: {why}")
    os.makedirs("logs", exist_ok=True)
    stamp = datetime.datetime.now().isoformat(timespec="seconds")
    with open(ALERT_FILE, "a", encoding="utf-8") as f:
        for seq, why in problems:
            f.write(f"{stamp} ALERT transaction log entry #{seq}: {why}\n")
    print(f"\n [ALERT] Incident recorded in {ALERT_FILE} for immediate reporting (NIS2 Art. 23)")
    print("=" * 70)
    sys.exit(1)


if __name__ == "__main__":
    main()
