"""
MedVault SQLite Integrity Verifier (Snapshot + HMAC)

Usage:
  set MEDVAULT_DB_HMAC_KEY_B64=...   (base64 for the HMAC key bytes)
  python db_verify.py path\\to\\medvault.db

Exit codes:
  0 = verified OK
  1 = verification failed
  2 = usage / key missing
"""

import os
import sys
from database import sqlite_verify_integrity


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("Usage: python db_verify.py path\\to\\medvault.db")
        return 2
    key = os.environ.get("MEDVAULT_DB_HMAC_KEY_B64", "").strip()
    if not key:
        print("Missing MEDVAULT_DB_HMAC_KEY_B64 (base64).")
        return 2
    path = argv[1]
    out = sqlite_verify_integrity(path, key)
    if not out.get("enabled"):
        print("Integrity not enabled (no key).")
        return 2
    if out.get("ok"):
        print("OK: DB integrity verified")
        print(f"snapshot={out.get('snapshot')}")
        return 0
    print("FAIL: DB integrity not verified")
    print(out)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

