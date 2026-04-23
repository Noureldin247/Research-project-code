"""
MedVault Audit Export Verifier

Usage:
  python audit_verify.py path\\to\\audit_export.json

Checks:
  - Hash-chain integrity:
      H(n) = SHA256(canonical(log_n_without_hash_fields) || H(n-1))
  - Head hash matches export metadata
  - Ed25519 signature verifies using signing_pub_b64
"""

import base64
import json
import sys
import hashlib

from cryptography.hazmat.primitives.asymmetric import ed25519


def _canon(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _hash(prev_hash: str, entry_wo_hash_fields: dict) -> str:
    h = hashlib.sha256()
    h.update(_canon(entry_wo_hash_fields))
    h.update((prev_hash or "").encode("ascii", errors="ignore"))
    return h.hexdigest()


def verify_export(doc: dict) -> tuple[bool, list[str]]:
    issues: list[str] = []

    fmt = doc.get("format")
    if fmt != "medvault.audit_export.v1":
        issues.append(f"Unexpected format: {fmt!r}")

    hid = doc.get("hospital_id")
    exported_at = doc.get("exported_at")
    count = int(doc.get("count") or 0)
    head_hash_meta = doc.get("head_hash")
    logs = doc.get("logs") or []

    if not isinstance(logs, list):
        issues.append("logs is not a list")
        return False, issues

    if len(logs) != count:
        issues.append(f"count mismatch: meta={count} actual={len(logs)}")

    prev_expected = "0" * 64
    head_hash_calc = prev_expected
    chain_ok = True
    first_bad = None
    for i, e in enumerate(logs):
        if not isinstance(e, dict):
            chain_ok = False
            first_bad = first_bad or f"index {i}"
            break
        stored_hash = e.get("hash")
        stored_prev = e.get("prev_hash")
        if not stored_hash or not stored_prev:
            chain_ok = False
            first_bad = first_bad or str(e.get("id") or f"index {i}")
            break
        base = {k: v for k, v in e.items() if k not in ("hash", "prev_hash")}
        expected_hash = _hash(prev_expected, base)
        ok = (str(stored_prev) == prev_expected) and (str(stored_hash) == expected_hash)
        if not ok:
            chain_ok = False
            first_bad = first_bad or str(e.get("id") or f"index {i}")
            break
        prev_expected = expected_hash
        head_hash_calc = expected_hash

    if not chain_ok:
        issues.append(f"hash-chain verification failed at {first_bad}")

    if head_hash_meta != head_hash_calc:
        issues.append(f"head_hash mismatch: meta={head_hash_meta} calc={head_hash_calc}")

    msg_expected = f"medvault:audit_export:v1|{hid}|{len(logs)}|{head_hash_calc}|{exported_at}"
    msg_in_doc = doc.get("signature_message")
    if msg_in_doc != msg_expected:
        issues.append("signature_message mismatch (metadata altered or verifier mismatch)")

    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(doc.get("signing_pub_b64") or ""))
        sig = base64.b64decode(doc.get("signature_b64") or "")
        pub.verify(sig, msg_expected.encode("utf-8"))
    except Exception:
        issues.append("signature verification failed")

    return (len(issues) == 0), issues


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("Usage: python audit_verify.py audit_export.json")
        return 2
    path = argv[1]
    with open(path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    ok, issues = verify_export(doc)
    if ok:
        print("OK: audit export verified")
        print(f"hospital_id={doc.get('hospital_id')} count={doc.get('count')} head_hash={doc.get('head_hash')}")
        return 0
    print("FAIL: audit export not verified")
    for i in issues:
        print(f"- {i}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

