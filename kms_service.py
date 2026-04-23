"""
Simulated KMS Service for MedVault (demo)

Run:
  python kms_service.py

Environment:
  MEDVAULT_KMS_DB_FILE        SQLite path (default: medvault.db)
  MEDVAULT_KMS_HOST           bind host (default: 127.0.0.1)
  MEDVAULT_KMS_PORT           bind port (default: 5055)
  MEDVAULT_KMS_TOKEN          optional shared token (sent via X-KMS-Token)
  MEDVAULT_KMS_EXPORT_SECRETS allow returning secret material (default: true)

Security warning:
  This is for local demos only. Exporting secret key material over HTTP is not
  acceptable for production; in real designs, the KMS performs unwrap/decrypt
  operations and never reveals private keys.
"""

import os
from flask import Flask, request, jsonify, abort

from database import KeyStore

app = Flask(__name__)


def _db_file() -> str:
    return os.environ.get("MEDVAULT_KMS_DB_FILE", "medvault.db").strip() or "medvault.db"


def _require_token():
    token = os.environ.get("MEDVAULT_KMS_TOKEN", "").strip()
    if not token:
        return
    got = request.headers.get("X-KMS-Token", "").strip()
    if got != token:
        abort(401)


def _export_allowed() -> bool:
    return os.environ.get("MEDVAULT_KMS_EXPORT_SECRETS", "true").strip().lower() in ("1", "true", "yes", "on")


def _sanitize(rec: dict, include_secret: bool) -> dict:
    if not rec:
        return rec
    out = dict(rec)
    if not include_secret:
        out.pop("secret_b64", None)
    return out


@app.get("/health")
def health():
    return jsonify({"ok": True})


@app.get("/keys")
def list_keys():
    _require_token()
    hospital_id = request.args.get("hospital_id")
    if hospital_id == "" or hospital_id is None or hospital_id.lower() == "none":
        hospital_id = None
    purpose = (request.args.get("purpose") or "").strip()
    alg = (request.args.get("alg") or "").strip()
    if not purpose or not alg:
        abort(400)
    include_secret = request.args.get("include_secret", "0").strip().lower() in ("1", "true", "yes", "on")
    ks = KeyStore(_db_file())
    rows = ks.list_keys(hospital_id, purpose, alg)
    if include_secret and not _export_allowed():
        abort(403)
    return jsonify([_sanitize(r, include_secret=include_secret) for r in rows])


@app.get("/keys/active")
def get_active():
    _require_token()
    hospital_id = request.args.get("hospital_id")
    if hospital_id == "" or hospital_id is None or hospital_id.lower() == "none":
        hospital_id = None
    purpose = (request.args.get("purpose") or "").strip()
    alg = (request.args.get("alg") or "").strip()
    if not purpose or not alg:
        abort(400)
    include_secret = request.args.get("include_secret", "0").strip().lower() in ("1", "true", "yes", "on")
    ks = KeyStore(_db_file())
    rec = ks.get_active_key(hospital_id, purpose, alg)
    if include_secret and not _export_allowed():
        abort(403)
    return jsonify(_sanitize(rec, include_secret=include_secret))


@app.get("/keys/by-id/<key_id>")
def by_id(key_id: str):
    _require_token()
    include_secret = request.args.get("include_secret", "0").strip().lower() in ("1", "true", "yes", "on")
    ks = KeyStore(_db_file())
    rec = ks.get_key_by_id(key_id)
    if include_secret and not _export_allowed():
        abort(403)
    return jsonify(_sanitize(rec, include_secret=include_secret))


@app.get("/keys/by-version")
def by_version():
    _require_token()
    hospital_id = request.args.get("hospital_id")
    if hospital_id == "" or hospital_id is None or hospital_id.lower() == "none":
        hospital_id = None
    purpose = (request.args.get("purpose") or "").strip()
    alg = (request.args.get("alg") or "").strip()
    version = request.args.get("version")
    if not purpose or not alg or not version:
        abort(400)
    include_secret = request.args.get("include_secret", "0").strip().lower() in ("1", "true", "yes", "on")
    ks = KeyStore(_db_file())
    rec = ks.get_key(hospital_id, purpose, alg, int(version))
    if include_secret and not _export_allowed():
        abort(403)
    return jsonify(_sanitize(rec, include_secret=include_secret))


@app.post("/keys/revoke")
def revoke():
    _require_token()
    data = request.get_json(silent=True) or {}
    key_id = (data.get("key_id") or "").strip()
    if not key_id:
        abort(400)
    ks = KeyStore(_db_file())
    ks.revoke_key(key_id)
    return jsonify({"ok": True})


@app.post("/keys/rotate/master")
def rotate_master():
    _require_token()
    ks = KeyStore(_db_file())
    out = ks.rotate_master_key()
    return jsonify(out)


@app.post("/keys/rotate/rsa_wrap")
def rotate_rsa():
    _require_token()
    data = request.get_json(silent=True) or {}
    hospital_id = (data.get("hospital_id") or "").strip()
    rsa_bits = int(data.get("rsa_bits") or 4096)
    purpose = (data.get("purpose") or "rsa_wrap").strip()
    if not hospital_id:
        abort(400)
    ks = KeyStore(_db_file())
    out = ks.rotate_rsa_wrap_key(hospital_id, rsa_bits=rsa_bits, purpose=purpose)
    return jsonify(out)


@app.post("/keys/rotate/pqc_kem")
def rotate_pqc():
    _require_token()
    data = request.get_json(silent=True) or {}
    hospital_id = (data.get("hospital_id") or "").strip()
    kem_name = (data.get("kem_name") or "").strip()
    purpose = (data.get("purpose") or "pqc_kem").strip()
    if not hospital_id or not kem_name:
        abort(400)
    ks = KeyStore(_db_file())
    out = ks.rotate_pqc_kem_keypair(hospital_id, kem_name, purpose=purpose)
    return jsonify(out)


@app.post("/keys/rotate/audit_sign")
def rotate_audit_sign():
    _require_token()
    data = request.get_json(silent=True) or {}
    hospital_id = (data.get("hospital_id") or "").strip()
    purpose = (data.get("purpose") or "audit_sign").strip()
    if not hospital_id:
        abort(400)
    ks = KeyStore(_db_file())
    out = ks.rotate_audit_sign_key(hospital_id, purpose=purpose)
    return jsonify(out)


if __name__ == "__main__":
    host = os.environ.get("MEDVAULT_KMS_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.environ.get("MEDVAULT_KMS_PORT", "5055"))
    print(f"MedVault KMS listening on http://{host}:{port} (db={_db_file()})")
    app.run(host=host, port=port, debug=True)
