"""
MedVault — Flask Multi-Page Hospital System
============================================
Run:  python app.py
Open: http://127.0.0.1:5000

Passwords are configured via environment variables (do not hardcode for real deployments).
"""

from flask import (Flask, render_template, request, redirect,
                   url_for, session, flash, jsonify, abort, Response, stream_with_context)
from functools import wraps
import base64
import hashlib, hmac, os, time, uuid, json, threading, sqlite3, secrets
from datetime import datetime
from pathlib import Path
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from crypto_engine import PQCHomomorphicSystem, RSAOnlySystem
from database import db, StaffMember, PatientRecord, EncryptedField, sqlite_load, sqlite_save, KeyStore, RemoteKeyStore, reencrypt_db_inplace, AtRestKeyring, sqlite_verify_integrity
from cryptography.hazmat.primitives import serialization

# Thread-safe database locking
db_lock = threading.Lock()
_reencrypt_status = {"last_run": None, "last_stats": None}


def _admin_keystore():
    kms_url = os.environ.get("MEDVAULT_KMS_URL", "").strip()
    if kms_url:
        token = os.environ.get("MEDVAULT_KMS_TOKEN", "").strip()
        return RemoteKeyStore(kms_url, token=token)
    return KeyStore(DB_FILE)


def _background_reencrypt_loop(interval_sec: int):
    failures = 0
    while True:
        base_sleep = max(10, int(interval_sec))
        # Exponential backoff on repeated failures (cap at 10 minutes).
        backoff = min(600, base_sleep * (2 ** min(6, failures)))
        time.sleep(backoff)
        try:
            with db_lock:
                stats = reencrypt_db_inplace(db)
            _reencrypt_status["last_run"] = datetime.now().isoformat()
            _reencrypt_status["last_stats"] = stats
            if stats.get("payloads_updated", 0) > 0:
                save_database()
            failures = 0
        except Exception as e:
            failures += 1
            # Keep the background worker alive (best-effort).
            try:
                print(f"[reencrypt] error: {e}")
            except:
                pass

app = Flask(__name__, template_folder='.')
_secret = os.environ.get("MEDVAULT_SECRET_KEY", "").encode("utf-8")
app.secret_key = _secret if _secret else os.urandom(32)
_MAX_UPLOAD_MB = int(os.environ.get("MEDVAULT_MAX_UPLOAD_MB", "1024"))
_ATTACH_DIR = os.environ.get("MEDVAULT_ATTACH_DIR", "attachments").strip() or "attachments"
app.config["MAX_CONTENT_LENGTH"] = _MAX_UPLOAD_MB * 1024 * 1024
_cookie_secure = (
    os.environ.get("MEDVAULT_TLS", "").strip().lower() in ("1", "true", "yes", "on", "dev")
    or os.environ.get("MEDVAULT_BEHIND_PROXY", "").strip().lower() in ("1", "true", "yes", "on")
)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=bool(_cookie_secure),
)

# Run two websites independently by starting the server twice with different env vars:
# - PQC (default): `python app.py`                    -> http://127.0.0.1:5000
# - RSA-only:       `MEDVAULT_CRYPTO_MODE=rsa`        -> choose RSA crypto path
#                  `MEDVAULT_PORT=5001 python app.py` -> http://127.0.0.1:5001
APP_CRYPTO_MODE = os.environ.get("MEDVAULT_CRYPTO_MODE", "pqc").strip().lower()
RSA_BITS = int(os.environ.get("MEDVAULT_RSA_BITS", "3072"))

# If running behind a TLS-terminating reverse proxy, set this so Flask can trust
# X-Forwarded-Proto (used for showing transport security status in the UI).
if os.environ.get("MEDVAULT_BEHIND_PROXY", "").strip().lower() in ("1", "true", "yes", "on"):
    app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

# Database persistence file (use a different default for RSA mode so you can run both sites at once)
DB_FILE = os.environ.get(
    "MEDVAULT_DB_FILE",
    ("medvault_rsa.db" if APP_CRYPTO_MODE == "rsa" else "medvault.db"),
)

def load_database():
    """Load database from disk (SQLite)"""
    global db
    if os.path.exists(DB_FILE):
        try:
            verify = sqlite_verify_integrity(DB_FILE, os.environ.get("MEDVAULT_DB_HMAC_KEY_B64", ""))
            if verify.get("enabled") and verify.get("ok") is False:
                if os.environ.get("MEDVAULT_DB_INTEGRITY_ALLOW_TAMPER", "").strip().lower() not in ("1", "true", "yes", "on"):
                    raise ValueError("Database integrity verification failed (possible tamper/replay). Set MEDVAULT_DB_INTEGRITY_ALLOW_TAMPER=1 to override.")
            db = sqlite_load(DB_FILE)
        except Exception as e:
            print(f"[load_database] failed: {e}")

def save_database():
    """Save database to disk with thread-safety (atomic write)"""
    with db_lock:
        try:
            # SQLite transactions are already atomic; update records in-place so
            # KMS tables (key versioning/rotation) remain intact.
            if os.path.exists(DB_FILE):
                try:
                    src = sqlite3.connect(DB_FILE)
                    dst = sqlite3.connect(DB_FILE + ".bak")
                    with dst:
                        src.backup(dst)
                    dst.close()
                    src.close()
                except:
                    pass
            sqlite_save(DB_FILE, db)
        except Exception as e:
            print(f"Error saving database: {e}")

# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────

def _hash_password(pw: str) -> str:
    return generate_password_hash(pw or "")


def _check_password(pw: str, stored_hash: str) -> bool:
    stored_hash = (stored_hash or "").strip()
    if not stored_hash:
        return False
    # Backward-compatible check for legacy unsalted sha256 hexdigests (64 hex chars).
    if len(stored_hash) == 64 and all(c in "0123456789abcdef" for c in stored_hash.lower()):
        legacy = hashlib.sha256((pw or "").encode()).hexdigest()
        return hmac.compare_digest(legacy, stored_hash)
    try:
        return check_password_hash(stored_hash, pw or "")
    except Exception:
        return False
def now():  return datetime.now().strftime("%Y-%m-%d %H:%M")
def today():return datetime.now().strftime("%Y-%m-%d")
def pid():  return "PT-" + str(uuid.uuid4())[:8].upper()
def rid():  return str(uuid.uuid4())[:8].upper()

def has_perm(perm: str) -> bool:
    # Admin sees everything; staff is controlled by admin-granted permissions.
    return session.get("role") == "admin" or perm in session.get("permissions", [])


def _bad_request_redirect(endpoint: str, message: str):
    flash(str(message), "error")
    resp = redirect(url_for(endpoint))
    resp.status_code = 400
    return resp

# ─────────────────────────────────────────────
#  DATABASE (in-memory — ready for SQLite swap)
# ─────────────────────────────────────────────

HOSPITALS = {
    "tkh":  {"name":"Tanta Kidney Hospital",       "domain":"tkh.edu.eg",        "short":"TKH"},
    "kcml": {"name":"Kasr El Aini Hospital",        "domain":"kasralainy.edu.eg", "short":"KCML"},
    "nhi":  {"name":"National Heart Institute",     "domain":"nhi.gov.eg",        "short":"NHI"},
    "auh":  {"name":"Alexandria Univ. Hospital",   "domain":"auh.edu.eg",        "short":"AUH"},
}

_DEFAULT_STAFF_PASSWORD = os.environ.get("MEDVAULT_STAFF_DEFAULT_PASSWORD", "pass123")
_DEFAULT_STAFF_PW_HASH = _hash_password(_DEFAULT_STAFF_PASSWORD)

_ADMIN_PASSWORD = os.environ.get("MEDVAULT_ADMIN_PASSWORD", "admin123")
ADMIN_PW_HASH = _hash_password(_ADMIN_PASSWORD)

FIELD_CRYPTO = EncryptedField()
PATIENT_MODEL = PatientRecord()
ENCRYPT_AT_REST = APP_CRYPTO_MODE in ("pqc", "rsa")


def _ensure_csrf_token() -> str:
    tok = session.get("_csrf_token")
    if not tok:
        tok = secrets.token_urlsafe(32)
        session["_csrf_token"] = tok
    return tok


@app.context_processor
def _inject_csrf():
    return {"csrf_token": _ensure_csrf_token()}


@app.before_request
def _csrf_protect():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        tok = session.get("_csrf_token")
        sent = request.form.get("_csrf") or request.headers.get("X-CSRF-Token")
        if not tok or not sent or not hmac.compare_digest(str(tok), str(sent)):
            abort(403)


def _require_admin_reconfirm():
    pw = (request.form.get("confirm_password") or "").strip()
    if not pw:
        abort(400)
    if not _check_password(pw, ADMIN_PW_HASH):
        abort(403)

def _store_list(hid: str, kind: str):
    """
    Use SQLite-backed persisted `db` storage and encrypt sensitive fields at rest.
    """
    db.init_hospital(hid)
    if hasattr(db, kind) and isinstance(getattr(db, kind), dict):
        return getattr(db, kind)[hid]
    raise ValueError(f"Unknown store kind: {kind}")

def _enc_fields(record: dict, hid: str, fields: list[str], permission_level: str) -> dict:
    out = dict(record)
    for field in fields:
        if field in out:
            out[f"{field}_encrypted"] = FIELD_CRYPTO.encrypt_data(
                str(out[field]),
                hospital_id=hid,
                field_name=field,
                permission_level=permission_level,
            )
            del out[field]
    return out

def _dec_fields(record: dict, hid: str, fields: list[str], user_permissions: list) -> dict:
    out = dict(record)
    for field in fields:
        enc_key = f"{field}_encrypted"
        if enc_key in out and out.get(enc_key):
            val = FIELD_CRYPTO.decrypt_data(
                out[enc_key],
                hospital_id=hid,
                field_name=field,
                user_permissions=user_permissions,
            )
            out[field] = val if val is not None else ""
    return out

# Initialize database from disk
load_database()

# Seed initial staff if database is empty
def _seed_database():
    """Initialize database with default staff"""
    initial_staff = {
        "tkh": [
            StaffMember("tkh", "Dr. Laila Hassan",  "l.hassan", "Physician",     "Nephrology",  _DEFAULT_STAFF_PW_HASH, ["patients","labs","imaging","prescriptions"]),
            StaffMember("tkh", "Nurse Sami Adel",   "s.adel", "Nurse",         "ICU",         _DEFAULT_STAFF_PW_HASH, ["patients","prescriptions"]),
            StaffMember("tkh", "Dr. Omar Nour",     "o.nour", "Radiologist",   "Radiology",   _DEFAULT_STAFF_PW_HASH, ["imaging","labs"]),
            StaffMember("tkh", "Dr. Rania Saleh",   "r.saleh", "Physician",     "Internal Med",_DEFAULT_STAFF_PW_HASH, ["patients","labs","prescriptions","surgery"]),
            StaffMember("tkh", "Tech. Hana Essam",  "h.essam", "Lab Tech",      "Laboratory",  _DEFAULT_STAFF_PW_HASH, ["labs"]),
            StaffMember("tkh", "Dr. Karim Farid",   "k.farid", "Surgeon",       "Surgery",     _DEFAULT_STAFF_PW_HASH, ["patients","surgery","imaging","prescriptions","labs"]),
            StaffMember("tkh", "Admin. Sara Wael",  "s.wael", "Admin Staff",   "Operations",  _DEFAULT_STAFF_PW_HASH, ["billing"]),
            StaffMember("tkh", "Dr. Mona Tawfik",   "m.tawfik", "Pharmacist",    "Pharmacy",    _DEFAULT_STAFF_PW_HASH, ["prescriptions","labs"]),
        ],
        "kcml": [
            StaffMember("kcml", "Dr. Ahmed Shalaby","a.shalaby","Physician","Cardiology",_DEFAULT_STAFF_PW_HASH,["patients","labs","imaging"]),
            StaffMember("kcml", "Dr. Noha Ibrahim", "n.ibrahim","Surgeon",  "Surgery",   _DEFAULT_STAFF_PW_HASH,["patients","surgery","imaging","prescriptions"]),
        ],
        "nhi": [
            StaffMember("nhi", "Dr. Youssef Mourad","y.mourad","Cardiologist","Cardiology",_DEFAULT_STAFF_PW_HASH,["patients","labs","imaging","prescriptions"]),
        ],
        "auh": [
            StaffMember("auh", "Dr. Hisham Gamal","h.gamal","Surgeon","Surgery",_DEFAULT_STAFF_PW_HASH,["patients","surgery","imaging","labs","prescriptions"]),
        ],
    }
    
    # Only seed if database is empty
    for hid, staff_list in initial_staff.items():
        db.init_hospital(hid)
        if not db.staff.get(hid):
            for staff in staff_list:
                db.add_staff(hid, staff)
    
    save_database()

_seed_database()

def _migrate_encrypt_at_rest():
    """
    One-time migration: if PQC mode is enabled and older records contain plaintext
    sensitive fields, encrypt them in-place and remove the plaintext keys.
    """
    if not ENCRYPT_AT_REST:
        return

    changed = False
    for hid in HOSPITALS.keys():
        # Patients
        for p in _store_list(hid, "patients"):
            for field in ["phone","address","diagnosis","notes"]:
                enc_key = f"{field}_encrypted"
                if field in p and enc_key not in p:
                    p[enc_key] = FIELD_CRYPTO.encrypt_data(str(p[field]), hid, field, "patients")
                    del p[field]
                    changed = True

        # Labs
        for l in _store_list(hid, "labs"):
            for field in ["result","notes"]:
                enc_key = f"{field}_encrypted"
                if field in l and enc_key not in l:
                    l[enc_key] = FIELD_CRYPTO.encrypt_data(str(l[field]), hid, field, "labs")
                    del l[field]
                    changed = True

        # Prescriptions
        for r in _store_list(hid, "prescriptions"):
            for field in ["dose","duration","instructions"]:
                enc_key = f"{field}_encrypted"
                if field in r and enc_key not in r:
                    r[enc_key] = FIELD_CRYPTO.encrypt_data(str(r[field]), hid, field, "prescriptions")
                    del r[field]
                    changed = True

        # Surgery notes
        for s in _store_list(hid, "surgeries"):
            for field in ["team","duration","findings","complications","outcome"]:
                enc_key = f"{field}_encrypted"
                if field in s and enc_key not in s:
                    s[enc_key] = FIELD_CRYPTO.encrypt_data(str(s[field]), hid, field, "surgery")
                    del s[field]
                    changed = True

        # Imaging
        for i in _store_list(hid, "imaging"):
            for field in ["region","findings","impression"]:
                enc_key = f"{field}_encrypted"
                if field in i and enc_key not in i:
                    i[enc_key] = FIELD_CRYPTO.encrypt_data(str(i[field]), hid, field, "imaging")
                    del i[field]
                    changed = True

    if changed:
        save_database()

_migrate_encrypt_at_rest()

def audit(action, category, detail="", result="success"):
    hid = session.get("hospital_id","?")
    logs = _store_list(hid, "audit_log")

    def _canon(entry: dict) -> bytes:
        return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def _audit_hash(prev_hash: str, entry: dict) -> str:
        h = hashlib.sha256()
        h.update(_canon(entry))
        h.update((prev_hash or "").encode("ascii", errors="ignore"))
        return h.hexdigest()

    def _backfill_chain():
        prev = "0" * 64
        changed = False
        for e in logs:
            if isinstance(e, dict) and "hash" in e and "prev_hash" in e:
                prev = str(e.get("hash") or prev)
                continue
            if not isinstance(e, dict):
                continue
            base = {k: v for k, v in e.items() if k not in ("hash", "prev_hash")}
            e["prev_hash"] = prev
            e["hash"] = _audit_hash(prev, base)
            prev = e["hash"]
            changed = True
        return changed

    if _backfill_chain() and ENCRYPT_AT_REST:
        save_database()

    prev_hash = str(logs[-1].get("hash") if logs else ("0" * 64))
    base_entry = {
        "id": rid(),
        "time": now(),
        "user": session.get("user_name","System"),
        "action": action,
        "category": category,
        "detail": detail,
        "result": result,
        "proof": "0x" + os.urandom(6).hex(),
    }
    logs.append({**base_entry, "prev_hash": prev_hash, "hash": _audit_hash(prev_hash, base_entry)})
    if ENCRYPT_AT_REST:
        save_database()

# ─────────────────────────────────────────────
#  AUTH DECORATORS
# ─────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def wrap(*a,**kw):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return f(*a,**kw)
    return wrap

def admin_required(f):
    @wraps(f)
    def wrap(*a,**kw):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            flash("Admin access required.","error")
            return redirect(url_for("dashboard"))
        return f(*a,**kw)
    return wrap

def permission_required(perm):
    def decorator(f):
        @wraps(f)
        def wrap(*a,**kw):
            if not session.get("logged_in"):
                return redirect(url_for("login"))
            perms = session.get("permissions",[])
            if session.get("role") != "admin" and perm not in perms:
                flash(f"You don't have permission to access {perm}.","error")
                return redirect(url_for("dashboard"))
            return f(*a,**kw)
        return wrap
    return decorator

# ─────────────────────────────────────────────
#  LOGIN / LOGOUT
# ─────────────────────────────────────────────

@app.route("/", methods=["GET","POST"])
@app.route("/login", methods=["GET","POST"])
def login():
    if session.get("logged_in"):
        return redirect(url_for("dashboard"))
    error = None
    if request.method == "POST":
        hid      = request.form.get("hospital_id","").lower()
        email    = request.form.get("email","").lower().strip()
        password = request.form.get("password","")

        if hid not in HOSPITALS:
            error = "Please select a valid hospital."
        else:
            domain = HOSPITALS[hid]["domain"]
            if not email.endswith("@"+domain):
                error = f"Email must end with @{domain} for this institution."
            else:
                username = email.split("@")[0]

                if username == "admin":
                    if not _check_password(password, ADMIN_PW_HASH):
                        error = "Invalid admin password."
                    else:
                        if APP_CRYPTO_MODE == "rsa":
                            rsa_sys = RSAOnlySystem(rsa_bits=RSA_BITS)
                            pub_key, priv_key, ciphertext = rsa_sys.setup_secure_channel()
                            session_fp = hashlib.sha256(pub_key.get("public_pem", "").encode()).hexdigest()
                        else:
                            # Real PQC key exchange on login
                            pqc = PQCHomomorphicSystem()
                            pub_key, priv_key, ciphertext = pqc.setup_secure_channel()
                            he_pub, he_priv = pqc.setup_homomorphic_encryption()
                            # Create fingerprints from public keys
                            session_fp = hashlib.sha256(str(pub_key).encode()).hexdigest()
                        session.update({
                            "logged_in":True,"role":"admin",
                            "hospital_id":hid,"hospital_name":HOSPITALS[hid]["name"],
                            "hospital_short":HOSPITALS[hid]["short"],
                            "hospital_domain":HOSPITALS[hid]["domain"],
                            "user_name":"Hospital Admin","user_email":email,
                            "user_id":0,"user_dept":"Administration",
                            "permissions":["patients","labs","imaging","prescriptions","surgery","billing","staff"],
                            "session_key_fp":session_fp,
                            "crypto_mode": APP_CRYPTO_MODE,
                            "rsa_bits": (RSA_BITS if APP_CRYPTO_MODE == "rsa" else None),
                            "he_modulus_bits": (pqc.he.key_size if APP_CRYPTO_MODE != "rsa" else None),
                            "pqc_kem": (pub_key.get("kem") if APP_CRYPTO_MODE != "rsa" else None),
                            "bulk_cipher": "AES-256-GCM",
                            "transport": ("https" if request.is_secure else "http"),
                            "login_time":now(),
                        })
                        audit("LOGIN","Auth","Admin login")
                        if APP_CRYPTO_MODE == "rsa":
                            flash(f"Secure session established — RSA-{RSA_BITS} key exchange complete.","success")
                        else:
                            flash("Secure session established — ML-KEM key exchange complete.","success")
                        return redirect(url_for("dashboard"))
                else:
                    # Look up staff in database
                    emp = db.get_staff(hid, email=username)
                    if not emp:
                        error = "No staff member found with this email."
                    elif not _check_password(password, emp.get("password_hash") or emp.get("pw")):
                        error = "Invalid password."
                    elif emp.get("status") != "active":
                        error = "Account deactivated. Contact your administrator."
                    else:
                        if APP_CRYPTO_MODE == "rsa":
                            rsa_sys = RSAOnlySystem(rsa_bits=RSA_BITS)
                            pub_key, priv_key, ciphertext = rsa_sys.setup_secure_channel()
                            session_fp = hashlib.sha256(pub_key.get("public_pem", "").encode()).hexdigest()
                        else:
                            pqc = PQCHomomorphicSystem()
                            pub_key, priv_key, ciphertext = pqc.setup_secure_channel()
                            he_pub, he_priv = pqc.setup_homomorphic_encryption()
                            # Create fingerprints from public keys
                            session_fp = hashlib.sha256(str(pub_key).encode()).hexdigest()
                        session.update({
                            "logged_in":True,"role":"staff",
                            "hospital_id":hid,"hospital_name":HOSPITALS[hid]["name"],
                            "hospital_short":HOSPITALS[hid]["short"],
                            "hospital_domain":HOSPITALS[hid]["domain"],
                            "user_name":emp["name"],"user_email":email,
                            "user_id":emp.get("id",0),"user_dept":emp.get("dept",""),
                            "user_role":emp.get("role","Staff"),"permissions":emp.get("permissions",[]),
                            "session_key_fp":session_fp,
                            "crypto_mode": APP_CRYPTO_MODE,
                            "rsa_bits": (RSA_BITS if APP_CRYPTO_MODE == "rsa" else None),
                            "he_modulus_bits": (pqc.he.key_size if APP_CRYPTO_MODE != "rsa" else None),
                            "pqc_kem": (pub_key.get("kem") if APP_CRYPTO_MODE != "rsa" else None),
                            "bulk_cipher": "AES-256-GCM",
                            "transport": ("https" if request.is_secure else "http"),
                            "login_time":now(),
                        })
                        audit("LOGIN","Auth",f"{emp['name']} login")
                        if APP_CRYPTO_MODE == "rsa":
                            flash(f"Welcome back, {emp['name']}. Classic RSA session active.","success")
                        else:
                            flash(f"Welcome back, {emp['name']}. Quantum-secure session active.","success")
                        return redirect(url_for("dashboard"))

    if APP_CRYPTO_MODE == "rsa":
        tagline = "Classic RSA-secured patient data management"
        crypto_footer_title = f"RSA-{RSA_BITS} (Classic Cryptography)"
        crypto_footer_subtitle = "For comparison only; not quantum-safe"
    else:
        tagline = "Quantum-secure patient data management"
        crypto_footer_title = "ML-KEM Post-Quantum Cryptography"
        crypto_footer_subtitle = "NIST FIPS 203 (ML-KEM) key establishment"

    return render_template(
        "login.html",
        hospitals=HOSPITALS,
        error=error,
        tagline=tagline,
        crypto_footer_title=crypto_footer_title,
        crypto_footer_subtitle=crypto_footer_subtitle,
    )

@app.route("/logout")
def logout():
    audit("LOGOUT","Auth","User logged out")
    session.clear()
    return redirect(url_for("login"))

# ─────────────────────────────────────────────
#  DASHBOARD
# ─────────────────────────────────────────────

@app.route("/dashboard")
@login_required
def dashboard():
    hid = session["hospital_id"]
    patients  = _store_list(hid, "patients")
    labs      = _store_list(hid, "labs")
    rx        = _store_list(hid, "prescriptions")
    surgeries = _store_list(hid, "surgeries")
    audit_entries = _store_list(hid, "audit_log")
    can_view_patients = has_perm("patients")

    stats = {
        "patients": len(patients),
        "admitted": len([p for p in patients if p["status"]=="admitted"]),
        "labs":     len(labs),
        "rx":       len(rx),
        "surgeries":len(surgeries),
        "staff":    len([s for s in db.get_staff(hid) if s.get("status") == "active"]),
    }
    recent_audit = list(reversed(audit_entries))[:8]
    recent_patients = list(reversed(patients))[:5]
    if ENCRYPT_AT_REST and can_view_patients:
        recent_patients = [
            _dec_fields(p, hid, ["phone","address","diagnosis","notes"], session.get("permissions", []))
            for p in recent_patients
        ]
    elif not can_view_patients:
        # Mask for users without patient access; avoid leaking details and avoid template Undefined errors.
        recent_patients = [{"id": p.get("id",""), "name": p.get("name","")} for p in recent_patients]
    return render_template("dashboard.html", stats=stats,
                           recent_audit=recent_audit,
                           recent_patients=recent_patients,
                           can_view_patients=can_view_patients)

# ─────────────────────────────────────────────
#  PATIENTS
# ─────────────────────────────────────────────

@app.route("/patients")
@login_required
def patients():
    hid = session["hospital_id"]
    q = (request.args.get("q", "") or "").strip().lower()
    page = int(request.args.get("page", "1") or 1)
    page = page if page > 0 else 1
    per_page = 20
    pts = list(_store_list(hid, "patients"))
    can_view_patients = has_perm("patients")

    ordered = list(reversed(pts))
    view_pts = ordered if can_view_patients else [{"id": p.get("id",""), "name": p.get("name","")} for p in ordered]

    if q:
        def _safe(s): return (s or "").lower()
        # Search only over non-sensitive fields to avoid decrypting the entire dataset.
        view_pts = [p for p in view_pts if q in _safe(p.get("name", "")) or q in _safe(p.get("id", ""))]

    total = len(view_pts)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    start = (page - 1) * per_page
    end = start + per_page
    page_pts = view_pts[start:end]

    if can_view_patients and ENCRYPT_AT_REST:
        # Decrypt only the current page for rendering; encrypted-at-rest remains in db.
        page_pts = [
            _dec_fields(p, hid, ["phone","address","diagnosis","notes"], session.get("permissions", []))
            for p in page_pts
        ]

    return render_template(
        "patients.html",
        patients=page_pts,
        q=q,
        can_view_patients=can_view_patients,
        page=page,
        pages=pages,
        total=total,
        per_page=per_page,
    )

@app.route("/patients/add", methods=["GET","POST"])
@login_required
@permission_required("patients")
def add_patient():
    if request.method == "POST":
        f = request.form
        hid = session["hospital_id"]
        patient_id = pid()
        name = (f.get("name") or "").strip()
        age = (f.get("age") or "").strip()
        gender = (f.get("gender") or "").strip()
        diagnosis = (f.get("diagnosis") or "").strip()
        if not name:
            return _bad_request_redirect("add_patient", "Patient name is required.")
        if not age:
            return _bad_request_redirect("add_patient", "Patient age is required.")
        if not gender:
            return _bad_request_redirect("add_patient", "Patient gender is required.")
        if not diagnosis:
            return _bad_request_redirect("add_patient", "Diagnosis is required.")
        patient_plain = {
            "id":          patient_id,
            "name":        name,
            "age":         age,
            "gender":      gender,
            "blood":       f.get("blood","Unknown"),
            "phone":       f.get("phone",""),
            "address":     f.get("address",""),
            "admitted":    today(),
            "diagnosis":   diagnosis,
            "status":      f.get("status","admitted"),
            "ward":        f.get("ward","General"),
            "notes":       f.get("notes",""),
            "added_by":    session["user_name"],
            "added_at":    now(),
        }

        # Optional attachment: encrypt to disk (supports large files).
        try:
            file = request.files.get("attachment")
            if file and getattr(file, "filename", ""):
                rel = os.path.join(APP_CRYPTO_MODE, hid, patient_id, f"{uuid.uuid4().hex}.bin").replace("\\", "/")
                out_path = os.path.join(_ATTACH_DIR, rel)
                os.makedirs(os.path.dirname(out_path), exist_ok=True)
                blob_payload, size_bytes = FIELD_CRYPTO.encrypt_blob_to_file(
                    file.stream,
                    out_path=out_path,
                    blob_relpath=rel,
                    hospital_id=hid,
                    field_name="attachment_data",
                    permission_level="patients",
                    max_bytes=_MAX_UPLOAD_MB * 1024 * 1024,
                )
                patient_plain["attachment_blob"] = blob_payload
                patient_plain["attachment_meta"] = {
                    "filename": (file.filename or "attachment").strip(),
                    "content_type": (file.mimetype or "application/octet-stream").strip(),
                    "size_bytes": int(size_bytes),
                }
        except ValueError:
            flash(f"Attachment too large (max {_MAX_UPLOAD_MB} MB).", "error")
            return redirect(url_for("add_patient"))
        except Exception:
            # Best-effort: if attachment handling fails, continue without attachment.
            pass

        try:
            if ENCRYPT_AT_REST:
                patient = PATIENT_MODEL.to_encrypted_dict(hid, patient_plain, permission_level="patients")
                _store_list(hid, "patients").append(patient)
                save_database()
            else:
                _store_list(hid, "patients").append(patient_plain)

            audit("ADD","Patients", f"Added patient {patient_plain['name']} ({patient_plain['id']})")
            flash(f"Patient {patient_plain['name']} added and encrypted successfully.","success")
            return redirect(url_for("patient_detail", patient_id=patient_plain["id"]))
        except Exception as e:
            print(f"ERROR in add_patient: {str(e)}")
            import traceback
            traceback.print_exc()
            flash(f"Error adding patient: {str(e)}", "error")
            return redirect(url_for("add_patient"))
    return render_template("add_patient.html", max_upload_mb=_MAX_UPLOAD_MB)

@app.route("/patients/<patient_id>")
@login_required
def patient_detail(patient_id):
    hid = session["hospital_id"]
    patient = next((p for p in _store_list(hid, "patients") if p["id"]==patient_id), None)
    if not patient: abort(404)

    perms = session.get("permissions", [])
    can_view_patients = has_perm("patients")
    can_view_labs = has_perm("labs")
    can_view_rx = has_perm("prescriptions")
    can_view_surgery = has_perm("surgery")
    can_view_imaging = has_perm("imaging")

    all_labs  = [l for l in _store_list(hid, "labs") if l["patient_id"]==patient_id]
    all_rx    = [r for r in _store_list(hid, "prescriptions") if r["patient_id"]==patient_id]
    all_sx    = [s for s in _store_list(hid, "surgeries") if s["patient_id"]==patient_id]
    all_img   = [i for i in _store_list(hid, "imaging") if i["patient_id"]==patient_id]

    labs = all_labs if can_view_labs else []
    rx = all_rx if can_view_rx else []
    sx = all_sx if can_view_surgery else []
    img = all_img if can_view_imaging else []

    if not can_view_patients:
        # Mask patient details for users without access.
        patient = {
            "id": patient.get("id",""),
            "name": patient.get("name",""),
            "status": patient.get("status",""),
            "ward": patient.get("ward",""),
            "admitted": patient.get("admitted",""),
            "added_by": patient.get("added_by",""),
            "added_at": patient.get("added_at",""),
            "age": "—",
            "gender": "—",
            "blood": "—",
            "diagnosis": "Restricted",
            "phone": "",
            "address": "",
            "notes": "",
        }
    elif ENCRYPT_AT_REST:
        patient = _dec_fields(patient, hid, ["phone","address","diagnosis","notes"], perms)

    if ENCRYPT_AT_REST:
        if can_view_labs:
            labs = [_dec_fields(l, hid, ["result","notes"], perms) for l in labs]
        if can_view_rx:
            rx = [_dec_fields(r, hid, ["dose","duration","instructions"], perms) for r in rx]
        if can_view_surgery:
            sx = [_dec_fields(s, hid, ["team","duration","findings","complications","outcome"], perms) for s in sx]
        if can_view_imaging:
            img = [_dec_fields(i, hid, ["region","findings","impression"], perms) for i in img]

    audit("VIEW","Patients",f"Viewed patient {patient.get('name','')}")
    return render_template("patient_detail.html",
                           patient=patient,
                           labs=labs, rx=rx, sx=sx, img=img,
                           labs_count=len(all_labs),
                           rx_count=len(all_rx),
                           sx_count=len(all_sx),
                           img_count=len(all_img),
                           can_view_patients=can_view_patients,
                           can_view_labs=can_view_labs,
                           can_view_rx=can_view_rx,
                           can_view_surgery=can_view_surgery,
                           can_view_imaging=can_view_imaging)

@app.route("/patients/<patient_id>/attachment")
@login_required
@permission_required("patients")
def patient_attachment(patient_id):
    hid = session["hospital_id"]
    patient = next((p for p in _store_list(hid, "patients") if p.get("id") == patient_id), None)
    if not patient:
        abort(404)
    if not patient.get("attachment_blob") or not patient.get("attachment_meta"):
        abort(404)

    perms = session.get("permissions", [])
    blob = patient.get("attachment_blob") or {}
    rel = (blob.get("blob_relpath") or "").strip().replace("\\", "/").lstrip("/")
    if not rel:
        abort(404)
    root = Path(_ATTACH_DIR).resolve()
    in_path = (root / rel).resolve()
    if root != in_path and root not in in_path.parents:
        abort(404)
    if not in_path.exists():
        abort(404)

    it = FIELD_CRYPTO.decrypt_blob_iter(
        blob,
        in_path=in_path,
        hospital_id=hid,
        field_name="attachment_data",
        user_permissions=perms,
    )
    if not it:
        abort(403)

    meta = patient.get("attachment_meta") or {}
    filename = secure_filename((meta.get("filename") or "attachment").strip()) or "attachment"
    content_type = (meta.get("content_type") or "application/octet-stream").strip()
    if "\r" in content_type or "\n" in content_type:
        content_type = "application/octet-stream"

    inline = request.args.get("inline", "").strip().lower() in ("1", "true", "yes", "on")
    disp = "inline" if inline else "attachment"
    audit("DOWNLOAD","Patients",f"Downloaded attachment for {patient_id}")
    headers = {
        "Content-Type": content_type,
        "Content-Disposition": f"{disp}; filename=\"{filename}\"",
        "X-Content-Type-Options": "nosniff",
    }
    try:
        headers["Content-Length"] = str(in_path.stat().st_size)
    except Exception:
        pass
    return Response(stream_with_context(it), headers=headers)

@app.route("/patients/<patient_id>/edit", methods=["GET","POST"])
@login_required
@permission_required("patients")
def edit_patient(patient_id):
    hid = session["hospital_id"]
    patient = next((p for p in _store_list(hid, "patients") if p["id"]==patient_id), None)
    if not patient: abort(404)

    if APP_CRYPTO_MODE == "pqc":
        patient_view = _dec_fields(patient, hid, ["phone","address","diagnosis","notes"], session.get("permissions", []))
    else:
        patient_view = patient

    if request.method == "POST":
        f = request.form
        name = (f.get("name") or "").strip()
        age = (f.get("age") or "").strip()
        gender = (f.get("gender") or "").strip()
        if not name or not age or not gender:
            flash("Name, age, and gender are required.", "error")
            resp = redirect(url_for("edit_patient", patient_id=patient_id))
            resp.status_code = 400
            return resp
        # Update non-sensitive fields directly.
        patient.update({
            "name":      name,
            "age":       age,
            "gender":    gender,
            "blood":     f.get("blood","Unknown"),
            "status":    f.get("status","admitted"),
            "ward":      f.get("ward","General"),
        })

        if ENCRYPT_AT_REST:
            updated_sensitive = {
                "phone":     f.get("phone",""),
                "address":   f.get("address",""),
                "diagnosis": f.get("diagnosis",""),
                "notes":     f.get("notes",""),
            }
            patient.update(_enc_fields(updated_sensitive, hid, ["phone","address","diagnosis","notes"], "patients"))
            save_database()
        else:
            patient.update({
                "phone":     f.get("phone",""),
                "address":   f.get("address",""),
                "diagnosis": f.get("diagnosis",""),
                "notes":     f.get("notes",""),
            })

        audit("EDIT","Patients",f"Updated patient {patient.get('name','')}")
        flash("Patient record updated and re-encrypted.","success")
        return redirect(url_for("patient_detail", patient_id=patient_id))
    return render_template("edit_patient.html", patient=patient_view)

@app.route("/patients/<patient_id>/discharge", methods=["POST"])
@login_required
@permission_required("patients")
def discharge_patient(patient_id):
    hid = session["hospital_id"]
    patient = next((p for p in _store_list(hid, "patients") if p["id"]==patient_id), None)
    if patient:
        patient["status"] = "discharged"
        patient["discharged_at"] = now()
        if ENCRYPT_AT_REST:
            save_database()
        audit("DISCHARGE","Patients",f"Discharged {patient['name']}")
        flash(f"{patient['name']} has been discharged.","success")
    return redirect(url_for("patient_detail", patient_id=patient_id))

# ─────────────────────────────────────────────
#  LAB RESULTS
# ─────────────────────────────────────────────

@app.route("/labs")
@login_required
@permission_required("labs")
def labs():
    hid  = session["hospital_id"]
    data = list(reversed(_store_list(hid, "labs")))
    if ENCRYPT_AT_REST:
        data = [_dec_fields(l, hid, ["result","notes"], session.get("permissions", [])) for l in data]
    return render_template("labs.html", labs=data)

@app.route("/labs/add", methods=["GET","POST"])
@login_required
@permission_required("labs")
def add_lab():
    hid = session["hospital_id"]
    if request.method == "POST":
        f  = request.form
        pid_sel = f.get("patient_id","")
        patient = next((p for p in _store_list(hid, "patients") if p["id"]==pid_sel), None)
        test = (f.get("test") or "").strip()
        result = (f.get("result") or "").strip()
        if not test or not result:
            return _bad_request_redirect("add_lab", "Test and result are required.")
        lab_plain = {
            "id":           rid(),
            "patient_id":   pid_sel,
            "patient_name": patient["name"] if patient else f.get("patient_name","Unknown"),
            "test":         test,
            "result":       result,
            "status":       f.get("status","completed"),
            "ordered_by":   session["user_name"],
            "date":         today(),
            "notes":        f.get("notes",""),
            "enc_proof":    "0x"+os.urandom(4).hex(),
        }

        if ENCRYPT_AT_REST:
            lab = _enc_fields(lab_plain, hid, ["result","notes"], "labs")
            _store_list(hid, "labs").append(lab)
            save_database()
        else:
            _store_list(hid, "labs").append(lab_plain)

        audit("ADD","Lab Results",f"Added {lab_plain['test']} for {lab_plain['patient_name']}")
        flash(f"Lab result added and homomorphically encrypted.","success")
        return redirect(url_for("labs"))
    patients_list = _store_list(hid, "patients")
    return render_template("add_lab.html", patients=patients_list)

# ─────────────────────────────────────────────
#  PRESCRIPTIONS
# ─────────────────────────────────────────────

@app.route("/prescriptions")
@login_required
@permission_required("prescriptions")
def prescriptions():
    hid  = session["hospital_id"]
    data = list(reversed(_store_list(hid, "prescriptions")))
    if ENCRYPT_AT_REST:
        data = [_dec_fields(r, hid, ["dose","duration","instructions"], session.get("permissions", [])) for r in data]
    return render_template("prescriptions.html", prescriptions=data)

@app.route("/prescriptions/add", methods=["GET","POST"])
@login_required
@permission_required("prescriptions")
def add_prescription():
    hid = session["hospital_id"]
    if request.method == "POST":
        f       = request.form
        pid_sel = f.get("patient_id","")
        patient = next((p for p in _store_list(hid, "patients") if p["id"]==pid_sel), None)
        drug = (f.get("drug") or "").strip()
        dose = (f.get("dose") or "").strip()
        duration = (f.get("duration") or "").strip()
        if not drug or not dose or not duration:
            return _bad_request_redirect("add_prescription", "Drug, dose, and duration are required.")
        rx_plain = {
            "id":            rid(),
            "patient_id":    pid_sel,
            "patient_name":  patient["name"] if patient else f.get("patient_name","Unknown"),
            "drug":          drug,
            "dose":          dose,
            "duration":      duration,
            "instructions":  f.get("instructions",""),
            "prescribed_by": session["user_name"],
            "date":          today(),
            "status":        "active",
            "enc_proof":     "0x"+os.urandom(4).hex(),
        }

        if ENCRYPT_AT_REST:
            rx = _enc_fields(rx_plain, hid, ["dose","duration","instructions"], "prescriptions")
            _store_list(hid, "prescriptions").append(rx)
            save_database()
        else:
            _store_list(hid, "prescriptions").append(rx_plain)

        audit("ADD","Prescriptions",f"Prescribed {rx_plain['drug']} for {rx_plain['patient_name']}")
        flash(f"Prescription for {rx_plain['drug']} encrypted and stored.","success")
        return redirect(url_for("prescriptions"))
    patients_list = _store_list(hid, "patients")
    return render_template("add_prescription.html", patients=patients_list)

# ─────────────────────────────────────────────
#  SURGERY NOTES
# ─────────────────────────────────────────────

@app.route("/surgery")
@login_required
@permission_required("surgery")
def surgery():
    hid  = session["hospital_id"]
    data = list(reversed(_store_list(hid, "surgeries")))
    if ENCRYPT_AT_REST:
        data = [
            _dec_fields(s, hid, ["team","duration","findings","complications","outcome"], session.get("permissions", []))
            for s in data
        ]
    return render_template("surgery.html", surgeries=data)

@app.route("/surgery/add", methods=["GET","POST"])
@login_required
@permission_required("surgery")
def add_surgery():
    hid = session["hospital_id"]
    if request.method == "POST":
        f       = request.form
        pid_sel = f.get("patient_id","")
        patient = next((p for p in _store_list(hid, "patients") if p["id"]==pid_sel), None)
        procedure = (f.get("procedure") or "").strip()
        if not procedure:
            return _bad_request_redirect("add_surgery", "Procedure is required.")
        note_plain = {
            "id":           rid(),
            "patient_id":   pid_sel,
            "patient_name": patient["name"] if patient else f.get("patient_name","Unknown"),
            "procedure":    procedure,
            "surgeon":      session["user_name"],
            "team":         f.get("team",""),
            "duration":     f.get("duration",""),
            "anesthesia":   f.get("anesthesia","General"),
            "findings":     f.get("findings",""),
            "complications":f.get("complications","None"),
            "outcome":      f.get("outcome",""),
            "date":         today(),
            "enc_proof":    "0x"+os.urandom(4).hex(),
        }

        if ENCRYPT_AT_REST:
            note = _enc_fields(note_plain, hid, ["team","duration","findings","complications","outcome"], "surgery")
            _store_list(hid, "surgeries").append(note)
            save_database()
        else:
            _store_list(hid, "surgeries").append(note_plain)

        audit("ADD","Surgery Notes",f"Surgery note: {note_plain['procedure']} for {note_plain['patient_name']}")
        flash(f"Surgery note for {note_plain['procedure']} encrypted and saved.","success")
        return redirect(url_for("surgery"))
    patients_list = _store_list(hid, "patients")
    return render_template("add_surgery.html", patients=patients_list)

# ─────────────────────────────────────────────
#  IMAGING
# ─────────────────────────────────────────────

@app.route("/imaging")
@login_required
@permission_required("imaging")
def imaging():
    hid  = session["hospital_id"]
    data = list(reversed(_store_list(hid, "imaging")))
    if ENCRYPT_AT_REST:
        data = [_dec_fields(i, hid, ["region","findings","impression"], session.get("permissions", [])) for i in data]
    return render_template("imaging.html", imaging=data)

@app.route("/imaging/add", methods=["GET","POST"])
@login_required
@permission_required("imaging")
def add_imaging():
    hid = session["hospital_id"]
    if request.method == "POST":
        f       = request.form
        pid_sel = f.get("patient_id","")
        patient = next((p for p in _store_list(hid, "patients") if p["id"]==pid_sel), None)
        img_type = (f.get("type") or "").strip()
        findings = (f.get("findings") or "").strip()
        if not img_type or not findings:
            return _bad_request_redirect("add_imaging", "Imaging type and findings are required.")
        img_plain = {
            "id":           rid(),
            "patient_id":   pid_sel,
            "patient_name": patient["name"] if patient else f.get("patient_name","Unknown"),
            "type":         img_type,
            "region":       f.get("region",""),
            "findings":     findings,
            "impression":   f.get("impression",""),
            "ordered_by":   f.get("ordered_by",session["user_name"]),
            "radiologist":  session["user_name"],
            "date":         today(),
            "enc_proof":    "0x"+os.urandom(4).hex(),
        }

        if ENCRYPT_AT_REST:
            img = _enc_fields(img_plain, hid, ["region","findings","impression"], "imaging")
            _store_list(hid, "imaging").append(img)
            save_database()
        else:
            _store_list(hid, "imaging").append(img_plain)

        audit("ADD","Imaging",f"Added {img_plain['type']} for {img_plain['patient_name']}")
        flash("Imaging report encrypted and stored.","success")
        return redirect(url_for("imaging"))
    patients_list = _store_list(hid, "patients")
    return render_template("add_imaging.html", patients=patients_list)

# ─────────────────────────────────────────────
#  ADMIN — STAFF MANAGEMENT
# ─────────────────────────────────────────────

@app.route("/admin/staff")
@login_required
@admin_required
def admin_staff():
    hid   = session["hospital_id"]
    staff = db.get_staff(hid)
    return render_template("admin_staff.html", staff=staff)

@app.route("/admin/staff/add", methods=["GET","POST"])
@login_required
@admin_required
def admin_add_staff():
    hid = session["hospital_id"]
    if request.method == "POST":
        f = request.form
        perms = request.form.getlist("permissions")
        name = (f.get("name") or "").strip()
        email = (f.get("email") or "").strip()
        role = (f.get("role") or "").strip()
        dept = (f.get("dept") or "").strip()
        if not name or not email or not role or not dept:
            return _bad_request_redirect("admin_add_staff", "Name, email, role, and department are required.")
        
        # Create and add new staff member to database
        new_staff = StaffMember(
            hospital_id=hid,
            name=name,
            email=email,
            role=role,
            dept=dept,
            password_hash=_hash_password(f.get("password", _DEFAULT_STAFF_PASSWORD)),
            permissions=perms
        )
        db.add_staff(hid, new_staff)
        save_database()  # Persist to disk
        
        audit("ADD","Staff Management",f"Added staff {new_staff.name}")
        flash(f"{new_staff.name} added. They can login at {new_staff.email}@{HOSPITALS[hid]['domain']}","success")
        return redirect(url_for("admin_staff"))
    return render_template("admin_add_staff.html")

@app.route("/admin/staff/<int:staff_id>/permissions", methods=["GET","POST"])
@login_required
@admin_required
def admin_edit_permissions(staff_id):
    hid    = session["hospital_id"]
    member = next((s for s in db.get_staff(hid) if s.get("id")==staff_id), None)
    if not member: abort(404)
    if request.method == "POST":
        # Update permissions in database
        member["permissions"] = request.form.getlist("permissions")
        member["status"]      = request.form.get("status","active")
        save_database()  # Persist to disk
        
        audit("EDIT","Staff Management",f"Updated permissions for {member['name']}")
        flash(f"Permissions updated for {member['name']}.","success")
        return redirect(url_for("admin_staff"))
    return render_template("admin_edit_permissions.html", member=member)

# ─────────────────────────────────────────────
#  ADMIN — KEY MANAGEMENT (KMS)
# ─────────────────────────────────────────────

@app.route("/admin/keys")
@login_required
@admin_required
def admin_keys():
    hid = session["hospital_id"]
    kem_name = os.environ.get("MEDVAULT_PQC_KEM", "ml_kem_768").strip().lower()
    ks = _admin_keystore()

    master_keys = ks.list_keys(None, "master", "RAW-32")
    perms = ["patients", "labs", "prescriptions", "surgery", "imaging"]
    rsa_keys = {p: ks.list_keys(hid, f"rsa_wrap:{p}", f"RSA-{RSA_BITS}") for p in perms}
    pqc_keys = {p: ks.list_keys(hid, f"pqc_kem:{p}", kem_name) for p in perms}

    return render_template(
        "admin_keys.html",
        kem_name=kem_name,
        master_keys=master_keys,
        perms=perms,
        rsa_keys=rsa_keys,
        pqc_keys=pqc_keys,
        reencrypt_status=_reencrypt_status,
    )


@app.route("/admin/keys/rotate", methods=["POST"])
@login_required
@admin_required
def admin_rotate_key():
    _require_admin_reconfirm()
    hid = session["hospital_id"]
    purpose = (request.form.get("purpose") or "").strip().lower()
    kem_name = (request.form.get("kem") or os.environ.get("MEDVAULT_PQC_KEM", "ml_kem_768")).strip().lower()
    perm = (request.form.get("perm") or "patients").strip().lower()

    ks = _admin_keystore()
    try:
        if purpose == "master":
            ks.rotate_master_key()
            audit("ROTATE", "Key Management", "Rotated master key")
            flash("Master key rotated.", "success")
        elif purpose == "rsa_wrap":
            ks.rotate_rsa_wrap_key(hid, rsa_bits=RSA_BITS, purpose=f"rsa_wrap:{perm}")
            audit("ROTATE", "Key Management", f"Rotated RSA wrap key for {hid} ({perm})")
            flash(f"RSA wrap key rotated (RSA-{RSA_BITS}, {perm}).", "success")
        elif purpose == "pqc_kem":
            ks.rotate_pqc_kem_keypair(hid, kem_name, purpose=f"pqc_kem:{perm}")
            audit("ROTATE", "Key Management", f"Rotated PQC KEM key for {hid} ({kem_name}, {perm})")
            flash(f"PQC KEM key rotated ({kem_name}, {perm}).", "success")
        else:
            abort(400)
    except Exception as e:
        flash(f"Key rotation failed: {e}", "danger")

    return redirect(url_for("admin_keys"))


@app.route("/admin/keys/revoke", methods=["POST"])
@login_required
@admin_required
def admin_revoke_key():
    _require_admin_reconfirm()
    key_id = (request.form.get("key_id") or "").strip()
    if not key_id:
        abort(400)
    ks = _admin_keystore()
    try:
        ks.revoke_key(key_id)
        audit("REVOKE", "Key Management", f"Revoked key {key_id}")
        flash("Key revoked.", "success")
    except Exception as e:
        flash(f"Key revocation failed: {e}", "danger")
    return redirect(url_for("admin_keys"))


@app.route("/admin/keys/reencrypt", methods=["POST"])
@login_required
@admin_required
def admin_reencrypt():
    _require_admin_reconfirm()
    # Run once, synchronously (best-effort).
    with db_lock:
        stats = reencrypt_db_inplace(db)
    _reencrypt_status["last_run"] = datetime.now().isoformat()
    _reencrypt_status["last_stats"] = stats
    if stats.get("payloads_updated", 0) > 0:
        save_database()
        audit("REENCRYPT", "Key Management", f"Upgraded {stats.get('payloads_updated')} payload(s)")
        flash(f"Re-encryption complete: {stats.get('payloads_updated')} updated.", "success")
    else:
        flash("Re-encryption complete: nothing to update.", "success")
    return redirect(url_for("admin_keys"))

# ─────────────────────────────────────────────
#  ADMIN — AUDIT LOG
# ─────────────────────────────────────────────

@app.route("/admin/audit")
@login_required
@admin_required
def admin_audit():
    hid  = session["hospital_id"]
    raw_logs = _store_list(hid, "audit_log")

    def _canon(entry: dict) -> bytes:
        return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def _hash(prev_hash: str, entry: dict) -> str:
        h = hashlib.sha256()
        h.update(_canon(entry))
        h.update((prev_hash or "").encode("ascii", errors="ignore"))
        return h.hexdigest()

    prev_expected = "0" * 64
    log_ok: dict[str, bool | None] = {}
    integrity_ok = True
    first_bad_id = None
    head_hash = prev_expected

    for e in raw_logs:
        if not isinstance(e, dict):
            integrity_ok = False
            continue
        entry_id = str(e.get("id", ""))
        stored_hash = e.get("hash")
        stored_prev = e.get("prev_hash")
        if not stored_hash or not stored_prev:
            log_ok[entry_id] = None
            integrity_ok = False
            continue

        base = {k: v for k, v in e.items() if k not in ("hash", "prev_hash")}
        expected_hash = _hash(prev_expected, base)
        ok = (str(stored_prev) == prev_expected) and (str(stored_hash) == expected_hash)
        log_ok[entry_id] = ok
        if not ok and first_bad_id is None:
            first_bad_id = entry_id
        integrity_ok = integrity_ok and ok
        prev_expected = expected_hash
        head_hash = expected_hash

    logs = list(reversed(raw_logs))
    return render_template(
        "admin_audit.html",
        logs=logs,
        integrity_ok=integrity_ok,
        head_hash=head_hash,
        first_bad_id=first_bad_id,
        log_ok=log_ok,
    )


@app.route("/admin/audit/export")
@login_required
@admin_required
def admin_audit_export():
    """
    Export audit logs as a verifiable bundle:
    - includes the hash chain (prev_hash/hash per entry)
    - includes an Ed25519 signature over (hid, count, head_hash, exported_at)
    """
    hid = session["hospital_id"]
    raw_logs = _store_list(hid, "audit_log")

    def _canon(entry: dict) -> bytes:
        return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def _hash(prev_hash: str, entry: dict) -> str:
        h = hashlib.sha256()
        h.update(_canon(entry))
        h.update((prev_hash or "").encode("ascii", errors="ignore"))
        return h.hexdigest()

    prev_expected = "0" * 64
    head_hash = prev_expected
    verified = True
    for e in raw_logs:
        if not isinstance(e, dict):
            verified = False
            break
        stored_hash = e.get("hash")
        stored_prev = e.get("prev_hash")
        if not stored_hash or not stored_prev:
            verified = False
            break
        base = {k: v for k, v in e.items() if k not in ("hash", "prev_hash")}
        expected_hash = _hash(prev_expected, base)
        ok = (str(stored_prev) == prev_expected) and (str(stored_hash) == expected_hash)
        verified = verified and ok
        prev_expected = expected_hash
        head_hash = expected_hash

    exported_at = datetime.now().isoformat()
    message = f"medvault:audit_export:v1|{hid}|{len(raw_logs)}|{head_hash}|{exported_at}".encode("utf-8")
    keyring = AtRestKeyring()
    priv, pub, meta = keyring.audit_signing_keypair(hid)
    sig = priv.sign(message)

    export = {
        "format": "medvault.audit_export.v1",
        "hospital_id": hid,
        "exported_at": exported_at,
        "count": len(raw_logs),
        "head_hash": head_hash,
        "chain_verified_at_export": bool(verified),
        "signature_alg": "ED25519",
        "signature_message": message.decode("utf-8", errors="ignore"),
        "signature_b64": base64.b64encode(sig).decode("ascii"),
        "signing_kid": meta.get("id"),
        "signing_kv": meta.get("version"),
        "signing_pub_b64": base64.b64encode(pub.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)).decode("ascii"),
        "logs": raw_logs,
    }
    return jsonify(export)

# ─────────────────────────────────────────────
#  ENCRYPTION STATUS
# ─────────────────────────────────────────────

@app.route("/encryption")
@login_required
def encryption_status():
    return render_template("encryption.html")

@app.route("/api/crypto/simulate", methods=["POST"])
@login_required
def simulate_crypto():
    import time as _time
    t0  = _time.time()
    if APP_CRYPTO_MODE == "rsa":
        rsa_sys = RSAOnlySystem(rsa_bits=RSA_BITS)
        pub_key, priv_key, ciphertext = rsa_sys.setup_secure_channel()
        ms = round((_time.time()-t0)*1000,1)
        return jsonify({
            "rsa_bits": RSA_BITS,
            "rsa_ct":   len(ciphertext),
            "key_fp":   hashlib.sha256(pub_key.get("public_pem", "").encode()).hexdigest(),
            "ms":       ms,
        })

    pqc = PQCHomomorphicSystem()
    pub_key, priv_key, kem_ct = pqc.setup_secure_channel()
    pqc.setup_homomorphic_encryption()
    enc = pqc.encrypt_for_computation([142,88,211,76,95])
    enc_sum = pqc.compute_encrypted_sum(enc)
    total   = pqc.decrypt_result(enc_sum)
    ms = round((_time.time()-t0)*1000,1)
    return jsonify({
        # Back-compat key name (older UI text used "Kyber"); value is an identifier only.
        "kyber_pk":  pub_key.get("kyber_pk_seed",""),
        "kem":       pub_key.get("kem",""),
        "kem_alg":   pub_key.get("kem_label",""),
        "kem_ct":    len(kem_ct),
        "kem_pk_fp": pub_key.get("pk_fp",""),
        "key_fp":    pub_key.get("session_key_fp",""),
        "he_bits":   pqc.he.key_size,
        "he_total":  total,
        "ms":        ms,
    })

# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

def main() -> None:
    port = int(os.environ.get("MEDVAULT_PORT", "5000"))
    tls_mode = os.environ.get("MEDVAULT_TLS", "").strip().lower()
    ssl_context = None
    if tls_mode in ("1", "true", "yes", "on", "dev"):
        cert_path = os.environ.get("MEDVAULT_TLS_CERT", "medvault_dev_cert.pem")
        key_path = os.environ.get("MEDVAULT_TLS_KEY", "medvault_dev_key.pem")
        if not (os.path.exists(cert_path) and os.path.exists(key_path)):
            from tls_devcert import ensure_dev_cert
            ensure_dev_cert(cert_path=cert_path, key_path=key_path, hostnames=("localhost", "127.0.0.1"))
        ssl_context = (cert_path, key_path)

    scheme = "https" if ssl_context else "http"
    print("\n"+"="*55)
    print("  MedVault Hospital System")
    print(f"  {scheme}://127.0.0.1:{port}  (mode: {APP_CRYPTO_MODE})")
    print("  Login credentials are configured via environment variables.")
    print("="*55+"\n")

    if os.environ.get("MEDVAULT_REENCRYPT_BACKGROUND", "").strip().lower() in ("1", "true", "yes", "on"):
        # Avoid starting twice under Flask's debug reloader.
        if (not app.debug) or (os.environ.get("WERKZEUG_RUN_MAIN") == "true"):
            interval = int(os.environ.get("MEDVAULT_REENCRYPT_INTERVAL_SEC", "300"))
            t = threading.Thread(target=_background_reencrypt_loop, args=(interval,), daemon=True)
            t.start()

    debug_flag = os.environ.get("MEDVAULT_DEBUG", "1").strip().lower() in ("1", "true", "yes", "on")
    use_reloader = os.environ.get("MEDVAULT_USE_RELOADER", "1").strip().lower() in ("1", "true", "yes", "on")
    app.run(debug=debug_flag, use_reloader=use_reloader, port=port, ssl_context=ssl_context)


if __name__ == "__main__":
    main()
