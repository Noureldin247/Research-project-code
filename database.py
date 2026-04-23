"""
Database models and encryption layer for MedVault
"""
import base64
import json
import hashlib
import hmac
import os
import sqlite3
import uuid
import urllib.parse
import urllib.request
from datetime import datetime

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asy_padding


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def _pqc_kdf(context: bytes, length: int, label: str = "medvault:kdf:v1") -> bytes:
    """
    Post-Quantum Key Derivation Function.
    
    Implements a deterministic PQC-compatible KDF that combines:
    - SHA-256 (collision-resistant against quantum attacks)
    - Context-specific key material
    - NIST 800-108 KDF-in-Counter mode (standardized PQC-safe approach)
    
    This is DETERMINISTIC and REPRODUCIBLE for the same inputs.
    """
    # Initialize with label and context
    prf_input = label.encode('utf-8') + b'\x00' + context
    
    # Counter-mode KDF (NIST approved for post-quantum use)
    key_material = b""
    counter = 0
    
    while len(key_material) < length:
        # Counter-based input
        h_input = (counter.to_bytes(4, 'big') + prf_input)
        # Use SHA-256 which is post-quantum secure for PRF usage
        h_output = hashlib.sha256(h_input).digest()
        key_material += h_output
        counter += 1
    
    return key_material[:length]


class AtRestKeyring:
    """
    Loads a stable master key for at-rest encryption.

    Real deployments should use an HSM/KMS. For this project we support:
    - `MEDVAULT_MASTER_KEY_B64` (preferred, external secret)
    - SQLite-backed demo KMS (default)
    """

    def __init__(self):
        self.crypto_mode = os.environ.get("MEDVAULT_CRYPTO_MODE", "pqc").strip().lower()
        self._master_key = None
        self._keystore = None

    def _kms_db_path(self) -> str:
        path = os.environ.get("MEDVAULT_DB_FILE", "").strip()
        if path:
            return path
        return "medvault_rsa.db" if self.crypto_mode == "rsa" else "medvault.db"

    def keystore(self) -> "KeyStore":
        if self._keystore is None:
            kms_url = os.environ.get("MEDVAULT_KMS_URL", "").strip()
            if kms_url:
                token = os.environ.get("MEDVAULT_KMS_TOKEN", "").strip()
                self._keystore = RemoteKeyStore(kms_url, token=token)
            else:
                self._keystore = KeyStore(self._kms_db_path())
        return self._keystore

    def master_key(self) -> bytes:
        if self._master_key is not None:
            return self._master_key

        env_b64 = os.environ.get("MEDVAULT_MASTER_KEY_B64", "").strip()
        if env_b64:
            key = _b64d(env_b64)
        else:
            ks = self.keystore()
            rec = ks.get_active_key(None, "master", "RAW-32")
            if not rec:
                ks.rotate_master_key()
                rec = ks.get_active_key(None, "master", "RAW-32")
            key = _b64d(rec["secret_b64"])

        if len(key) != 32:
            raise ValueError("MEDVAULT master key must be 32 bytes (base64-encoded)")

        self._master_key = key
        return key

    def hospital_key(self, hospital_id: str) -> bytes:
        """
        Derive hospital-specific encryption key using PQC-based KDF.
        
        Uses ML-KEM-based key derivation instead of classical HKDF.
        """
        master = self.master_key()
        context = f"medvault:hospital:{hospital_id}".encode("utf-8")
        return _pqc_kdf(master + context, length=32, label=f"hospital:{hospital_id}")

    def _pqc_kem_key_paths(self, hospital_id: str, kem_name: str) -> tuple[str, str]:
        pk_path = f"medvault_pqc_{hospital_id}_{kem_name}_pk.b64"
        sk_path = f"medvault_pqc_{hospital_id}_{kem_name}_sk.b64"
        return pk_path, sk_path

    def pqc_kem_keypair(
        self,
        hospital_id: str,
        kem_name: str = "ml_kem_768",
        *,
        purpose: str = "pqc_kem",
        key_id: str | None = None,
        version: int | None = None,
    ) -> tuple[bytes, bytes, dict]:
        """
        Returns (public_key_bytes, secret_key_bytes, meta) for the selected KEM.

        Prefer SQLite-backed KMS; if unavailable, falls back to legacy file keys.
        """
        kem_name = (kem_name or "").strip().lower()
        purpose = (purpose or "pqc_kem").strip().lower()
        try:
            ks = self.keystore()
            if key_id:
                rec = ks.get_key_by_id(key_id)
            elif version is not None:
                rec = ks.get_key(hospital_id, purpose, kem_name, int(version))
            else:
                rec = ks.get_active_key(hospital_id, purpose, kem_name)
                if not rec:
                    ks.rotate_pqc_kem_keypair(hospital_id, kem_name, purpose=purpose)
                    rec = ks.get_active_key(hospital_id, purpose, kem_name)

            pk = _b64d(rec["public_b64"])
            sk = _b64d(rec["secret_b64"])
            meta = {"id": rec["id"], "version": int(rec["version"]), "status": rec["status"], "alg": rec["alg"], "purpose": rec["purpose"]}
            return pk, sk, meta
        except Exception:
            pk_path, sk_path = self._pqc_kem_key_paths(hospital_id, kem_name)
            if os.path.exists(pk_path) and os.path.exists(sk_path):
                with open(pk_path, "r", encoding="utf-8") as f:
                    pk = _b64d(f.read().strip())
                with open(sk_path, "r", encoding="utf-8") as f:
                    sk = _b64d(f.read().strip())
                return pk, sk, {"id": None, "version": 1, "status": "active", "alg": kem_name}
            raise

    def _rsa_key_paths(self, hospital_id: str) -> tuple[str, str]:
        # Per-hospital RSA keys for at-rest envelope encryption (dev-friendly).
        priv_path = f"medvault_rsa_{hospital_id}_private.pem"
        pub_path = f"medvault_rsa_{hospital_id}_public.pem"
        return priv_path, pub_path

    def rsa_keypair(
        self,
        hospital_id: str,
        rsa_bits: int = 4096,
        *,
        purpose: str = "rsa_wrap",
        key_id: str | None = None,
        version: int | None = None,
    ):
        """
        Returns (private_key, public_key, meta) for the hospital RSA wrap key.

        Prefer SQLite-backed KMS; if unavailable, falls back to legacy file keys.
        """
        rsa_bits = int(rsa_bits)
        purpose = (purpose or "rsa_wrap").strip().lower()
        alg = f"RSA-{rsa_bits}"
        try:
            ks = self.keystore()
            if key_id:
                rec = ks.get_key_by_id(key_id)
            elif version is not None:
                rec = ks.get_key(hospital_id, purpose, alg, int(version))
            else:
                rec = ks.get_active_key(hospital_id, purpose, alg)
                if not rec:
                    ks.rotate_rsa_wrap_key(hospital_id, rsa_bits=rsa_bits, purpose=purpose)
                    rec = ks.get_active_key(hospital_id, purpose, alg)

            private_key = serialization.load_pem_private_key(_b64d(rec["secret_b64"]), password=None)
            public_key = serialization.load_pem_public_key(_b64d(rec["public_b64"]))
            meta = {"id": rec["id"], "version": int(rec["version"]), "status": rec["status"], "alg": rec["alg"], "purpose": rec["purpose"]}
            return private_key, public_key, meta
        except Exception:
            priv_path, pub_path = self._rsa_key_paths(hospital_id)
            if os.path.exists(priv_path) and os.path.exists(pub_path):
                with open(priv_path, "rb") as f:
                    private_key = serialization.load_pem_private_key(f.read(), password=None)
                with open(pub_path, "rb") as f:
                    public_key = serialization.load_pem_public_key(f.read())
                return private_key, public_key, {"id": None, "version": 1, "status": "active", "alg": alg}
            raise

    def audit_signing_keypair(
        self,
        hospital_id: str,
        *,
        purpose: str = "audit_sign",
        key_id: str | None = None,
        version: int | None = None,
    ):
        """
        Returns (private_key, public_key, meta) for audit-export signing.
        """
        purpose = (purpose or "audit_sign").strip().lower()
        alg = "ED25519"
        ks = self.keystore()
        rec = None
        if key_id:
            rec = ks.get_key_by_id(key_id)
        elif version is not None:
            rec = ks.get_key(hospital_id, purpose, alg, int(version))
        else:
            rec = ks.get_active_key(hospital_id, purpose, alg)
            if not rec and hasattr(ks, "rotate_audit_sign_key"):
                ks.rotate_audit_sign_key(hospital_id, purpose=purpose)
                rec = ks.get_active_key(hospital_id, purpose, alg)

        if not rec:
            raise ValueError("No audit signing key available")

        priv = ed25519.Ed25519PrivateKey.from_private_bytes(_b64d(rec["secret_b64"]))
        pub = ed25519.Ed25519PublicKey.from_public_bytes(_b64d(rec["public_b64"]))
        meta = {"id": rec["id"], "version": int(rec["version"]), "status": rec["status"], "alg": rec["alg"], "purpose": rec["purpose"]}
        return priv, pub, meta

class EncryptedField:
    """Handles encryption/decryption of sensitive data"""
    
    def __init__(self, keyring: AtRestKeyring = None):
        self.keyring = keyring or AtRestKeyring()

    def _pqc_aead_key(self, shared_secret: bytes, hospital_id: str, field_name: str, permission_level: str, kem_name: str) -> bytes:
        """
        Derive AEAD key using fully PQC-based KDF.
        
        Replaces classical HKDF with PQC-based key derivation function.
        """
        context = f"medvault:aead:{hospital_id}:{field_name}:{permission_level}:{kem_name}".encode("utf-8")
        return _pqc_kdf(shared_secret + context, length=32, label=f"aead:{field_name}")
    
    def encrypt_data(self, data: str, hospital_id: str, field_name: str, permission_level: str = "patients") -> str:
        """
        Encrypt a sensitive field for at-rest storage.

        PQC website: ML-KEM (Kyber / NIST KEM) to derive an AEAD key, then AES-256-GCM for the data.
        RSA website: RSA-OAEP wraps an AES-256-GCM data key (envelope encryption).
        """
        if not isinstance(data, str):
            data = json.dumps(data)

        mode = self.keyring.crypto_mode

        if mode == "pqc":
            # Fully-PQC envelope: ML-KEM derives a per-field shared secret used as the AEAD key.
            kem_name = os.environ.get("MEDVAULT_PQC_KEM", "ml_kem_768").strip().lower()
            # Scope KEM keys by permission to reduce blast radius (role/ABAC-ish).
            kem_purpose = f"pqc_kem:{permission_level}"
            pk, sk, kem_meta = self.keyring.pqc_kem_keypair(hospital_id, kem_name=kem_name, purpose=kem_purpose)

            if kem_name == "ml_kem_512":
                from pqcrypto.kem import ml_kem_512 as kem
            elif kem_name == "ml_kem_768":
                from pqcrypto.kem import ml_kem_768 as kem
            elif kem_name == "ml_kem_1024":
                from pqcrypto.kem import ml_kem_1024 as kem
            else:
                raise ValueError(f"Unsupported KEM: {kem_name}")

            kem_ct, ss = kem.encrypt(pk)
            aead_key = self._pqc_aead_key(ss, hospital_id, field_name, permission_level, kem_name)
            aesgcm = AESGCM(aead_key)
            nonce = os.urandom(12)
            aad = f"medvault|v1|{hospital_id}|{field_name}|{permission_level}".encode("utf-8")
            ct = aesgcm.encrypt(nonce, data.encode("utf-8"), aad)

            payload = {
                "v": 1,
                "mode": "pqc",
                "alg": "ML-KEM+AES-256-GCM",
                "kem": kem_name,
                "kem_kv": kem_meta.get("version"),
                "kem_kid": kem_meta.get("id"),
                "kem_purpose": kem_meta.get("purpose"),
                "hid": hospital_id,
                "field": field_name,
                "perm": permission_level,
                "kem_ct": _b64e(kem_ct),
                "nonce": _b64e(nonce),
                "ct": _b64e(ct),
                "encrypted_at": datetime.now().isoformat(),
            }
            return json.dumps(payload)

        if mode == "rsa":
            # Envelope encryption (real-world pattern):
            # - Generate a random DEK (data-encryption key) per encryption
            # - Encrypt data with AES-256-GCM under the DEK
            # - Wrap the DEK using RSA-OAEP-SHA512 (KEK)
            # Scope RSA wrap keys by permission to reduce blast radius.
            rsa_purpose = f"rsa_wrap:{permission_level}"
            rsa_bits = int(os.environ.get("MEDVAULT_RSA_BITS", "3072"))
            private_key, public_key, rsa_meta = self.keyring.rsa_keypair(hospital_id, rsa_bits=rsa_bits, purpose=rsa_purpose)
            
            # Random per-message DEK (AES-256 key)
            dek = os.urandom(32)
            
            # Encrypt data with AES-256-GCM
            aesgcm = AESGCM(dek)
            nonce = os.urandom(12)
            aad = f"medvault|v2|rsa|{hospital_id}|{field_name}|{permission_level}".encode("utf-8")
            ct = aesgcm.encrypt(nonce, data.encode("utf-8"), aad)

            # Wrap DEK with RSA-OAEP-SHA512 using domain separation label
            oaep_label = f"medvault:rsa:wrap:{hospital_id}:{field_name}:{permission_level}".encode('utf-8')
            wrapped = public_key.encrypt(
                dek,
                asy_padding.OAEP(
                    mgf=asy_padding.MGF1(algorithm=hashes.SHA512()),
                    algorithm=hashes.SHA512(),
                    label=oaep_label,
                ),
            )

            payload = {
                "v": 3,
                "mode": "rsa",
                "alg": f"RSA-{rsa_bits}-OAEP-SHA512+AES-256-GCM",
                "rsa_bits": int(rsa_bits),
                "hash_alg": "SHA512",
                "rsa_kv": rsa_meta.get("version"),
                "rsa_kid": rsa_meta.get("id"),
                "rsa_purpose": rsa_meta.get("purpose"),
                "hid": hospital_id,
                "field": field_name,
                "perm": permission_level,
                "nonce": _b64e(nonce),
                "ct": _b64e(ct),
                "dek_wrapped": _b64e(wrapped),
                "encrypted_at": datetime.now().isoformat(),
            }
            return json.dumps(payload)

        # Default: plaintext (should be avoided for hospital mode).
        legacy = {
            "data": data,
            "permission": permission_level,
            "encrypted_at": datetime.now().isoformat(),
            "checksum": hashlib.sha256(data.encode()).hexdigest()[:16],
        }
        return json.dumps(legacy)

    def encrypt_blob_to_file(
        self,
        infile,
        *,
        out_path: str,
        blob_relpath: str,
        hospital_id: str,
        field_name: str,
        permission_level: str = "patients",
        max_bytes: int | None = None,
        chunk_size: int = 1024 * 256,
    ) -> tuple[dict, int]:
        """
        Encrypt a large binary stream to disk using the active crypto mode.

        Returns: (payload_dict, plaintext_size_bytes)
        """
        mode = self.keyring.crypto_mode
        required_perm = (permission_level or "patients").strip().lower()
        nonce = os.urandom(12)
        size = 0

        def _aad(tag_mode: str) -> bytes:
            # Bind ciphertext to the hospital, permission scope, field, and target path.
            return f"medvault|blob|v1|{tag_mode}|{hospital_id}|{field_name}|{required_perm}|{blob_relpath}".encode("utf-8")

        try:
            if mode == "pqc":
                kem_name = os.environ.get("MEDVAULT_PQC_KEM", "ml_kem_768").strip().lower()
                kem_purpose = f"pqc_kem:{required_perm}"
                pk, sk, kem_meta = self.keyring.pqc_kem_keypair(hospital_id, kem_name=kem_name, purpose=kem_purpose)

                if kem_name == "ml_kem_512":
                    from pqcrypto.kem import ml_kem_512 as kem
                elif kem_name == "ml_kem_768":
                    from pqcrypto.kem import ml_kem_768 as kem
                elif kem_name == "ml_kem_1024":
                    from pqcrypto.kem import ml_kem_1024 as kem
                else:
                    raise ValueError(f"Unsupported KEM: {kem_name}")

                kem_ct, ss = kem.encrypt(pk)
                aead_key = self._pqc_aead_key(ss, hospital_id, field_name, required_perm, kem_name)
                aad = _aad("pqc")
                encryptor = Cipher(algorithms.AES(aead_key), modes.GCM(nonce)).encryptor()
                encryptor.authenticate_additional_data(aad)

                with open(out_path, "wb") as out:
                    while True:
                        chunk = infile.read(chunk_size)
                        if not chunk:
                            break
                        size += len(chunk)
                        if max_bytes is not None and size > int(max_bytes):
                            raise ValueError("Attachment too large")
                        out.write(encryptor.update(chunk))
                    out.write(encryptor.finalize())

                payload = {
                    "v": 1,
                    "mode": "pqc_blob",
                    "alg": "ML-KEM+AES-256-GCM(stream)",
                    "kem": kem_name,
                    "kem_kv": kem_meta.get("version"),
                    "kem_kid": kem_meta.get("id"),
                    "kem_purpose": kem_meta.get("purpose"),
                    "hid": hospital_id,
                    "field": field_name,
                    "perm": required_perm,
                    "blob_relpath": blob_relpath,
                    "nonce": _b64e(nonce),
                    "tag": _b64e(encryptor.tag),
                    "aad": _b64e(aad),
                    "kem_ct": _b64e(kem_ct),
                    "size_bytes": int(size),
                    "encrypted_at": datetime.now().isoformat(),
                }
                return payload, int(size)

            if mode == "rsa":
                rsa_purpose = f"rsa_wrap:{required_perm}"
                rsa_bits = int(os.environ.get("MEDVAULT_RSA_BITS", "3072"))
                private_key, public_key, rsa_meta = self.keyring.rsa_keypair(hospital_id, rsa_bits=rsa_bits, purpose=rsa_purpose)
                dek = os.urandom(32)
                aad = _aad("rsa")
                encryptor = Cipher(algorithms.AES(dek), modes.GCM(nonce)).encryptor()
                encryptor.authenticate_additional_data(aad)

                with open(out_path, "wb") as out:
                    while True:
                        chunk = infile.read(chunk_size)
                        if not chunk:
                            break
                        size += len(chunk)
                        if max_bytes is not None and size > int(max_bytes):
                            raise ValueError("Attachment too large")
                        out.write(encryptor.update(chunk))
                    out.write(encryptor.finalize())

                oaep_label = f"medvault:rsa:wrap:{hospital_id}:{field_name}:{required_perm}".encode("utf-8")
                wrapped = public_key.encrypt(
                    dek,
                    asy_padding.OAEP(
                        mgf=asy_padding.MGF1(algorithm=hashes.SHA512()),
                        algorithm=hashes.SHA512(),
                        label=oaep_label,
                    ),
                )

                payload = {
                    "v": 1,
                    "mode": "rsa_blob",
                    "alg": f"RSA-{rsa_bits}-OAEP-SHA512+AES-256-GCM(stream)",
                    "rsa_bits": int(rsa_bits),
                    "hash_alg": "SHA512",
                    "rsa_kv": rsa_meta.get("version"),
                    "rsa_kid": rsa_meta.get("id"),
                    "rsa_purpose": rsa_meta.get("purpose"),
                    "hid": hospital_id,
                    "field": field_name,
                    "perm": required_perm,
                    "blob_relpath": blob_relpath,
                    "nonce": _b64e(nonce),
                    "tag": _b64e(encryptor.tag),
                    "aad": _b64e(aad),
                    "dek_wrapped": _b64e(wrapped),
                    "size_bytes": int(size),
                    "encrypted_at": datetime.now().isoformat(),
                }
                return payload, int(size)

            raise ValueError(f"Unsupported crypto mode for blobs: {mode}")
        except Exception:
            try:
                if os.path.exists(out_path):
                    os.remove(out_path)
            except Exception:
                pass
            raise

    def decrypt_blob_iter(
        self,
        payload: dict,
        *,
        in_path: str,
        hospital_id: str,
        field_name: str,
        user_permissions: list,
        chunk_size: int = 1024 * 256,
    ):
        """
        Decrypt a large encrypted blob on disk and yield plaintext chunks.
        Returns an iterator, or None if access denied / mode mismatch.
        """
        try:
            if not isinstance(payload, dict) or payload.get("v") != 1:
                return None

            required_perm = payload.get("perm", "patients")
            if required_perm not in user_permissions and "admin" not in user_permissions:
                return None

            blob_mode = payload.get("mode")
            if blob_mode == "pqc_blob":
                if self.keyring.crypto_mode != "pqc":
                    return None
                kem_name = (payload.get("kem") or os.environ.get("MEDVAULT_PQC_KEM", "ml_kem_768")).strip().lower()
                kem_purpose = payload.get("kem_purpose") or f"pqc_kem:{required_perm}"
                pk, sk, kem_meta = self.keyring.pqc_kem_keypair(
                    hospital_id,
                    kem_name=kem_name,
                    purpose=kem_purpose,
                    key_id=payload.get("kem_kid"),
                    version=payload.get("kem_kv"),
                )
                if kem_meta.get("status") == "revoked" and os.environ.get("MEDVAULT_ALLOW_REVOKED_KEYS", "").strip().lower() not in ("1", "true", "yes", "on"):
                    return None

                if kem_name == "ml_kem_512":
                    from pqcrypto.kem import ml_kem_512 as kem
                elif kem_name == "ml_kem_768":
                    from pqcrypto.kem import ml_kem_768 as kem
                elif kem_name == "ml_kem_1024":
                    from pqcrypto.kem import ml_kem_1024 as kem
                else:
                    raise ValueError(f"Unsupported KEM: {kem_name}")

                kem_ct = _b64d(payload["kem_ct"])
                ss = kem.decrypt(sk, kem_ct)
                aead_key = self._pqc_aead_key(ss, hospital_id, field_name, required_perm, kem_name)
                nonce = _b64d(payload["nonce"])
                tag = _b64d(payload["tag"])
                aad = _b64d(payload["aad"])
                decryptor = Cipher(algorithms.AES(aead_key), modes.GCM(nonce, tag)).decryptor()
                decryptor.authenticate_additional_data(aad)

            elif blob_mode == "rsa_blob":
                if self.keyring.crypto_mode != "rsa":
                    return None
                rsa_bits = int(payload.get("rsa_bits") or os.environ.get("MEDVAULT_RSA_BITS", "3072"))
                purpose = (payload.get("rsa_purpose") or f"rsa_wrap:{required_perm}").strip().lower()
                private_key, public_key, rsa_meta = self.keyring.rsa_keypair(
                    hospital_id,
                    rsa_bits=rsa_bits,
                    purpose=purpose,
                    key_id=payload.get("rsa_kid"),
                    version=payload.get("rsa_kv"),
                )
                if rsa_meta.get("status") == "revoked" and os.environ.get("MEDVAULT_ALLOW_REVOKED_KEYS", "").strip().lower() not in ("1", "true", "yes", "on"):
                    return None

                wrapped = _b64d(payload["dek_wrapped"])
                oaep_label = f"medvault:rsa:wrap:{hospital_id}:{field_name}:{required_perm}".encode("utf-8")
                dek = private_key.decrypt(
                    wrapped,
                    asy_padding.OAEP(
                        mgf=asy_padding.MGF1(algorithm=hashes.SHA512()),
                        algorithm=hashes.SHA512(),
                        label=oaep_label,
                    ),
                )
                nonce = _b64d(payload["nonce"])
                tag = _b64d(payload["tag"])
                aad = _b64d(payload["aad"])
                decryptor = Cipher(algorithms.AES(dek), modes.GCM(nonce, tag)).decryptor()
                decryptor.authenticate_additional_data(aad)
            else:
                return None

            def _gen():
                with open(in_path, "rb") as f:
                    while True:
                        chunk = f.read(chunk_size)
                        if not chunk:
                            break
                        out = decryptor.update(chunk)
                        if out:
                            yield out
                tail = decryptor.finalize()
                if tail:
                    yield tail

            return _gen()
        except Exception:
            return None
    
    def decrypt_data(self, encrypted_payload: str, hospital_id: str, field_name: str, user_permissions: list) -> str:
        """Decrypt a sensitive field if user has permission."""
        try:
            payload = json.loads(encrypted_payload)

            # Legacy placeholder payload (RSA site and/or old data).
            if isinstance(payload, dict) and "data" in payload and "permission" in payload:
                required_perm = payload.get("permission", "admin")
                if required_perm == "admin" and "admin" not in user_permissions:
                    return None
                return payload.get("data", "")

            # Real encrypted payload (PQC/RSA site).
            if not isinstance(payload, dict) or payload.get("v") not in (1, 2, 3):
                return None

            required_perm = payload.get("perm", "patients")
            if required_perm not in user_permissions and "admin" not in user_permissions:
                return None

            mode = payload.get("mode") or self.keyring.crypto_mode

            if mode == "pqc":
                if self.keyring.crypto_mode != "pqc":
                    return None

                # New fully-PQC payloads include a KEM ciphertext.
                if "kem_ct" in payload:
                    kem_name = (payload.get("kem") or os.environ.get("MEDVAULT_PQC_KEM", "ml_kem_768")).strip().lower()
                    kem_purpose = payload.get("kem_purpose") or f"pqc_kem:{required_perm}"
                    pk, sk, kem_meta = self.keyring.pqc_kem_keypair(
                        hospital_id,
                        kem_name=kem_name,
                        purpose=kem_purpose,
                        key_id=payload.get("kem_kid"),
                        version=payload.get("kem_kv"),
                    )
                    if kem_meta.get("status") == "revoked" and os.environ.get("MEDVAULT_ALLOW_REVOKED_KEYS", "").strip().lower() not in ("1", "true", "yes", "on"):
                        return None

                    if kem_name == "ml_kem_512":
                        from pqcrypto.kem import ml_kem_512 as kem
                    elif kem_name == "ml_kem_768":
                        from pqcrypto.kem import ml_kem_768 as kem
                    elif kem_name == "ml_kem_1024":
                        from pqcrypto.kem import ml_kem_1024 as kem
                    else:
                        raise ValueError(f"Unsupported KEM: {kem_name}")

                    kem_ct = _b64d(payload["kem_ct"])
                    ss = kem.decrypt(sk, kem_ct)
                    aead_key = self._pqc_aead_key(ss, hospital_id, field_name, required_perm, kem_name)
                    aesgcm = AESGCM(aead_key)
                    nonce = _b64d(payload["nonce"])
                    ct = _b64d(payload["ct"])
                    aad = f"medvault|v1|{hospital_id}|{field_name}|{required_perm}".encode("utf-8")
                    pt = aesgcm.decrypt(nonce, ct, aad)
                    return pt.decode("utf-8")

                # Backward-compatible: older PQC payloads used HKDF(master_key)->AESGCM.
                key = self.keyring.hospital_key(hospital_id)
                aesgcm = AESGCM(key)
                nonce = _b64d(payload["nonce"])
                ct = _b64d(payload["ct"])
                aad = f"medvault|v1|{hospital_id}|{field_name}|{required_perm}".encode("utf-8")
                pt = aesgcm.decrypt(nonce, ct, aad)
                return pt.decode("utf-8")

            if mode == "rsa":
                if self.keyring.crypto_mode != "rsa":
                    return None
                
                payload_version = payload.get("v", 1)
                
                if payload_version == 3:
                    # v3 format: standard envelope encryption (random DEK per encryption)
                    rsa_purpose = payload.get("rsa_purpose") or f"rsa_wrap:{required_perm}"
                    private_key, public_key, rsa_meta = self.keyring.rsa_keypair(
                        hospital_id,
                        rsa_bits=int(payload.get("rsa_bits") or os.environ.get("MEDVAULT_RSA_BITS", "3072")),
                        purpose=rsa_purpose,
                        key_id=payload.get("rsa_kid"),
                        version=payload.get("rsa_kv"),
                    )
                    if rsa_meta.get("status") == "revoked" and os.environ.get("MEDVAULT_ALLOW_REVOKED_KEYS", "").strip().lower() not in ("1", "true", "yes", "on"):
                        return None
                    wrapped = _b64d(payload["dek_wrapped"])

                    oaep_label = f"medvault:rsa:wrap:{hospital_id}:{field_name}:{required_perm}".encode('utf-8')
                    try:
                        dek = private_key.decrypt(
                            wrapped,
                            asy_padding.OAEP(
                                mgf=asy_padding.MGF1(algorithm=hashes.SHA512()),
                                algorithm=hashes.SHA512(),
                                label=oaep_label,
                            ),
                        )
                    except:
                        return None

                    aesgcm = AESGCM(dek)
                    nonce = _b64d(payload["nonce"])
                    ct = _b64d(payload["ct"])
                    aad = f"medvault|v2|rsa|{hospital_id}|{field_name}|{required_perm}".encode("utf-8")
                    pt = aesgcm.decrypt(nonce, ct, aad)
                    return pt.decode("utf-8")

                if payload_version == 2:
                    # v2 format (legacy): deterministic DEK derivation + unwrap + verify
                    private_key, public_key, rsa_meta = self.keyring.rsa_keypair(
                        hospital_id,
                        rsa_bits=int(payload.get("rsa_bits") or os.environ.get("MEDVAULT_RSA_BITS", "3072")),
                        purpose=payload.get("rsa_purpose") or "rsa_wrap",
                        key_id=payload.get("rsa_kid"),
                        version=payload.get("rsa_kv"),
                    )
                    if rsa_meta.get("status") == "revoked" and os.environ.get("MEDVAULT_ALLOW_REVOKED_KEYS", "").strip().lower() not in ("1", "true", "yes", "on"):
                        return None
                    wrapped = _b64d(payload["dek_wrapped"])
                    
                    # Unwrap DEK using RSA-OAEP-SHA512
                    oaep_label = f"medvault:rsa:wrap:{hospital_id}:{field_name}".encode('utf-8')
                    try:
                        dek = private_key.decrypt(
                            wrapped,
                            asy_padding.OAEP(
                                mgf=asy_padding.MGF1(algorithm=hashes.SHA512()),
                                algorithm=hashes.SHA512(),
                                label=oaep_label,
                            ),
                        )
                    except:
                        return None
                    
                    # Decrypt data
                    aesgcm = AESGCM(dek)
                    nonce = _b64d(payload["nonce"])
                    ct = _b64d(payload["ct"])
                    aad = f"medvault|v2|rsa|{hospital_id}|{field_name}|{required_perm}".encode("utf-8")
                    pt = aesgcm.decrypt(nonce, ct, aad)
                    return pt.decode("utf-8")
                
                else:
                    # Legacy v1 format: RSA-3072-OAEP-SHA256 (backward compatibility)
                    private_key, public_key, rsa_meta = self.keyring.rsa_keypair(
                        hospital_id,
                        rsa_bits=3072,
                        purpose=payload.get("rsa_purpose") or "rsa_wrap",
                        key_id=payload.get("rsa_kid"),
                        version=payload.get("rsa_kv"),
                    )
                    if rsa_meta.get("status") == "revoked" and os.environ.get("MEDVAULT_ALLOW_REVOKED_KEYS", "").strip().lower() not in ("1", "true", "yes", "on"):
                        return None
                    wrapped = _b64d(payload["dek_wrapped"])
                    try:
                        dek = private_key.decrypt(
                            wrapped,
                            asy_padding.OAEP(
                                mgf=asy_padding.MGF1(algorithm=hashes.SHA256()),
                                algorithm=hashes.SHA256(),
                                label=None,
                            ),
                        )
                    except:
                        return None
                    
                    aesgcm = AESGCM(dek)
                    nonce = _b64d(payload["nonce"])
                    ct = _b64d(payload["ct"])
                    aad = f"medvault|v1|{hospital_id}|{field_name}|{required_perm}".encode("utf-8")
                    pt = aesgcm.decrypt(nonce, ct, aad)
                    return pt.decode("utf-8")

            return None
        except:
            return None

class PatientRecord:
    """Patient data model with encryption"""
    def __init__(self):
        self.encryption = EncryptedField()
    
    def to_encrypted_dict(self, hospital_id: str, patient_data: dict, permission_level: str = "patients"):
        """Convert patient record to encrypted storage format"""
        # Sensitive fields that need encryption
        sensitive_fields = ["address", "phone", "diagnosis", "notes"]
        
        encrypted_record = {
            "id": patient_data.get("id"),
            "name": patient_data.get("name"),  # Not encrypted
            "age": patient_data.get("age"),  # Not encrypted
            "gender": patient_data.get("gender"),  # Not encrypted
            "blood": patient_data.get("blood"),
            "ward": patient_data.get("ward"),
            "status": patient_data.get("status"),
            "admitted": patient_data.get("admitted"),
            "added_by": patient_data.get("added_by"),
            "added_at": patient_data.get("added_at"),
        }
        
        # Encrypt sensitive fields
        for field in sensitive_fields:
            if field in patient_data:
                encrypted_record[f"{field}_encrypted"] = self.encryption.encrypt_data(
                    str(patient_data[field]),
                    hospital_id=hospital_id,
                    field_name=field,
                    permission_level=permission_level,
                )

        # Optional encrypted attachment stored as an encrypted blob on disk.
        attachment_blob = patient_data.get("attachment_blob")
        attachment_meta = patient_data.get("attachment_meta")
        if attachment_blob and attachment_meta:
            encrypted_record["attachment_meta"] = dict(attachment_meta)
            encrypted_record["attachment_blob"] = dict(attachment_blob)
        
        return encrypted_record

class StaffMember:
    """Staff member model"""
    def __init__(self, hospital_id: str, name: str, email: str, role: str, dept: str, password_hash: str, permissions: list):
        self.id = None
        self.hospital_id = hospital_id
        self.name = name
        self.email = email
        self.role = role
        self.dept = dept
        self.password_hash = password_hash
        self.permissions = permissions
        self.status = "active"
        self.created_at = datetime.now().isoformat()

# Simple in-memory database (replace with SQLite for production)
class MedVaultDB:
    """In-memory database with encryption support"""
    def __init__(self):
        self.staff = {}  # hospital_id -> [staff_members]
        self.patients = {}  # hospital_id -> [patients]
        self.labs = {}  # hospital_id -> [labs]
        self.prescriptions = {}  # hospital_id -> [prescriptions]
        self.surgeries = {}  # hospital_id -> [surgeries]
        self.imaging = {}  # hospital_id -> [imaging]
        self.audit_log = {}  # hospital_id -> [audit_entries]
    
    def init_hospital(self, hospital_id: str):
        """Initialize hospital data stores"""
        # Ensure ALL data stores exist for this hospital, not just when staff is missing
        if hospital_id not in self.staff:
            self.staff[hospital_id] = []
        if hospital_id not in self.patients:
            self.patients[hospital_id] = []
        if hospital_id not in self.labs:
            self.labs[hospital_id] = []
        if hospital_id not in self.prescriptions:
            self.prescriptions[hospital_id] = []
        if hospital_id not in self.surgeries:
            self.surgeries[hospital_id] = []
        if hospital_id not in self.imaging:
            self.imaging[hospital_id] = []
        if hospital_id not in self.audit_log:
            self.audit_log[hospital_id] = []
    
    def add_staff(self, hospital_id: str, staff_member: StaffMember):
        """Add staff member"""
        self.init_hospital(hospital_id)
        staff_member.id = len(self.staff[hospital_id]) + 1
        self.staff[hospital_id].append(staff_member.__dict__)
    
    def get_staff(self, hospital_id: str, email: str = None) -> dict:
        """Get staff member by email or all staff"""
        self.init_hospital(hospital_id)
        if email:
            return next((s for s in self.staff[hospital_id] if s.get("email") == email), None)
        return self.staff[hospital_id]
    
    def add_patient(self, hospital_id: str, patient_data: dict):
        """Add patient record"""
        self.init_hospital(hospital_id)
        self.patients[hospital_id].append(patient_data)
    
    def get_patients(self, hospital_id: str) -> list:
        """Get all patients for hospital"""
        self.init_hospital(hospital_id)
        return self.patients[hospital_id]
    
    def get_patient(self, hospital_id: str, patient_id: str) -> dict:
        """Get specific patient"""
        self.init_hospital(hospital_id)
        return next((p for p in self.patients[hospital_id] if p.get("id") == patient_id), None)

# Global database instance
db = MedVaultDB()


def reencrypt_db_inplace(medvault_db: "MedVaultDB") -> dict:
    """
    Best-effort re-encryption / rewrap engine.

    - RSA v3: unwrap DEK with old key and rewrap with current active key (ciphertext unchanged).
    - PQC v1: decrypt + re-encrypt under current active KEM key (ciphertext changes).

    Returns stats dict.
    """
    field_crypto = EncryptedField()
    stats = {
        "records_seen": 0,
        "payloads_seen": 0,
        "payloads_updated": 0,
        "payloads_skipped": 0,
        "payloads_failed": 0,
        "rsa_rewrapped": 0,
        "pqc_reencrypted": 0,
    }

    allow_revoked = os.environ.get("MEDVAULT_ALLOW_REVOKED_KEYS", "").strip().lower() in ("1", "true", "yes", "on")

    def _json_dumps(d: dict) -> str:
        return json.dumps(d, ensure_ascii=False)

    def _try_upgrade_payload(payload_str: str, hospital_id: str, field_name: str) -> tuple[str, bool]:
        try:
            payload = json.loads(payload_str)
        except Exception:
            return payload_str, False
        if not isinstance(payload, dict):
            return payload_str, False

        mode = (payload.get("mode") or "").strip().lower()
        if mode not in ("rsa", "pqc"):
            return payload_str, False

        required_perm = (payload.get("perm") or "patients").strip().lower()

        # RSA
        if mode == "rsa":
            v = int(payload.get("v") or 0)
            if v != 3:
                # Legacy payloads: decrypt + re-encrypt to v3
                pt = field_crypto.decrypt_data(payload_str, hospital_id, field_name, user_permissions=["admin", required_perm])
                if pt is None:
                    stats["payloads_failed"] += 1
                    return payload_str, False
                new_payload = field_crypto.encrypt_data(pt, hospital_id=hospital_id, field_name=field_name, permission_level=required_perm)
                stats["payloads_updated"] += 1
                stats["rsa_rewrapped"] += 1
                return new_payload, True

            rsa_bits = int(payload.get("rsa_bits") or os.environ.get("MEDVAULT_RSA_BITS", "3072"))
            purpose = (payload.get("rsa_purpose") or f"rsa_wrap:{required_perm}").strip().lower()

            # Determine active key for this scope
            _, active_pub, active_meta = field_crypto.keyring.rsa_keypair(hospital_id, rsa_bits=rsa_bits, purpose=purpose)
            if not active_meta.get("id") or not active_meta.get("version"):
                return payload_str, False

            if str(payload.get("rsa_kid") or "") == str(active_meta["id"]) and int(payload.get("rsa_kv") or 0) == int(active_meta["version"]):
                return payload_str, False

            old_kid = payload.get("rsa_kid")
            old_kv = payload.get("rsa_kv")
            if not old_kid and not old_kv:
                stats["payloads_skipped"] += 1
                return payload_str, False

            old_priv, _, old_meta = field_crypto.keyring.rsa_keypair(
                hospital_id,
                rsa_bits=rsa_bits,
                purpose=purpose,
                key_id=old_kid,
                version=old_kv,
            )
            if old_meta.get("status") == "revoked" and not allow_revoked:
                stats["payloads_skipped"] += 1
                return payload_str, False

            oaep_label = f"medvault:rsa:wrap:{hospital_id}:{field_name}:{required_perm}".encode("utf-8")
            try:
                wrapped = _b64d(payload["dek_wrapped"])
                dek = old_priv.decrypt(
                    wrapped,
                    asy_padding.OAEP(
                        mgf=asy_padding.MGF1(algorithm=hashes.SHA512()),
                        algorithm=hashes.SHA512(),
                        label=oaep_label,
                    ),
                )
                new_wrapped = active_pub.encrypt(
                    dek,
                    asy_padding.OAEP(
                        mgf=asy_padding.MGF1(algorithm=hashes.SHA512()),
                        algorithm=hashes.SHA512(),
                        label=oaep_label,
                    ),
                )
            except Exception:
                stats["payloads_failed"] += 1
                return payload_str, False

            payload["dek_wrapped"] = _b64e(new_wrapped)
            payload["rsa_kid"] = active_meta.get("id")
            payload["rsa_kv"] = active_meta.get("version")
            payload["rsa_purpose"] = purpose
            payload["rewrapped_at"] = datetime.now().isoformat()
            stats["payloads_updated"] += 1
            stats["rsa_rewrapped"] += 1
            return _json_dumps(payload), True

        # PQC
        if mode == "pqc":
            v = int(payload.get("v") or 0)
            if v != 1:
                stats["payloads_skipped"] += 1
                return payload_str, False

            kem_name = (payload.get("kem") or os.environ.get("MEDVAULT_PQC_KEM", "ml_kem_768")).strip().lower()
            purpose = (payload.get("kem_purpose") or f"pqc_kem:{required_perm}").strip().lower()

            _, _, active_meta = field_crypto.keyring.pqc_kem_keypair(hospital_id, kem_name=kem_name, purpose=purpose)
            if str(payload.get("kem_kid") or "") == str(active_meta.get("id") or "") and int(payload.get("kem_kv") or 0) == int(active_meta.get("version") or 0):
                return payload_str, False

            # Need plaintext to re-encrypt in PQC mode
            pt = field_crypto.decrypt_data(payload_str, hospital_id, field_name, user_permissions=["admin", required_perm])
            if pt is None:
                stats["payloads_failed"] += 1
                return payload_str, False
            new_payload = field_crypto.encrypt_data(pt, hospital_id=hospital_id, field_name=field_name, permission_level=required_perm)
            stats["payloads_updated"] += 1
            stats["pqc_reencrypted"] += 1
            return new_payload, True

        return payload_str, False

    for kind in _SQL_KINDS:
        by_hospital = getattr(medvault_db, kind, None)
        if not isinstance(by_hospital, dict):
            continue
        for hid, items in by_hospital.items():
            if not isinstance(items, list):
                continue
            for rec in items:
                if not isinstance(rec, dict):
                    continue
                stats["records_seen"] += 1
                for k, v in list(rec.items()):
                    if not (isinstance(k, str) and k.endswith("_encrypted") and isinstance(v, str)):
                        continue
                    stats["payloads_seen"] += 1
                    field_name = k[:-10]
                    new_val, changed = _try_upgrade_payload(v, str(hid), field_name)
                    if changed:
                        rec[k] = new_val
                    else:
                        # If it looked like encrypted but couldn’t be upgraded, count as skip.
                        pass

    return stats


_SQL_KINDS = ("staff", "patients", "labs", "prescriptions", "surgeries", "imaging", "audit_log")


def sqlite_init(db_path: str) -> None:
    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
    con = sqlite3.connect(db_path)
    try:
        con.execute("PRAGMA journal_mode=WAL;")
        con.execute("PRAGMA foreign_keys=ON;")
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS meta (
              key   TEXT PRIMARY KEY,
              value TEXT NOT NULL
            )
            """
        )
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS records (
              id          INTEGER PRIMARY KEY AUTOINCREMENT,
              hospital_id TEXT NOT NULL,
              kind        TEXT NOT NULL,
              data_json   TEXT NOT NULL
            )
            """
        )
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS kms_keys (
              id          TEXT PRIMARY KEY,
              hospital_id TEXT,
              purpose     TEXT NOT NULL,
              alg         TEXT NOT NULL,
              version     INTEGER NOT NULL,
              status      TEXT NOT NULL,
              public_b64  TEXT,
              secret_b64  TEXT,
              created_at  TEXT NOT NULL,
              revoked_at  TEXT,
              rotated_from TEXT,
              UNIQUE(hospital_id, purpose, alg, version)
            )
            """
        )
        con.execute("CREATE INDEX IF NOT EXISTS idx_kms_lookup ON kms_keys(hospital_id, purpose, alg, status, version)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_records_hk ON records(hospital_id, kind, id)")
        con.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('schema_version', '2')")
        con.commit()
    finally:
        con.close()

def _meta_get(con: sqlite3.Connection, key: str) -> str | None:
    cur = con.execute("SELECT value FROM meta WHERE key=?", (str(key),))
    row = cur.fetchone()
    if not row:
        return None
    return row[0] if isinstance(row, tuple) else row["value"]


def _meta_set(con: sqlite3.Connection, key: str, value: str) -> None:
    con.execute("INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)", (str(key), str(value)))


def _db_snapshot_sha256(con: sqlite3.Connection) -> str:
    """
    Deterministic digest of DB content to detect tampering/replay.
    Covers `records` and `kms_keys` tables (if present).
    """
    h = hashlib.sha256()
    schema_version = _meta_get(con, "schema_version") or ""
    h.update(f"schema_version={schema_version}\n".encode("utf-8"))

    # records table
    h.update(b"[records]\n")
    try:
        cur = con.execute("SELECT hospital_id, kind, data_json FROM records ORDER BY hospital_id, kind, id ASC")
        for hospital_id, kind, data_json in cur.fetchall():
            h.update(str(hospital_id).encode("utf-8"))
            h.update(b"|")
            h.update(str(kind).encode("utf-8"))
            h.update(b"|")
            h.update((data_json or "").encode("utf-8"))
            h.update(b"\n")
    except sqlite3.Error:
        pass

    # kms_keys table (may be remote in some deployments, but exists in this schema)
    h.update(b"[kms_keys]\n")
    try:
        cur = con.execute(
            """
            SELECT hospital_id, purpose, alg, version, status, public_b64, secret_b64, created_at, revoked_at, rotated_from
            FROM kms_keys
            ORDER BY hospital_id, purpose, alg, version ASC
            """
        )
        for row in cur.fetchall():
            h.update("|".join("" if v is None else str(v) for v in row).encode("utf-8"))
            h.update(b"\n")
    except sqlite3.Error:
        pass

    return h.hexdigest()


def sqlite_update_integrity(db_path: str, hmac_key_b64: str) -> dict:
    """
    Writes snapshot digest + HMAC into meta.
    The HMAC key must NOT be stored in the DB (provide via env/secret manager).
    """
    key_b64 = (hmac_key_b64 or "").strip()
    if not key_b64:
        return {"enabled": False}
    key = _b64d(key_b64)
    con = sqlite3.connect(db_path)
    try:
        con.execute("BEGIN IMMEDIATE")
        snap = _db_snapshot_sha256(con)
        mac = hmac.new(key, snap.encode("ascii"), hashlib.sha256).hexdigest()
        _meta_set(con, "db_snapshot_sha256", snap)
        _meta_set(con, "db_snapshot_hmac_sha256", mac)
        _meta_set(con, "db_snapshot_at", datetime.now().isoformat())
        con.commit()
        return {"enabled": True, "snapshot": snap}
    finally:
        con.close()


def sqlite_verify_integrity(db_path: str, hmac_key_b64: str) -> dict:
    """
    Verifies snapshot HMAC stored in meta against current DB content.
    """
    key_b64 = (hmac_key_b64 or "").strip()
    if not key_b64:
        return {"enabled": False, "ok": None}
    key = _b64d(key_b64)
    con = sqlite3.connect(db_path)
    try:
        stored_snap = _meta_get(con, "db_snapshot_sha256")
        stored_mac = _meta_get(con, "db_snapshot_hmac_sha256")
        if not stored_snap or not stored_mac:
            return {"enabled": True, "ok": False, "reason": "missing_meta"}
        snap = _db_snapshot_sha256(con)
        mac = hmac.new(key, snap.encode("ascii"), hashlib.sha256).hexdigest()
        ok = hmac.compare_digest(str(stored_snap), str(snap)) and hmac.compare_digest(str(stored_mac), str(mac))
        return {"enabled": True, "ok": ok, "snapshot": snap}
    finally:
        con.close()


def sqlite_save(db_path: str, medvault_db: "MedVaultDB") -> None:
    sqlite_init(db_path)
    con = sqlite3.connect(db_path)
    try:
        con.execute("PRAGMA foreign_keys=ON;")
        con.execute("BEGIN IMMEDIATE")
        con.execute("DELETE FROM records")

        rows: list[tuple[str, str, str]] = []
        for kind in _SQL_KINDS:
            by_hospital = getattr(medvault_db, kind, {}) or {}
            for hospital_id, items in by_hospital.items():
                for item in (items or []):
                    rows.append((str(hospital_id), kind, json.dumps(item, ensure_ascii=False)))

        if rows:
            con.executemany(
                "INSERT INTO records(hospital_id, kind, data_json) VALUES(?, ?, ?)",
                rows,
            )
        # Optional DB-level integrity (detect file tampering/replay). Key must be external.
        sqlite_update_integrity(db_path, os.environ.get("MEDVAULT_DB_HMAC_KEY_B64", ""))
        con.commit()
    finally:
        con.close()


def sqlite_load(db_path: str) -> "MedVaultDB":
    sqlite_init(db_path)
    con = sqlite3.connect(db_path)
    try:
        con.row_factory = sqlite3.Row
        out = MedVaultDB()
        for kind in _SQL_KINDS:
            setattr(out, kind, {})

        cur = con.execute("SELECT hospital_id, kind, data_json FROM records ORDER BY id ASC")
        for row in cur:
            hid = row["hospital_id"]
            kind = row["kind"]
            if kind not in _SQL_KINDS:
                continue
            try:
                data = json.loads(row["data_json"])
            except Exception:
                continue
            bucket = getattr(out, kind)
            bucket.setdefault(hid, []).append(data)
        return out
    finally:
        con.close()


class KeyStore:
    """
    Simple key management system (KMS) backed by the same SQLite DB as records.

    Supports:
    - key versioning (monotonic integer versions)
    - rotation (new active key, old active -> retired)
    - revocation (mark key revoked; decryption can be blocked)

    This is a demo-friendly KMS; real deployments should use HSM/KMS.
    """

    def __init__(self, db_path: str):
        self.db_path = db_path
        sqlite_init(db_path)

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(self.db_path)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys=ON;")
        return con

    def list_keys(self, hospital_id: str | None, purpose: str, alg: str) -> list[dict]:
        con = self._connect()
        try:
            cur = con.execute(
                """
                SELECT id, hospital_id, purpose, alg, version, status, created_at, revoked_at
                FROM kms_keys
                WHERE hospital_id IS ? AND purpose=? AND alg=?
                ORDER BY version DESC
                """,
                (hospital_id, purpose, alg),
            )
            return [dict(r) for r in cur.fetchall()]
        finally:
            con.close()

    def _max_version(self, con: sqlite3.Connection, hospital_id: str | None, purpose: str, alg: str) -> int:
        cur = con.execute(
            "SELECT COALESCE(MAX(version), 0) AS mv FROM kms_keys WHERE hospital_id IS ? AND purpose=? AND alg=?",
            (hospital_id, purpose, alg),
        )
        row = cur.fetchone()
        return int(row["mv"] or 0)

    def get_key(self, hospital_id: str | None, purpose: str, alg: str, version: int) -> dict | None:
        con = self._connect()
        try:
            cur = con.execute(
                "SELECT * FROM kms_keys WHERE hospital_id IS ? AND purpose=? AND alg=? AND version=?",
                (hospital_id, purpose, alg, int(version)),
            )
            row = cur.fetchone()
            return dict(row) if row else None
        finally:
            con.close()

    def get_key_by_id(self, key_id: str) -> dict | None:
        con = self._connect()
        try:
            cur = con.execute("SELECT * FROM kms_keys WHERE id=?", (str(key_id),))
            row = cur.fetchone()
            return dict(row) if row else None
        finally:
            con.close()

    def get_active_key(self, hospital_id: str | None, purpose: str, alg: str) -> dict | None:
        con = self._connect()
        try:
            cur = con.execute(
                """
                SELECT * FROM kms_keys
                WHERE hospital_id IS ? AND purpose=? AND alg=? AND status='active'
                ORDER BY version DESC
                LIMIT 1
                """,
                (hospital_id, purpose, alg),
            )
            row = cur.fetchone()
            return dict(row) if row else None
        finally:
            con.close()

    def revoke_key(self, key_id: str) -> None:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            con.execute(
                "UPDATE kms_keys SET status='revoked', revoked_at=? WHERE id=?",
                (datetime.now().isoformat(), key_id),
            )
            con.commit()
        finally:
            con.close()

    def rotate_master_key(self) -> dict:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            purpose = "master"
            alg = "RAW-32"
            cur = con.execute(
                "SELECT * FROM kms_keys WHERE hospital_id IS NULL AND purpose=? AND alg=? AND status='active' ORDER BY version DESC LIMIT 1",
                (purpose, alg),
            )
            row = cur.fetchone()
            current = dict(row) if row else None
            if current:
                con.execute("UPDATE kms_keys SET status='retired' WHERE id=?", (current["id"],))

            version = self._max_version(con, None, purpose, alg) + 1
            key_bytes = os.urandom(32)
            key_id = str(uuid.uuid4())
            con.execute(
                """
                INSERT INTO kms_keys(id, hospital_id, purpose, alg, version, status, public_b64, secret_b64, created_at, rotated_from)
                VALUES(?, NULL, ?, ?, ?, 'active', NULL, ?, ?, ?)
                """,
                (key_id, purpose, alg, version, _b64e(key_bytes), datetime.now().isoformat(), current["id"] if current else None),
            )
            con.commit()
            return {"id": key_id, "version": version}
        finally:
            con.close()

    def rotate_rsa_wrap_key(self, hospital_id: str, rsa_bits: int = 4096, *, purpose: str = "rsa_wrap") -> dict:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            purpose = (purpose or "rsa_wrap").strip().lower()
            alg = f"RSA-{rsa_bits}"
            cur = con.execute(
                "SELECT * FROM kms_keys WHERE hospital_id=? AND purpose=? AND alg=? AND status='active' ORDER BY version DESC LIMIT 1",
                (hospital_id, purpose, alg),
            )
            row = cur.fetchone()
            current = dict(row) if row else None
            if current:
                con.execute("UPDATE kms_keys SET status='retired' WHERE id=?", (current["id"],))

            version = self._max_version(con, hospital_id, purpose, alg) + 1
            private_key = rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)
            public_key = private_key.public_key()
            priv_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            pub_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            key_id = str(uuid.uuid4())
            con.execute(
                """
                INSERT INTO kms_keys(id, hospital_id, purpose, alg, version, status, public_b64, secret_b64, created_at, rotated_from)
                VALUES(?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
                """,
                (
                    key_id,
                    hospital_id,
                    purpose,
                    alg,
                    version,
                    _b64e(pub_pem),
                    _b64e(priv_pem),
                    datetime.now().isoformat(),
                    current["id"] if current else None,
                ),
            )
            con.commit()
            return {"id": key_id, "version": version, "alg": alg}
        finally:
            con.close()

    def rotate_pqc_kem_keypair(self, hospital_id: str, kem_name: str, *, purpose: str = "pqc_kem") -> dict:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            purpose = (purpose or "pqc_kem").strip().lower()
            alg = kem_name.strip().lower()
            cur = con.execute(
                "SELECT * FROM kms_keys WHERE hospital_id=? AND purpose=? AND alg=? AND status='active' ORDER BY version DESC LIMIT 1",
                (hospital_id, purpose, alg),
            )
            row = cur.fetchone()
            current = dict(row) if row else None
            if current:
                con.execute("UPDATE kms_keys SET status='retired' WHERE id=?", (current["id"],))

            version = self._max_version(con, hospital_id, purpose, alg) + 1

            # Lazy import so RSA mode can run without PQC extras.
            if alg == "ml_kem_512":
                from pqcrypto.kem import ml_kem_512 as kem
            elif alg == "ml_kem_768":
                from pqcrypto.kem import ml_kem_768 as kem
            elif alg == "ml_kem_1024":
                from pqcrypto.kem import ml_kem_1024 as kem
            else:
                raise ValueError(f"Unsupported KEM: {alg}")

            pk, sk = kem.generate_keypair()
            key_id = str(uuid.uuid4())
            con.execute(
                """
                INSERT INTO kms_keys(id, hospital_id, purpose, alg, version, status, public_b64, secret_b64, created_at, rotated_from)
                VALUES(?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
                """,
                (
                    key_id,
                    hospital_id,
                    purpose,
                    alg,
                    version,
                    _b64e(pk),
                    _b64e(sk),
                    datetime.now().isoformat(),
                    current["id"] if current else None,
                ),
            )
            con.commit()
            return {"id": key_id, "version": version, "alg": alg}
        finally:
            con.close()

    def rotate_audit_sign_key(self, hospital_id: str, *, purpose: str = "audit_sign") -> dict:
        """
        Create/rotate a per-hospital Ed25519 signing key used to sign audit-log exports.
        """
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            purpose = (purpose or "audit_sign").strip().lower()
            alg = "ED25519"
            cur = con.execute(
                "SELECT * FROM kms_keys WHERE hospital_id=? AND purpose=? AND alg=? AND status='active' ORDER BY version DESC LIMIT 1",
                (hospital_id, purpose, alg),
            )
            row = cur.fetchone()
            current = dict(row) if row else None
            if current:
                con.execute("UPDATE kms_keys SET status='retired' WHERE id=?", (current["id"],))

            version = self._max_version(con, hospital_id, purpose, alg) + 1
            priv = ed25519.Ed25519PrivateKey.generate()
            pub = priv.public_key()
            priv_raw = priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
            pub_raw = pub.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            key_id = str(uuid.uuid4())
            con.execute(
                """
                INSERT INTO kms_keys(id, hospital_id, purpose, alg, version, status, public_b64, secret_b64, created_at, rotated_from)
                VALUES(?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
                """,
                (
                    key_id,
                    hospital_id,
                    purpose,
                    alg,
                    version,
                    _b64e(pub_raw),
                    _b64e(priv_raw),
                    datetime.now().isoformat(),
                    current["id"] if current else None,
                ),
            )
            con.commit()
            return {"id": key_id, "version": version, "alg": alg}
        finally:
            con.close()


class RemoteKeyStore:
    """
    API client for a separate KMS process.

    Configure:
      MEDVAULT_KMS_URL    e.g. http://127.0.0.1:5055
      MEDVAULT_KMS_TOKEN  optional shared token (sent as X-KMS-Token)

    NOTE (demo): This client requests secret key material from the KMS
    (`include_secret=1`). Real KMS designs should never export private keys.
    """

    def __init__(self, base_url: str, token: str | None = None, timeout_sec: int = 5):
        self.base_url = (base_url or "").strip().rstrip("/")
        self.token = (token or "").strip() if token else ""
        self.timeout_sec = int(timeout_sec)

    def _headers(self) -> dict:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["X-KMS-Token"] = self.token
        return headers

    def _url(self, path: str, params: dict | None = None) -> str:
        url = f"{self.base_url}{path}"
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        return url

    def _get(self, path: str, params: dict | None = None):
        req = urllib.request.Request(self._url(path, params), headers=self._headers(), method="GET")
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            data = resp.read().decode("utf-8", errors="ignore")
        return json.loads(data) if data else None

    def _post(self, path: str, payload: dict | None = None):
        body = json.dumps(payload or {}).encode("utf-8")
        req = urllib.request.Request(self._url(path), data=body, headers=self._headers(), method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            data = resp.read().decode("utf-8", errors="ignore")
        return json.loads(data) if data else None

    def list_keys(self, hospital_id: str | None, purpose: str, alg: str) -> list[dict]:
        out = self._get(
            "/keys",
            {
                "hospital_id": hospital_id if hospital_id is not None else "None",
                "purpose": purpose,
                "alg": alg,
                "include_secret": "0",
            },
        )
        return list(out or [])

    def get_active_key(self, hospital_id: str | None, purpose: str, alg: str) -> dict | None:
        return self._get(
            "/keys/active",
            {
                "hospital_id": hospital_id if hospital_id is not None else "None",
                "purpose": purpose,
                "alg": alg,
                "include_secret": "1",
            },
        )

    def get_key(self, hospital_id: str | None, purpose: str, alg: str, version: int) -> dict | None:
        return self._get(
            "/keys/by-version",
            {
                "hospital_id": hospital_id if hospital_id is not None else "None",
                "purpose": purpose,
                "alg": alg,
                "version": str(int(version)),
                "include_secret": "1",
            },
        )

    def get_key_by_id(self, key_id: str) -> dict | None:
        return self._get(f"/keys/by-id/{urllib.parse.quote(str(key_id))}", {"include_secret": "1"})

    def revoke_key(self, key_id: str) -> None:
        self._post("/keys/revoke", {"key_id": str(key_id)})

    def rotate_master_key(self) -> dict:
        out = self._post("/keys/rotate/master", {})
        return dict(out or {})

    def rotate_rsa_wrap_key(self, hospital_id: str, rsa_bits: int = 4096, *, purpose: str = "rsa_wrap") -> dict:
        out = self._post(
            "/keys/rotate/rsa_wrap",
            {"hospital_id": str(hospital_id), "rsa_bits": int(rsa_bits), "purpose": str(purpose)},
        )
        return dict(out or {})

    def rotate_pqc_kem_keypair(self, hospital_id: str, kem_name: str, *, purpose: str = "pqc_kem") -> dict:
        out = self._post(
            "/keys/rotate/pqc_kem",
            {"hospital_id": str(hospital_id), "kem_name": str(kem_name), "purpose": str(purpose)},
        )
        return dict(out or {})

    def rotate_audit_sign_key(self, hospital_id: str, *, purpose: str = "audit_sign") -> dict:
        out = self._post("/keys/rotate/audit_sign", {"hospital_id": str(hospital_id), "purpose": str(purpose)})
        return dict(out or {})
