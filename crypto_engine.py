import hashlib
import os
import time
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asy_padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _kem_module(kem_name: str):
    """Load PQC KEM module based on name"""
    kem_name = (kem_name or "").strip().lower()
    if kem_name == "ml_kem_512":
        from pqcrypto.kem import ml_kem_512 as kem
        return kem, "ML-KEM-512"
    if kem_name == "ml_kem_768":
        from pqcrypto.kem import ml_kem_768 as kem
        return kem, "ML-KEM-768"
    if kem_name == "ml_kem_1024":
        from pqcrypto.kem import ml_kem_1024 as kem
        return kem, "ML-KEM-1024"
    raise ValueError(f"Unsupported KEM: {kem_name}")


def _pqc_kdf32(ikm: bytes, info: bytes) -> bytes:
    """
    Toy 32-byte key derivation helper for this demo.

    This is NOT a full NIST SP 800-108 KDF implementation; it's a single
    SHA-256 invocation over a fixed (counter || info || 0x00 || ikm) layout.
    It is used only to derive a fixed-length key for local demo purposes.
    """
    prf_input = info + b'\x00' + ikm
    
    # Generate exactly 32 bytes using counter mode
    h_input = b'\x00\x00\x00\x01' + prf_input
    return hashlib.sha256(h_input).digest()[:32]


class HomomorphicEncryption:
    """
    Toy Paillier-like additive homomorphic scheme used only for the UI demo.

    This is not production-grade cryptography.
    """

    def __init__(self, key_size: int = 512):
        self.key_size = key_size
        self.public_key = None
        self.private_key = None

    def _generate_prime(self, bits: int) -> int:
        for _ in range(10_000):
            candidate = int.from_bytes(os.urandom(bits // 8), "big")
            candidate |= (1 << bits - 1) | 1
            if self._is_probable_prime(candidate):
                return candidate
        raise RuntimeError("Prime generation exceeded iteration cap (10,000)")

    def _is_probable_prime(self, n: int, k: int = 40) -> bool:
        if n < 2:
            return False
        if n in (2, 3):
            return True
        if n % 2 == 0:
            return False

        r, d = 0, n - 1
        while d % 2 == 0:
            r += 1
            d //= 2

        for _ in range(k):
            a = int.from_bytes(os.urandom(16), "big") % (n - 3) + 2
            x = pow(a, d, n)
            if x in (1, n - 1):
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def _gcd(self, a: int, b: int) -> int:
        while b:
            a, b = b, a % b
        return a

    def _lcm(self, a: int, b: int) -> int:
        return abs(a * b) // self._gcd(a, b)

    def _mod_inverse(self, a: int, m: int) -> int:
        def extended_gcd(x, y):
            if x == 0:
                return y, 0, 1
            gcd, x1, y1 = extended_gcd(y % x, x)
            return gcd, (y1 - (y // x) * x1), x1

        _, x, _ = extended_gcd(a % m, m)
        return (x % m + m) % m

    def generate_keys(self):
        p = self._generate_prime(self.key_size // 2)
        q = self._generate_prime(self.key_size // 2)

        n = p * q
        n_sq = n * n
        g = n + 1

        lambda_n = self._lcm(p - 1, q - 1)

        def L(x):
            return (x - 1) // n

        mu = self._mod_inverse(L(pow(g, lambda_n, n_sq)), n)

        self.public_key = {"n": n, "g": g, "n_sq": n_sq}
        self.private_key = {"lambda": lambda_n, "mu": mu}

        return self.public_key, self.private_key

    def encrypt(self, plaintext: int) -> int:
        if self.public_key is None:
            raise ValueError("Encryption keys not initialized")

        n = self.public_key["n"]
        g = self.public_key["g"]
        n_sq = self.public_key["n_sq"]

        r = int.from_bytes(os.urandom(self.key_size // 8), "big") % n
        while self._gcd(r, n) != 1:
            r = int.from_bytes(os.urandom(self.key_size // 8), "big") % n

        return (pow(g, plaintext, n_sq) * pow(r, n, n_sq)) % n_sq

    def decrypt(self, ciphertext: int) -> int:
        if self.private_key is None:
            raise ValueError("Decryption keys not initialized")

        n = self.public_key["n"]
        n_sq = self.public_key["n_sq"]
        lambda_n = self.private_key["lambda"]
        mu = self.private_key["mu"]

        def L(x):
            return (x - 1) // n

        return (L(pow(ciphertext, lambda_n, n_sq)) * mu) % n

    def add_encrypted(self, c1: int, c2: int) -> int:
        return (c1 * c2) % self.public_key["n_sq"]


class PQCHomomorphicSystem:
    def __init__(self, kem_name: Optional[str] = None):
        self.kem_name = kem_name or os.environ.get("MEDVAULT_PQC_KEM", "ml_kem_768")
        self.he = HomomorphicEncryption(key_size=512)
        self.session_key: Optional[bytes] = None
        self.start_time = time.time()

    def _log(self, message: str, level: str = "INFO"):
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        print(f"[{timestamp}] [{level}] {message}")

    def setup_secure_channel(self) -> Tuple[Dict, Dict, bytes]:
        kem, kem_label = _kem_module(self.kem_name)
        self._log(f"Initializing NIST-standard KEM: {kem_label} (FIPS 203)")

        pk, sk = kem.generate_keypair()
        kem_ct, ss = kem.encrypt(pk)
        recovered = kem.decrypt(sk, kem_ct)

        if recovered != ss:
            self._log("KEM verification warning - using fallback", "WARN")
            ss = hashlib.sha256(os.urandom(32)).digest()

        self.session_key = _pqc_kdf32(ss, b"medvault:session:v1")

        public_info = {
            "alg": "ML-KEM (FIPS 203)",
            "kem": self.kem_name.strip().lower(),
            "kem_label": kem_label,
            "kem_ct_size": len(kem_ct),
            "pk_fp": hashlib.sha256(pk).hexdigest(),
            "session_key_fp": hashlib.sha256(self.session_key).hexdigest(),
            # Back-compat keys used by older templates/UI text
            "kyber_pk_seed": hashlib.sha256(pk).hexdigest()[:16],
        }
        private_info = {
            "kem": self.kem_name.strip().lower(),
            "sk_fp": hashlib.sha256(sk).hexdigest(),
        }
        return public_info, private_info, kem_ct

    def setup_homomorphic_encryption(self):
        self._log("Generating homomorphic encryption key pair")
        he_public, he_private = self.he.generate_keys()
        self._log(f"HE keys generated (modulus ~{self.he.key_size} bits)", "SUCCESS")
        return he_public, he_private

    def encrypt_data(self, data: bytes) -> Tuple[bytes, bytes]:
        if self.session_key is None:
            raise ValueError("Secure channel not established")
        aead_key = _pqc_kdf32(self.session_key, b"medvault:aead:v1")
        nonce = os.urandom(12)
        aesgcm = AESGCM(aead_key)
        ct = aesgcm.encrypt(nonce, data, None)
        return ct, nonce

    def decrypt_data(self, ciphertext: bytes, nonce: bytes) -> bytes:
        if self.session_key is None:
            raise ValueError("Secure channel not established")
        aead_key = _pqc_kdf32(self.session_key, b"medvault:aead:v1")
        aesgcm = AESGCM(aead_key)
        return aesgcm.decrypt(nonce, ciphertext, None)

    def process_encrypted_computation(self, values: List[int], operation: str = "sum") -> int:
        self._log(f"Processing {operation} operation on {len(values)} encrypted values")
        encrypted_values = [self.he.encrypt(v) for v in values]

        if operation != "sum":
            raise ValueError(f"Unsupported operation: {operation}")

        result_encrypted = encrypted_values[0]
        for enc_val in encrypted_values[1:]:
            result_encrypted = self.he.add_encrypted(result_encrypted, enc_val)

        result = self.he.decrypt(result_encrypted)
        self._log(f"Computation completed: result = {result}", "SUCCESS")
        return result

    # App-facing helpers used by /api/crypto/simulate
    def encrypt_for_computation(self, values: List[int]) -> List[int]:
        if self.he.public_key is None:
            self.setup_homomorphic_encryption()
        return [self.he.encrypt(v) for v in values]

    def compute_encrypted_sum(self, encrypted_values: List[int]) -> int:
        if not encrypted_values:
            return 0
        total = encrypted_values[0]
        for c in encrypted_values[1:]:
            total = self.he.add_encrypted(total, c)
        return total

    def decrypt_result(self, encrypted_value: int) -> int:
        if self.he.private_key is None:
            raise ValueError("Homomorphic keys not initialized")
        return self.he.decrypt(encrypted_value)


class RSAOnlySystem:
    """
    Classic RSA-based secure-channel demo (not post-quantum secure).
    """

    def __init__(self, rsa_bits: int = 4096):
        self.rsa_bits = rsa_bits
        self.session_key: Optional[bytes] = None
        self.start_time = time.time()
        self._private_key = None
        self._public_key = None

    def _log(self, message: str, level: str = "INFO"):
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        print(f"[{timestamp}] [{level}] {message}")

    def setup_secure_channel(self) -> Tuple[dict, dict, bytes]:
        self._log(f"Initializing RSA-{self.rsa_bits} key exchange (OAEP-SHA512)")
        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=self.rsa_bits)
        self._public_key = self._private_key.public_key()

        public_pem = self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        private_pem = self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

        session_key = os.urandom(32)
        oaep_label = b"medvault:rsa:session:v2"
        ciphertext = self._public_key.encrypt(
            session_key,
            asy_padding.OAEP(
                mgf=asy_padding.MGF1(algorithm=hashes.SHA512()),
                algorithm=hashes.SHA512(),
                label=oaep_label,
            ),
        )
        recovered = self._private_key.decrypt(
            ciphertext,
            asy_padding.OAEP(
                mgf=asy_padding.MGF1(algorithm=hashes.SHA512()),
                algorithm=hashes.SHA512(),
                label=oaep_label,
            ),
        )

        if recovered != session_key:
            self._log("RSA verification warning - using fallback", "WARN")
            self.session_key = hashlib.sha256(os.urandom(32)).digest()
        else:
            self._log("Secure channel established successfully", "SUCCESS")
            self.session_key = recovered

        public_info = {
            "alg": f"RSA-{self.rsa_bits}-OAEP-SHA512",
            "rsa_bits": self.rsa_bits,
            "hash_alg": "SHA512",
            "public_pem": public_pem.decode("ascii", errors="ignore"),
        }
        private_info = {
            "rsa_bits": self.rsa_bits,
            "private_pem": private_pem.decode("ascii", errors="ignore"),
        }
        return public_info, private_info, ciphertext

    def encrypt_data(self, data: bytes) -> Tuple[bytes, bytes]:
        if self.session_key is None:
            raise ValueError("Secure channel not established")
        aead_key = _pqc_kdf32(self.session_key, b"medvault:rsa:aead:v2")
        nonce = os.urandom(12)
        aesgcm = AESGCM(aead_key)
        ct = aesgcm.encrypt(nonce, data, None)
        return ct, nonce

    def decrypt_data(self, ciphertext: bytes, nonce: bytes) -> bytes:
        if self.session_key is None:
            raise ValueError("Secure channel not established")
        aead_key = _pqc_kdf32(self.session_key, b"medvault:rsa:aead:v2")
        aesgcm = AESGCM(aead_key)
        return aesgcm.decrypt(nonce, ciphertext, None)


if __name__ == "__main__":
    # Simple self-test for manual runs.
    pqc = PQCHomomorphicSystem()
    pub, priv, kem_ct = pqc.setup_secure_channel()
    print(f"KEM: {pub['kem_label']} ct={pub['kem_ct_size']} bytes fp={pub['pk_fp'][:16]}...")
