import os
import json
import time
import secrets
from dataclasses import dataclass
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives import hmac as hmac_lib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MAGIC = b"AKMS"
VERSION = 1


@dataclass
class KeyMeta:
    key_id: str
    label: str
    alg: str
    bits: int
    created: int
    state: str  # active | retiring | disabled
    uses: int


class KeyStore:
    def __init__(self, path: str = "kms/keystore.json"):
        self.path = str(path)
        self.db = {"kdf": {"name": "PBKDF2-HMAC-SHA256", "iters": 200_000}, "keys": []}
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as f:
                self.db = json.load(f)

    def save(self):
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(self.db, f, ensure_ascii=False, indent=2)

    def _derive_kek(self, password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=self.db["kdf"]["iters"],
        )
        return kdf.derive(password.encode("utf-8"))

    def new_key(self, label: str, password: str, bits: int = 256) -> KeyMeta:
        if bits not in (128, 192, 256):
            raise ValueError("Unsupported AES key size")
        aes_key = secrets.token_bytes(bits // 8)
        key_id = secrets.token_hex(8)
        salt = secrets.token_bytes(16)
        kek = self._derive_kek(password, salt)
        nonce = secrets.token_bytes(12)
        wrapped = AESGCM(kek).encrypt(nonce, aes_key, None)

        meta = {
            "key_id": key_id,
            "label": label,
            "alg": "AES",
            "bits": bits,
            "created": int(time.time()),
            "state": "active",
            "uses": 0,
            "wrap": {
                "salt": salt.hex(),
                "nonce": nonce.hex(),
                "blob": wrapped.hex(),
            },
        }
        self.db["keys"].append(meta)
        self.save()
        return KeyMeta(**{k: meta[k] for k in ("key_id", "label", "alg", "bits", "created", "state", "uses")})

    def _unwrap(self, rec: dict, password: str) -> bytes:
        salt = bytes.fromhex(rec["wrap"]["salt"])
        nonce = bytes.fromhex(rec["wrap"]["nonce"])
        blob = bytes.fromhex(rec["wrap"]["blob"])
        kek = self._derive_kek(password, salt)
        return AESGCM(kek).decrypt(nonce, blob, None)

    def get_active_key(self, label: str, password: str):
        for state in ("active", "retiring"):
            for rec in reversed(self.db["keys"]):
                if rec["label"] == label and rec["state"] == state:
                    key = self._unwrap(rec, password)
                    return rec, key
        raise KeyError(f"No key found for label '{label}'")

    def get_key_by_id(self, key_id: str, password: str):
        for rec in self.db["keys"]:
            if rec["key_id"] == key_id:
                if rec["state"] == "disabled":
                    raise PermissionError("Key is disabled")
                key = self._unwrap(rec, password)
                return rec, key
        raise KeyError(f"Key '{key_id}' not found")

    def increment_uses(self, key_id: str):
        for rec in self.db["keys"]:
            if rec["key_id"] == key_id:
                rec["uses"] = rec.get("uses", 0) + 1
                self.save()
                return

    def rotate(self, label: str, password: str) -> KeyMeta:
        for rec in self.db["keys"]:
            if rec["label"] == label and rec["state"] == "active":
                rec["state"] = "retiring"
        self.save()
        return self.new_key(label, password)


# --- Container helpers ---

def pack_header(h: dict) -> bytes:
    blob = json.dumps(h, separators=(",", ":")).encode("utf-8")
    return MAGIC + len(blob).to_bytes(2, "big") + blob


def unpack_header(fp) -> dict:
    magic = fp.read(4)
    if magic != MAGIC:
        raise ValueError("Invalid container header (bad magic)")
    ln_bytes = fp.read(2)
    if len(ln_bytes) != 2:
        raise ValueError("Invalid container header (truncated length)")
    ln = int.from_bytes(ln_bytes, "big")
    raw = fp.read(ln)
    if len(raw) != ln:
        raise ValueError("Invalid container header (truncated payload)")
    return json.loads(raw.decode("utf-8"))


def read_container_header(in_path: str) -> dict:
    with open(in_path, "rb") as f:
        return unpack_header(f)


# --- AES-GCM (AEAD) ---

def enc_gcm(in_path: str, out_path: str, key: bytes, key_id: str):
    with open(in_path, "rb") as f:
        data = f.read()
    nonce = secrets.token_bytes(12)
    h = {
        "v": VERSION,
        "mode": "GCM",
        "key_id": key_id,
        "nonce": nonce.hex(),
        "alg": f"AES-{len(key) * 8}-GCM",
    }
    aad = pack_header(h)
    ct = AESGCM(key).encrypt(nonce, data, aad)
    with open(out_path, "wb") as f:
        f.write(aad)
        f.write(ct)


def dec_gcm(in_path: str, out_path: str, key: bytes):
    with open(in_path, "rb") as f:
        hdr = unpack_header(f)
        body = f.read()
    if hdr.get("mode") != "GCM":
        raise ValueError("Container mode mismatch: expected GCM")
    nonce = bytes.fromhex(hdr["nonce"])
    pt = AESGCM(key).decrypt(nonce, body, pack_header(hdr))
    with open(out_path, "wb") as f:
        f.write(pt)


# --- AES-CBC + HMAC-SHA256 (Encrypt-then-MAC with HKDF subkeys) ---

def _derive_cbc_subkeys(master_key: bytes, iv: bytes):
    hkdf_enc = HKDF(algorithm=hashes.SHA256(), length=len(master_key), salt=iv, info=b"aes-cbc-enc")
    hkdf_mac = HKDF(algorithm=hashes.SHA256(), length=32, salt=iv, info=b"aes-cbc-hmac")
    return hkdf_enc.derive(master_key), hkdf_mac.derive(master_key)


def enc_cbc_hmac(in_path: str, out_path: str, key: bytes, key_id: str):
    iv = secrets.token_bytes(16)
    enc_key, mac_key = _derive_cbc_subkeys(key, iv)
    h = {
        "v": VERSION,
        "mode": "CBC-HMAC",
        "key_id": key_id,
        "iv": iv.hex(),
        "alg": f"AES-{len(enc_key) * 8}-CBC",
        "mac": "HMAC-SHA256",
    }
    header = pack_header(h)
    with open(in_path, "rb") as fi:
        pt = fi.read()
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    enc = cipher.encryptor()
    padder = padding.PKCS7(128).padder()
    c = enc.update(padder.update(pt) + padder.finalize()) + enc.finalize()
    mac = hmac_lib.HMAC(mac_key, hashes.SHA256())
    mac.update(header)
    mac.update(c)
    tag = mac.finalize()
    with open(out_path, "wb") as fo:
        fo.write(header + c + tag)


def dec_cbc_hmac(in_path: str, out_path: str, key: bytes):
    with open(in_path, "rb") as f:
        hdr = unpack_header(f)
        body = f.read()
    if hdr.get("mode") != "CBC-HMAC":
        raise ValueError("Container mode mismatch: expected CBC-HMAC")
    if len(body) < 48:
        raise ValueError("Invalid container body")
    iv = bytes.fromhex(hdr["iv"])
    enc_key, mac_key = _derive_cbc_subkeys(key, iv)
    c, tag = body[:-32], body[-32:]
    mac = hmac_lib.HMAC(mac_key, hashes.SHA256())
    mac.update(pack_header(hdr))
    mac.update(c)
    mac.verify(tag)
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    dec = cipher.decryptor()
    unpad = padding.PKCS7(128).unpadder()
    pt = unpad.update(dec.update(c) + dec.finalize()) + unpad.finalize()
    with open(out_path, "wb") as fo:
        fo.write(pt)
