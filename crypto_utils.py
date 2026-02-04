# ================================================================================
# crypto_utils.py — Fonctions cryptographiques (IV, AAD)
# ================================================================================

import os
import hmac
import hashlib


def derive_iv(key: bytes, role: str, seq: int, length: int = 12) -> bytes:
    """
    IV = HMAC(key, b"IV" || role || seq)[:12]
    Unique par message → nécessaire pour AES-GCM.
    """
    msg = b"IV" + role.encode() + seq.to_bytes(8, "big")
    full = hmac.new(key, msg, hashlib.sha256).digest()
    return full[:length]


def build_aad(version: int, msg_type: str, seq: int, ts: int, nonce: str) -> bytes:
    """
    AAD = "version|type|seq|timestamp|nonce"
    Authentifié mais non chiffré.
    """
    aad_str = f"{version}|{msg_type}|{seq}|{ts}|{nonce}"
    return aad_str.encode("utf-8")
