"""Ed25519 keys, canonical JSON and signatures."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def canonical(obj) -> bytes:
    """Deterministic JSON encoding used for everything that is signed."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Key:
    private: Ed25519PrivateKey

    @classmethod
    def from_seed(cls, seed: bytes) -> "Key":
        """Deterministic key for reproducible experiments (seed is hashed to 32 bytes)."""
        return cls(Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed).digest()))

    @property
    def public_bytes(self) -> bytes:
        return self.private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    @property
    def keyid(self) -> str:
        return sha256(self.public_bytes)[:16]

    def sign(self, obj) -> dict:
        return {"keyid": self.keyid, "sig": self.private.sign(canonical(obj)).hex()}


def verify(public_bytes: bytes, obj, sig_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(bytes.fromhex(sig_hex), canonical(obj))
        return True
    except (InvalidSignature, ValueError):
        return False
