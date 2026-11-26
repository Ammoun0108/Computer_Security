"""ECDSA P-256 helpers shared by the simulated phone, the browser app and the vehicle.

P-256 is used because it is what WebCrypto supports everywhere and what the
Car Connectivity Consortium Digital Key uses. Signatures are raw r||s (64 bytes),
the format WebCrypto produces, and are converted to DER only for verification.
"""
from __future__ import annotations

import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

DOMAIN = b"VEHICLE-TRUST-V1\n"
MAX_MESSAGE_BYTES = 4096


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    if not isinstance(s, str):
        raise ValueError("expected base64 text")
    return base64.b64decode(s, validate=True)


def canonical(obj) -> bytes:
    """Deterministic JSON: sorted keys, no spaces, ASCII. The browser app mirrors this."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def signing_input(msg_type: str, body: dict) -> bytes:
    return DOMAIN + msg_type.encode("ascii") + b"\n" + canonical(body)


def load_public(spki_b64: str) -> ec.EllipticCurvePublicKey:
    key = serialization.load_der_public_key(b64d(spki_b64))
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise ValueError("only P-256 public keys are accepted")
    return key


def key_id_of(spki_b64: str) -> str:
    """Short stable identifier of a public key (first 8 bytes of SHA-256 of the SPKI)."""
    return hashlib.sha256(b64d(spki_b64)).hexdigest()[:16]


def fingerprint(key_id: str) -> str:
    """Human-comparable form shown on the phone and on the in-car screen: 'A1B2-C3D4-E5F6-0718'."""
    k = key_id.upper()
    return "-".join(k[i:i + 4] for i in range(0, len(k), 4))


def verify(spki_b64: str, msg_type: str, body: dict, sig_b64: str) -> bool:
    try:
        raw = b64d(sig_b64)
        if len(raw) != 64:
            return False
        der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        load_public(spki_b64).verify(der, signing_input(msg_type, body), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def sign_raw(private_key: ec.EllipticCurvePrivateKey, msg_type: str, body: dict) -> str:
    der = private_key.sign(signing_input(msg_type, body), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return b64e(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
