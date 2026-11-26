"""Simulated phone wallet: holds a device private key that never leaves the phone.

The browser app (cloud_api/static/index.html) does the same with WebCrypto;
this class is used by tests, attack scripts and the evaluation suite.
"""
from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .crypto import b64e, fingerprint, key_id_of, sign_raw


class PhoneWallet:
    def __init__(self, label: str = "phone") -> None:
        self.label = label
        self._key = ec.generate_private_key(ec.SECP256R1())
        spki = self._key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.public_b64 = b64e(spki)
        self.key_id = key_id_of(self.public_b64)
        self.counter = 0

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.key_id)

    def _signed(self, msg_type: str, vehicle_id: str, now: float, **fields) -> dict:
        self.counter += 1
        body = dict(vehicle_id=vehicle_id, device_key_id=self.key_id,
                    counter=self.counter, issued_at=int(now), **fields)
        return {"type": msg_type, "body": body, "sig": sign_raw(self._key, msg_type, body)}

    # --- messages -------------------------------------------------------------
    def pair_request(self, vehicle_id: str, now: float, role: str = "owner") -> dict:
        """Self-signed: proves possession of the key. Still needs in-car approval."""
        return self._signed("pair_request", vehicle_id, now, device_pub=self.public_b64,
                            role=role, label=self.label[:32])

    def intent(self, vehicle_id: str, action: str, now: float) -> dict:
        return self._signed("intent", vehicle_id, now, action=action)

    def delegate(self, vehicle_id: str, grantee_pub: str, now: float, role: str = "driver",
                 actions=("lock", "unlock"), expires_at: int | None = None, label: str = "") -> dict:
        return self._signed("delegate", vehicle_id, now, grantee_pub=grantee_pub, role=role,
                            actions=sorted(actions), expires_at=expires_at, label=label[:32])

    def revoke(self, vehicle_id: str, target_key_id: str, now: float) -> dict:
        return self._signed("revoke", vehicle_id, now, target_key_id=target_key_id)

    def approve_owner(self, vehicle_id: str, pending_key_id: str, now: float) -> dict:
        return self._signed("approve_owner", vehicle_id, now, target_key_id=pending_key_id)

    def cancel_pending(self, vehicle_id: str, pending_key_id: str, now: float) -> dict:
        return self._signed("cancel_pending", vehicle_id, now, target_key_id=pending_key_id)

    def clear_lockdown(self, vehicle_id: str, now: float) -> dict:
        return self._signed("clear_lockdown", vehicle_id, now)
