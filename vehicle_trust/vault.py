"""OwnershipVault: the vehicle's own record of which phone keys may command it.

This is the core of Idea 1. In production systems the *cloud* decides who owns
a car, so a compromised admin or dealer portal can re-assign ownership and the
car obeys the new "owner" (Subaru STARLINK 2024, dealer-portal ownership
transfer 2025, cross-vehicle authorization failures at three OEMs, USENIX Sec '26).
Here the vehicle keeps the list itself, and the cloud is only a courier:

  pair_request    a phone asks to be added; it must prove possession of its key
  cabin_approve   someone physically in the car confirms the fingerprint shown
                  on the in-car screen matches the phone (numeric comparison)
  cooling-off     if the car already has an owner, a cabin-approved new key only
                  becomes active after `cooling_off_s`, unless an existing owner
                  approves it now. Any owner can cancel it meanwhile. A thief who
                  is physically in the car cannot silently become its owner.
  delegate        an owner signs a key for another driver, with allowed actions
                  and an expiry (key sharing)
  revoke          an owner removes a key (cannot remove the last owner)
  intent          a signed command; checked against the signer's role/actions

Every signed message carries the signer's key id, a per-device counter that
must strictly increase (replay protection) and an issue time that must be
within `max_skew_s` of the vehicle clock.

All changes are written to an append-only, hash-chained log so ownership
history is tamper-evident and can be audited (verify_log()).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from shared.can_frame import ACTIONS

from .crypto import MAX_MESSAGE_BYTES, canonical, fingerprint, key_id_of, load_public, verify

ALL_ACTIONS = frozenset(ACTIONS)
SIGNED_TYPES = {"intent", "delegate", "revoke", "approve_owner", "cancel_pending",
                "clear_lockdown", "pair_request"}
ROLES = ("owner", "driver")


@dataclass
class Device:
    key_id: str
    public_b64: str
    role: str
    actions: frozenset
    expires_at: int | None
    added_by: str
    added_at: float
    label: str = ""
    last_counter: int = 0

    def allows(self, action: str, now: float) -> tuple[bool, str]:
        if self.expires_at is not None and now >= self.expires_at:
            return False, "key_expired"
        if self.role == "owner" or action in self.actions:
            return True, "accepted"
        return False, "action_not_permitted"

    def public_view(self) -> dict:
        return dict(key_id=self.key_id, fingerprint=fingerprint(self.key_id), role=self.role,
                    actions=sorted(self.actions) if self.role != "owner" else sorted(ALL_ACTIONS),
                    expires_at=self.expires_at, added_by=self.added_by, label=self.label)


@dataclass
class Result:
    ok: bool
    reason: str
    msg_type: str = ""
    signer: str = ""
    action: str | None = None
    data: dict = field(default_factory=dict)


class OwnershipVault:
    def __init__(self, vehicle_id: str, clock, *, cooling_off_s: float = 72 * 3600,
                 pairing_window_s: float = 300.0, max_skew_s: float = 300.0) -> None:
        self.vehicle_id, self.clock = vehicle_id, clock
        self.cooling_off_s, self.pairing_window_s, self.max_skew_s = cooling_off_s, pairing_window_s, max_skew_s
        self.devices: dict[str, Device] = {}
        self.pending_pair: dict[str, dict] = {}
        self.pending_owner: dict[str, dict] = {}
        self.log: list[dict] = []
        self._counters: dict[str, int] = {}

    # --- log -------------------------------------------------------------------
    def _log(self, event: str, key_id: str = "", by: str = "", **detail) -> None:
        prev = self.log[-1]["hash"] if self.log else "0" * 64
        entry = dict(seq=len(self.log) + 1, time=round(self.clock.now(), 3), event=event,
                     key_id=key_id, by=by, detail=detail, prev=prev)
        entry["hash"] = hashlib.sha256(canonical(entry)).hexdigest()
        self.log.append(entry)

    def verify_log(self) -> bool:
        prev = "0" * 64
        for e in self.log:
            body = {k: v for k, v in e.items() if k != "hash"}
            if e["prev"] != prev or hashlib.sha256(canonical(body)).hexdigest() != e["hash"]:
                return False
            prev = e["hash"]
        return True

    # --- queries ----------------------------------------------------------------
    def owners(self) -> list[Device]:
        return [d for d in self.devices.values() if d.role == "owner"]

    def cabin_screen(self) -> list[dict]:
        """What the in-car display shows: phones waiting for approval, by fingerprint."""
        self._expire_pairs()
        return [dict(key_id=k, fingerprint=fingerprint(k), role=v["role"], label=v["label"])
                for k, v in self.pending_pair.items()]

    def state(self) -> dict:
        self.tick()
        return dict(devices=[d.public_view() for d in self.devices.values()],
                    pending_owner=[dict(key_id=k, fingerprint=fingerprint(k),
                                        effective_at=v["effective_at"], label=v["label"])
                                   for k, v in self.pending_owner.items()],
                    pending_pair=self.cabin_screen(), log_ok=self.verify_log(),
                    log=self.log[-50:])

    # --- time-based transitions ----------------------------------------------
    def _expire_pairs(self) -> None:
        now = self.clock.now()
        for k in [k for k, v in self.pending_pair.items() if now - v["requested_at"] > self.pairing_window_s]:
            del self.pending_pair[k]

    def tick(self) -> None:
        now = self.clock.now()
        for k, v in list(self.pending_owner.items()):
            if now >= v["effective_at"]:
                del self.pending_owner[k]
                self._add(k, v["public_b64"], "owner", ALL_ACTIONS, None, "cooling_off_elapsed", v["label"])

    def _add(self, key_id, pub, role, actions, expires_at, by, label="") -> Device:
        dev = Device(key_id, pub, role, frozenset(actions), expires_at, by, self.clock.now(), label)
        self.devices[key_id] = dev
        self._log("device_added", key_id, by, role=role, actions=sorted(actions), expires_at=expires_at)
        return dev

    # --- physical presence (in-car screen) -----------------------------------------
    def cabin_approve(self, key_id: str) -> Result:
        """Called only from the in-car interface: someone physically in the car confirmed it."""
        self._expire_pairs()
        req = self.pending_pair.pop(key_id, None)
        if req is None:
            return Result(False, "no_pending_request")
        if not self.owners():
            self._add(key_id, req["public_b64"], "owner", ALL_ACTIONS, None, "cabin_first_owner", req["label"])
            return Result(True, "enrolled_owner")
        effective_at = self.clock.now() + self.cooling_off_s
        self.pending_owner[key_id] = dict(public_b64=req["public_b64"], effective_at=effective_at,
                                          label=req["label"])
        self._log("owner_pending", key_id, "cabin", effective_at=effective_at)
        return Result(True, "cooling_off", data=dict(effective_at=effective_at))

    # --- signed messages -----------------------------------------------------------
    def submit(self, msg) -> Result:
        """Entry point for every message delivered to the vehicle (via cloud + TCU)."""
        self.tick()
        if not isinstance(msg, dict) or set(msg) != {"type", "body", "sig"}:
            return Result(False, "invalid_message")
        mtype, body, sig = msg["type"], msg["body"], msg["sig"]
        if mtype not in SIGNED_TYPES or not isinstance(body, dict) or not isinstance(sig, str):
            return Result(False, "invalid_message")
        if len(canonical(msg)) > MAX_MESSAGE_BYTES:
            return Result(False, "message_too_large")
        if body.get("vehicle_id") != self.vehicle_id:
            return Result(False, "wrong_vehicle", mtype)
        counter, issued = body.get("counter"), body.get("issued_at")
        if type(counter) is not int or type(issued) is not int:
            return Result(False, "invalid_message", mtype)
        if abs(self.clock.now() - issued) > self.max_skew_s:
            return Result(False, "stale_message", mtype)

        if mtype == "pair_request":
            return self._pair_request(body, sig)

        signer = self.devices.get(body.get("device_key_id"))
        if signer is None:
            return Result(False, "unknown_device", mtype, str(body.get("device_key_id", ""))[:16])
        if not verify(signer.public_b64, mtype, body, sig):
            return Result(False, "bad_signature", mtype, signer.key_id)
        if counter <= signer.last_counter:
            return Result(False, "replayed_message", mtype, signer.key_id)
        signer.last_counter = counter  # consumed even if the request is then refused
        if signer.expires_at is not None and self.clock.now() >= signer.expires_at:
            return Result(False, "key_expired", mtype, signer.key_id)

        if mtype == "intent":
            action = body.get("action")
            if action not in ALL_ACTIONS:
                return Result(False, "invalid_action", mtype, signer.key_id)
            ok, reason = signer.allows(action, self.clock.now())
            return Result(ok, reason, mtype, signer.key_id, action, dict(role=signer.role))

        if signer.role != "owner":
            return Result(False, "owner_required", mtype, signer.key_id)
        return getattr(self, f"_{mtype}")(signer, body)

    def _pair_request(self, body, sig) -> Result:
        pub, role = body.get("device_pub"), body.get("role", "owner")
        try:
            load_public(pub)
            kid = key_id_of(pub)
        except (ValueError, TypeError):
            return Result(False, "invalid_public_key", "pair_request")
        if body.get("device_key_id") != kid or not verify(pub, "pair_request", body, sig):
            return Result(False, "bad_signature", "pair_request", kid)
        if role not in ROLES:
            return Result(False, "invalid_role", "pair_request", kid)
        if kid in self.devices:
            return Result(False, "already_enrolled", "pair_request", kid)
        self.pending_pair[kid] = dict(public_b64=pub, role="owner", label=str(body.get("label", ""))[:32],
                                      requested_at=self.clock.now())
        self._log("pair_requested", kid, "cloud_courier")
        return Result(True, "awaiting_cabin_approval", "pair_request", kid,
                      data=dict(fingerprint=fingerprint(kid)))

    def _delegate(self, signer: Device, body) -> Result:
        pub, role = body.get("grantee_pub"), body.get("role", "driver")
        actions, expires_at = body.get("actions", []), body.get("expires_at")
        try:
            load_public(pub)
            kid = key_id_of(pub)
        except (ValueError, TypeError):
            return Result(False, "invalid_public_key", "delegate", signer.key_id)
        if role not in ROLES or not isinstance(actions, list) or not set(actions) <= ALL_ACTIONS:
            return Result(False, "invalid_delegation", "delegate", signer.key_id)
        if expires_at is not None and (type(expires_at) is not int or expires_at <= self.clock.now()):
            return Result(False, "invalid_delegation", "delegate", signer.key_id)
        if kid in self.devices:
            return Result(False, "already_enrolled", "delegate", signer.key_id)
        self._add(kid, pub, role, ALL_ACTIONS if role == "owner" else actions, expires_at,
                  signer.key_id, str(body.get("label", ""))[:32])
        return Result(True, "delegated", "delegate", signer.key_id, data=dict(key_id=kid))

    def _revoke(self, signer: Device, body) -> Result:
        target = self.devices.get(body.get("target_key_id"))
        if target is None:
            return Result(False, "unknown_device", "revoke", signer.key_id)
        if target.role == "owner" and len(self.owners()) == 1:
            return Result(False, "cannot_revoke_last_owner", "revoke", signer.key_id)
        del self.devices[target.key_id]
        self._log("device_revoked", target.key_id, signer.key_id)
        return Result(True, "revoked", "revoke", signer.key_id)

    def _approve_owner(self, signer: Device, body) -> Result:
        kid = body.get("target_key_id")
        pend = self.pending_owner.pop(kid, None)
        if pend is None:
            return Result(False, "no_pending_owner", "approve_owner", signer.key_id)
        self._add(kid, pend["public_b64"], "owner", ALL_ACTIONS, None, signer.key_id, pend["label"])
        return Result(True, "owner_approved", "approve_owner", signer.key_id)

    def _cancel_pending(self, signer: Device, body) -> Result:
        kid = body.get("target_key_id")
        if self.pending_owner.pop(kid, None) is None:
            return Result(False, "no_pending_owner", "cancel_pending", signer.key_id)
        self._log("owner_pending_cancelled", kid, signer.key_id)
        return Result(True, "pending_cancelled", "cancel_pending", signer.key_id)

    def _clear_lockdown(self, signer: Device, body) -> Result:
        self._log("lockdown_cleared", "", signer.key_id)
        return Result(True, "lockdown_cleared", "clear_lockdown", signer.key_id)
