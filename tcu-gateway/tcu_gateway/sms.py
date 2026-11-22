"""Member 4: SMS entry path. Local emulator only; no real SMS, network or vehicle.

The SMS path reuses Member 3's Gateway for all security checks. In secured mode
the sender number is only metadata (logged, never trusted). In vulnerable mode
(gateway.secure == False) the adapter trusts the sender number, as a legacy
system might. That is the baseline the spoofing attack targets.
"""


import json
import re
import uuid
from dataclasses import dataclass
from .gateway import Result
from .protocol import make_command

LEGACY = re.compile(r'(LOCK|UNLOCK) ([A-Za-z0-9_-]{1,64})\Z', re.IGNORECASE)

@dataclass(frozen=True)
class SMS:
    sender: str   # unauthenticated metadata: anyone can claim any number
    text: str

def make_sms_text(vehicle_id, key, timestamp, action='unlock', command_id=None, key_id='v1'):
    """Signed structured SMS body: the common command JSON with source='sms'."""
    msg = make_command(vehicle_id, key, timestamp, action=action, source='sms',
                       command_id=command_id, key_id=key_id)
    return json.dumps(msg, separators=(',', ':'))

def mask(number):
    digits = ''.join(c for c in str(number) if c.isdigit())
    return '***' + digits[-4:] if digits else '***'

class SMSAdapter:
    """TCU side of the SMS path. Hands every message to the common gateway."""
    def __init__(self, gateway, trusted_numbers=(), event_sink=None):
        self.gateway = gateway
        self.trusted = set(trusted_numbers)  # only used in vulnerable mode
        self.event_sink = event_sink

    def _done(self, sms, result):
        if self.event_sink:
            try:  # logging failure must never change the outcome
                self.event_sink(dict(time=int(self.gateway.clock()), component='sms',
                                     sender=mask(sms.sender),
                                     outcome='accepted' if result.accepted else 'rejected',
                                     reason=result.reason))
            except Exception:
                pass
        return result

    def receive(self, sms):
        if self.gateway.secure:
            try:
                raw = sms.text.encode('utf-8')
            except UnicodeError:
                return self._done(sms, Result(False, 'invalid_json'))
            # Sender is NOT consulted. Authenticity comes from the HMAC only.
            return self._done(sms, self.gateway.handle_wire(raw, ingress='sms'))
        return self._done(sms, self._legacy(sms))

    def _legacy(self, sms):
        # VULNERABLE: "UNLOCK veh01" from a known number is believed.
        if sms.sender not in self.trusted:
            return Result(False, 'sender_not_trusted')
        m = LEGACY.fullmatch(sms.text.strip())
        if not m:
            return Result(False, 'invalid_sms_format')
        msg = dict(version=1, vehicle_id=m.group(2), command_id=uuid.uuid4().hex,
                   action=m.group(1).lower(), timestamp=int(self.gateway.clock()),
                   source='sms', key_id='v1', hmac='0' * 64)
        return self.gateway.handle(msg, ingress='sms')

class SMSEmulator:
    """Stands in for the carrier network. The sender field is fully attacker-controlled."""
    def __init__(self, adapter):
        self.adapter = adapter
        self.sent = []  # in memory only; lets the attacker harness capture and resend

    def send(self, sender, text):
        sms = SMS(sender, text)
        self.sent.append(sms)
        return self.adapter.receive(sms)

    def resend(self, index, sender=None):
        old = self.sent[index]
        return self.send(sender or old.sender, old.text)