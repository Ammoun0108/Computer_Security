import gc
import json
import tempfile
import unittest
from pathlib import Path
from tcu_gateway import Gateway, Store, SimulatedECU, make_command
from tcu_gateway.sms import SMSAdapter, SMSEmulator, make_sms_text

SMS_KEY = b'S' * 32      # public test fixtures, not real keys
CLOUD_KEY = b'C' * 32
OWNER = '+15550001111'
ATTACKER = '+15559998888'
NOW = 1000

class Base(unittest.TestCase):
    secure = True
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(gc.collect)
        self.ecu = SimulatedECU()
        self.events = []
        keys = {('veh01', 'sms', 'v1'): SMS_KEY, ('veh01', 'cloud', 'v1'): CLOUD_KEY}
        self.gw = Gateway(Store(Path(self.tmp.name) / 'db.sqlite'), keys, self.ecu,
                          clock=lambda: NOW, secure=self.secure)
        self.adapter = SMSAdapter(self.gw, trusted_numbers={OWNER}, event_sink=self.events.append)
        self.sms = SMSEmulator(self.adapter)
    def door(self):
        return self.ecu.states.get('veh01', 'locked')

class VulnerableSMS(Base):
    secure = False
    def test_spoofed_trusted_number_unlocks(self):
        r = self.sms.send(OWNER, 'UNLOCK veh01')   # attacker spoofs the owner's number
        self.assertTrue(r.accepted)
        self.assertEqual((self.ecu.execution_count, self.door()), (1, 'unlocked'))
    def test_unknown_number_rejected(self):
        r = self.sms.send(ATTACKER, 'UNLOCK veh01')
        self.assertEqual(r.reason, 'sender_not_trusted')
        self.assertEqual(self.ecu.execution_count, 0)

class SecuredSMS(Base):
    def test_forged_sender_plain_text_rejected(self):
        for _ in range(2):  # same forged message sent twice
            r = self.sms.send(OWNER, 'UNLOCK veh01')
            self.assertFalse(r.accepted)
            self.assertEqual(r.reason, 'invalid_json')
        self.assertEqual((self.ecu.execution_count, self.door()), (0, 'locked'))

    def test_forged_without_key_rejected(self):
        text = make_sms_text('veh01', b'X' * 32, NOW)  # attacker's own key
        r = self.sms.send(OWNER, text)
        self.assertEqual(r.reason, 'bad_hmac')
        self.assertEqual((self.ecu.execution_count, self.door()), (0, 'locked'))

    def test_valid_signed_command_accepted(self):
        r = self.sms.send(OWNER, make_sms_text('veh01', SMS_KEY, NOW))
        self.assertTrue(r.accepted)
        self.assertEqual((self.ecu.execution_count, self.door()), (1, 'unlocked'))

    def test_sender_number_is_not_authority(self):
        # Valid signature from a different number still works; bad signature from the owner does not.
        self.assertTrue(self.sms.send(ATTACKER, make_sms_text('veh01', SMS_KEY, NOW)).accepted)
        self.assertEqual(self.sms.send(OWNER, make_sms_text('veh01', b'X' * 32, NOW)).reason, 'bad_hmac')

    def test_replayed_sms_executes_once(self):
        text = make_sms_text('veh01', SMS_KEY, NOW, command_id='sms-1')
        self.assertTrue(self.sms.send(OWNER, text).accepted)
        r = self.sms.send(ATTACKER, text)  # captured and resent from another number
        self.assertEqual(r.reason, 'duplicate_command')
        self.assertEqual(self.ecu.execution_count, 1)

    def test_expired_sms_rejected(self):
        r = self.sms.send(OWNER, make_sms_text('veh01', SMS_KEY, NOW - 31))
        self.assertEqual(r.reason, 'expired')
        self.assertEqual(self.ecu.execution_count, 0)

    def test_future_sms_rejected(self):
        r = self.sms.send(OWNER, make_sms_text('veh01', SMS_KEY, NOW + 6))
        self.assertEqual(r.reason, 'future_timestamp')

    def test_tampered_action_rejected(self):
        msg = json.loads(make_sms_text('veh01', SMS_KEY, NOW, action='lock'))
        msg['action'] = 'unlock'
        r = self.sms.send(OWNER, json.dumps(msg))
        self.assertEqual(r.reason, 'bad_hmac')
        self.assertEqual(self.ecu.execution_count, 0)

    def test_cloud_signed_command_cannot_use_sms_path(self):
        text = json.dumps(make_command('veh01', CLOUD_KEY, NOW, source='cloud'))
        self.assertEqual(self.sms.send(OWNER, text).reason, 'source_mismatch')
        self.assertEqual(self.ecu.execution_count, 0)

    def test_sms_signed_command_cannot_use_cloud_path(self):
        # Both entry paths run the same checks: key and source are bound to the path.
        text = make_sms_text('veh01', SMS_KEY, NOW)
        r = self.gw.handle_wire(text.encode(), ingress='cloud')
        self.assertEqual(r.reason, 'source_mismatch')

    def test_malformed_input_rejected(self):
        for text in ('', 'hello', '{', '\ud800', 'x' * 5000, '{"a":1,"a":2}'):
            r = self.sms.send(OWNER, text)
            self.assertFalse(r.accepted, text[:10])
        self.assertEqual(self.ecu.execution_count, 0)

    def test_events_mask_sender_and_hold_no_secrets(self):
        text = make_sms_text('veh01', SMS_KEY, NOW)
        self.sms.send(OWNER, text)
        tag = json.loads(text)['hmac']
        dump = json.dumps(self.events)
        self.assertIn('***1111', dump)
        self.assertNotIn(OWNER, dump)
        self.assertNotIn(tag, dump)
        self.assertNotIn(SMS_KEY.decode(), dump)

    def test_event_sink_failure_does_not_change_result(self):
        def boom(e): raise RuntimeError
        adapter = SMSAdapter(self.gw, event_sink=boom)
        self.assertTrue(adapter.receive(__import__('tcu_gateway.sms', fromlist=['SMS']).SMS(
            OWNER, make_sms_text('veh01', SMS_KEY, NOW))).accepted)

if __name__ == '__main__':
    unittest.main()