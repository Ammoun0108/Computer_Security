import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tcu_gateway import Gateway, Store, SimulatedECU, make_command, sign

class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/'state.sqlite'
        self.now = 1000
        self.key = bytes(range(32))  # Public test fixture, never a deployment key.
        self.sms_key = bytes(range(32,64))
        self.keys = {('veh01','cloud','v1'):self.key, ('veh01','sms','v1'):self.sms_key,
                     ('veh02','cloud','v1'):b'B'*32}
        self.ecu = SimulatedECU()
        self.events = []
        self.store = Store(self.path)
        self.g = Gateway(self.store,self.keys,self.ecu,clock=lambda:self.now,event_sink=self.events.append)

    def cmd(self, **kw):
        return make_command('veh01',self.key,self.now,**kw)

    def reject(self,m,reason,ingress='cloud'):
        count=self.ecu.execution_count
        r=self.g.handle(m,ingress)
        self.assertFalse(r.accepted)
        self.assertEqual(r.reason,reason)
        self.assertEqual(self.ecu.execution_count,count)

    def test_normal_unlock_then_lock(self):
        self.assertTrue(self.g.handle(self.cmd()).accepted)
        self.assertTrue(self.g.handle(self.cmd(action='lock')).accepted)
        self.assertEqual(self.ecu.states['veh01'],'locked')
        self.assertEqual([f['counter'] for f in self.ecu.frames],[1,2])

    def test_replay(self):
        m=self.cmd(); self.g.handle(m)
        self.reject(m,'duplicate_command')
        self.assertEqual(self.ecu.execution_count,1)

    def test_vulnerable_replay_executes_twice(self):
        g=Gateway(self.store,self.keys,self.ecu,clock=lambda:self.now,secure=False)
        m=self.cmd(); g.handle(m); g.handle(m)
        self.assertEqual(self.ecu.execution_count,2)

    def test_every_authenticated_field_is_bound(self):
        for field,value in [('version',2),('vehicle_id','veh02'),('command_id','other'),
                            ('action','lock'),('timestamp',1001),('source','sms'),('key_id','v2')]:
            with self.subTest(field=field):
                m=self.cmd(); m[field]=value
                self.assertFalse(self.g.handle(m).accepted)
        self.assertEqual(self.ecu.execution_count,0)

    def test_invalid_tag(self):
        m=self.cmd(); m['hmac']='0'*64
        self.reject(m,'bad_hmac')

    def test_authenticated_expired(self):
        m=make_command('veh01',self.key,969)
        self.reject(m,'expired')

    def test_authenticated_future(self):
        m=make_command('veh01',self.key,1006)
        self.reject(m,'future_timestamp')

    def test_freshness_boundaries(self):
        for ts in (970,1005):
            self.assertTrue(self.g.handle(make_command('veh01',self.key,ts)).accepted)

    def test_unknown_vehicle(self):
        self.reject(make_command('veh03',self.key,1000),'unknown_key')

    def test_unknown_key_id(self):
        self.reject(self.cmd(key_id='missing'),'unknown_key')

    def test_sms_uses_same_validator(self):
        m=make_command('veh01',self.sms_key,1000,source='sms')
        self.assertTrue(self.g.handle(m,'sms').accepted)
        self.reject(m,'duplicate_command','sms')

    def test_cloud_cannot_use_sms_key(self):
        m=make_command('veh01',self.key,1000,source='sms')
        self.reject(m,'bad_hmac','sms')

    def test_transport_source_mismatch(self):
        self.reject(self.cmd(),'source_mismatch','sms')

    def test_dedup_shared_across_sources(self):
        m=self.cmd(command_id='shared'); self.g.handle(m)
        sms=make_command('veh01',self.sms_key,1000,source='sms',command_id='shared')
        self.reject(sms,'duplicate_command','sms')

    def test_cross_vehicle_ids_independent(self):
        self.assertTrue(self.g.handle(self.cmd(command_id='same')).accepted)
        self.assertTrue(self.g.handle(make_command('veh02',b'B'*32,1000,command_id='same')).accepted)

    def test_restart_preserves_replay_history_and_counter(self):
        m=self.cmd(); self.g.handle(m)
        g=Gateway(Store(self.path),self.keys,self.ecu,clock=lambda:self.now)
        self.assertEqual(g.handle(m).reason,'duplicate_command')
        self.assertEqual(g.handle(self.cmd()).frame['counter'],2)

    def test_64_concurrent_replays_across_two_instances(self):
        m=self.cmd()
        g2=Gateway(Store(self.path),self.keys,self.ecu,clock=lambda:self.now)
        with ThreadPoolExecutor(max_workers=16) as pool:
            rs=list(pool.map(lambda i: (self.g if i%2 else g2).handle(m),range(64)))
        self.assertEqual(sum(r.accepted for r in rs),1)
        self.assertEqual(self.ecu.execution_count,1)
        self.assertEqual(sum(r.reason=='duplicate_command' for r in rs),63)

    def test_bad_hmac_does_not_poison_id(self):
        m=self.cmd(); bad=dict(m,hmac='0'*64)
        self.reject(bad,'bad_hmac')
        self.assertTrue(self.g.handle(m).accepted)

    def test_delivery_failure_consumes_id(self):
        def fail(frame): raise OSError('simulated offline bus')
        g=Gateway(self.store,self.keys,fail,clock=lambda:self.now)
        m=self.cmd()
        self.assertEqual(g.handle(m).reason,'delivery_uncertain')
        self.reject(m,'duplicate_command')

    def test_side_effect_then_exception_is_not_retried(self):
        def uncertain(frame): self.ecu(frame); raise OSError('lost acknowledgement')
        g=Gateway(self.store,self.keys,uncertain,clock=lambda:self.now)
        m=self.cmd(); self.assertEqual(g.handle(m).reason,'delivery_uncertain')
        self.reject(m,'duplicate_command')
        self.assertEqual(self.ecu.execution_count,1)

    def test_store_failure_fails_closed(self):
        def fail(*args): raise sqlite3.OperationalError('disk unavailable')
        self.store.reserve=fail
        self.reject(self.cmd(),'store_unavailable')

    def test_logging_failure_does_not_resend(self):
        def fail(event): raise RuntimeError('logger offline')
        self.g.event_sink=fail
        m=self.cmd(); self.assertTrue(self.g.handle(m).accepted)
        self.reject(m,'duplicate_command')

    def test_boolean_and_float_timestamps_rejected(self):
        for ts in (True,1000.0,-1,2**53):
            self.reject(dict(self.cmd(),timestamp=ts),'invalid_timestamp')

    def test_extra_and_missing_fields(self):
        m=self.cmd(); self.reject(dict(m,secure=False),'invalid_schema')
        del m['action']; self.reject(m,'invalid_schema')

    def test_json_duplicate_keys(self):
        raw=json.dumps(self.cmd()).replace('"version": 1','"version": 1, "version": 1').encode()
        self.assertEqual(self.g.handle_wire(raw).reason,'duplicate_json_key')

    def test_wire_size_and_invalid_encoding(self):
        for raw in (b'x'*4097,b'\xff',b'[]',b'{',b'{"a": NaN}'):
            self.assertFalse(self.g.handle_wire(raw).accepted)

    def test_wire_whitespace_and_order_do_not_change_hmac(self):
        m=self.cmd()
        raw=json.dumps(dict(reversed(list(m.items()))),indent=2).encode()
        self.assertTrue(self.g.handle_wire(raw).accepted)

    def test_log_does_not_contain_tag_or_secret(self):
        m=self.cmd(); self.g.handle(m)
        text=json.dumps(self.events)
        self.assertNotIn(m['hmac'],text)
        self.assertNotIn('hmac',text)

    def test_rotation_does_not_reset_id_history(self):
        m=self.cmd(command_id='persist'); self.g.handle(m)
        k=b'C'*32; self.g.keys[('veh01','cloud','v2')]=k
        rotated=make_command('veh01',k,1000,command_id='persist',key_id='v2')
        self.reject(rotated,'duplicate_command')

    def test_rejected_message_does_not_allocate_counter(self):
        self.reject(dict(self.cmd(),hmac='0'*64),'bad_hmac')
        self.assertEqual(self.g.handle(self.cmd()).frame['counter'],1)

if __name__=='__main__': unittest.main()
