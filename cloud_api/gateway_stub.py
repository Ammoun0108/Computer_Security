"""TEMPORARY stand-in for Member 3's tcu_gateway. Delete once the real one is merged."""
import hashlib
import hmac
import json
import uuid


class Result:
    def __init__(self, accepted, reason=None, frame=None):
        self.accepted, self.reason, self.frame = accepted, reason, frame


class SimulatedECU:
    def __init__(self):
        self.states, self.execution_count, self.frames = {}, 0, []

    def __call__(self, frame):
        self.execution_count += 1
        self.frames.append(frame)
        self.states[frame['vehicle_id']] = 'unlocked' if frame['action'] == 'unlock' else 'locked'


class Store:
    def __init__(self, path):
        self.seen = set()


def make_command(vehicle_id, key, timestamp, action='unlock', source='cloud',
                 command_id=None, key_id='v1'):
    m = dict(version=1, vehicle_id=vehicle_id, command_id=command_id or uuid.uuid4().hex,
             action=action, timestamp=timestamp, source=source, key_id=key_id)
    m['hmac'] = hmac.new(key, json.dumps(m, sort_keys=True).encode(), hashlib.sha256).hexdigest()
    return m


class Gateway:
    def __init__(self, store, keys, ecu, clock, secure=True, event_sink=None):
        self.store, self.keys, self.ecu, self.clock = store, keys, ecu, clock
        self.secure, self.event_sink = secure, event_sink

    def handle(self, m, ingress='cloud'):
        key = self.keys.get((m['vehicle_id'], m['source'], m['key_id']))
        if key is None:
            return Result(False, 'unknown_key')
        body = {k: v for k, v in m.items() if k != 'hmac'}
        good = hmac.new(key, json.dumps(body, sort_keys=True).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(good, m['hmac']):
            return Result(False, 'bad_hmac')
        ident = (m['vehicle_id'], m['command_id'])
        if self.secure and ident in self.store.seen:
            return Result(False, 'duplicate_command')
        self.store.seen.add(ident)
        frame = dict(vehicle_id=m['vehicle_id'], action=m['action'])
        self.ecu(frame)
        return Result(True, None, frame)