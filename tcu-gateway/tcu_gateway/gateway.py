import contextlib
import hmac
import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from .protocol import validate, sign, parse_wire

@dataclass(frozen=True)
class Result:
    accepted: bool
    reason: str
    frame: dict | None = None

class Store:
    """Persistent reservation and counter allocation in one SQLite transaction.

    IDs are never pruned in this educational version. Back up this database;
    restoring an older snapshot weakens replay protection.
    """
    def __init__(self, path):
        self.path = str(path)
        if self.path == ':memory:':
            raise ValueError('a persistent database path is required')
        with contextlib.closing(self.connect()) as db, db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS processed (
                    vehicle TEXT NOT NULL, command TEXT NOT NULL,
                    received INTEGER NOT NULL, PRIMARY KEY(vehicle, command));
                CREATE TABLE IF NOT EXISTS counters (
                    vehicle TEXT PRIMARY KEY, value INTEGER NOT NULL);
            ''')

    def connect(self):
        return sqlite3.connect(self.path, timeout=5)

    def reserve(self, vehicle, command, received):
        db = self.connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            try:
                db.execute('INSERT INTO processed VALUES (?, ?, ?)', (vehicle, command, received))
            except sqlite3.IntegrityError:
                db.rollback()
                return None
            row = db.execute('SELECT value FROM counters WHERE vehicle=?', (vehicle,)).fetchone()
            counter = (row[0] if row else 0) + 1
            db.execute('INSERT INTO counters VALUES (?, ?) ON CONFLICT(vehicle) DO UPDATE SET value=excluded.value', (vehicle, counter))
            db.commit()  # Commit before invoking a downstream side effect.
            return counter
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

class Gateway:
    def __init__(self, store, keys, sink, clock=time.time, max_age=30, future_skew=5,
                 event_sink=None, secure=True):
        # Registry indexed by (vehicle, source, key_id). No algorithm negotiation.
        if max_age < 0 or future_skew < 0:
            raise ValueError('freshness bounds must be nonnegative')
        if any(type(k) is not bytes or len(k) < 32 for k in keys.values()):
            raise ValueError('keys must contain at least 32 bytes')
        self.store, self.keys, self.sink = store, dict(keys), sink
        self.clock, self.max_age, self.future_skew = clock, max_age, future_skew
        self.event_sink, self.secure = event_sink, secure
        self._vulnerable_counter = 0
        self._lock = threading.Lock()

    def _verify_hmac(self, message, key):
        return hmac.compare_digest(sign(message, key), message['hmac'])

    def _result(self, accepted, reason, m=None, frame=None, test_id=''):
        event = dict(
            time=int(self.clock()),
            component='tcu',
            test_id=test_id,
            vehicle_id=m['vehicle_id'] if m else '',
            action=m['action'] if m else 'tcu_command',
            outcome='accepted' if accepted else 'rejected',
            reason=reason,
        )
        if m:
            event.update({k: m[k] for k in ('command_id', 'source')})
        # Observability failure must never undo a reservation or trigger resend.
        if self.event_sink:
            try:
                self.event_sink(event)
            except Exception:
                pass
        return Result(accepted, reason, frame)

    def handle_wire(self, raw, ingress='cloud', test_id=''):
        try:
            return self.handle(parse_wire(raw), ingress, test_id=test_id)
        except ValueError as e:
            return self._result(False, str(e), test_id=test_id)

    def handle(self, message, ingress='cloud', test_id='', attachment=None):
        """attachment: optional opaque owner-signed message (zero-trust mode). The TCU
        does not interpret or authenticate it; it only carries it to the vehicle,
        where the Vehicle Security Module verifies it."""
        try:
            validate(message)
        except ValueError as e:
            return self._result(False, str(e), test_id=test_id)
        m = dict(message)
        if ingress not in ('cloud', 'sms'):
            return self._result(False, 'invalid_ingress', m, test_id=test_id)
        now = int(self.clock())
        if self.secure:
            key = self.keys.get((m['vehicle_id'], m['source'], m['key_id']))
            if key is None:
                return self._result(False, 'unknown_key', m, test_id=test_id)
            if not self._verify_hmac(m, key):
                return self._result(False, 'bad_hmac', m, test_id=test_id)
            if m['source'] != ingress:
                return self._result(False, 'source_mismatch', m, test_id=test_id)
            age = now - m['timestamp']
            if age > self.max_age:
                return self._result(False, 'expired', m, test_id=test_id)
            if age < -self.future_skew:
                return self._result(False, 'future_timestamp', m, test_id=test_id)
            try:
                counter = self.store.reserve(m['vehicle_id'], m['command_id'], now)
            except sqlite3.Error:
                return self._result(False, 'store_unavailable', m, test_id=test_id)
            if counter is None:
                return self._result(False, 'duplicate_command', m, test_id=test_id)
        else:
            # Explicit local lab baseline only; never selected by message fields.
            with self._lock:
                self._vulnerable_counter += 1
                counter = self._vulnerable_counter
        frame = dict(vehicle_id=m['vehicle_id'], command_id=m['command_id'],
                     action=m['action'], source=m['source'], counter=counter,
                     can_id=0x101, data_hex='01' if m['action']=='unlock' else '00',
                     trace={'command_id': m['command_id'], 'test_id': test_id})
        if attachment is not None:
            frame['attachment'] = attachment
        try:
            self.sink(frame)
        except Exception:
            return self._result(False, 'delivery_uncertain', m, frame, test_id=test_id)
        return self._result(True, 'forwarded', m, frame, test_id=test_id)

class SimulatedECU:
    """Member 5 integration stub; intentionally no CAN authentication claim."""
    def __init__(self):
        self.frames = []
        self.states = {}
        self.lock = threading.Lock()

    def __call__(self, frame):
        with self.lock:
            self.frames.append(dict(frame))
            self.states[frame['vehicle_id']] = 'unlocked' if frame['action']=='unlock' else 'locked'

    @property
    def execution_count(self):
        with self.lock:
            return len(self.frames)
