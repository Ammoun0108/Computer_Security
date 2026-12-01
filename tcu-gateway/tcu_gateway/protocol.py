"""Restricted, deterministic JSON protocol; not a general RFC 8785 implementation."""
import hashlib
import hmac
import json
import re
import uuid

FIELDS = {'version', 'vehicle_id', 'command_id', 'action', 'timestamp', 'source', 'key_id'}
TOKEN = re.compile(r'[A-Za-z0-9_-]{1,64}\Z')
TAG = re.compile(r'[0-9a-f]{64}\Z')
MAX_BYTES = 4096
# Remote actions the TCU accepts (mirrors shared.can_frame.ACTIONS; kept here so
# tcu_gateway stays importable on its own).
ACTIONS = ('lock', 'unlock', 'trunk_open', 'trunk_close', 'horn_lights', 'climate_on', 'climate_off',
           'engine_start', 'engine_stop')

def validate(message):
    if type(message) is not dict or set(message) != FIELDS | {'hmac'}:
        raise ValueError('invalid_schema')
    if type(message['version']) is not int or message['version'] != 1:
        raise ValueError('invalid_version')
    if type(message['timestamp']) is not int or not 0 <= message['timestamp'] <= 2**53 - 1:
        raise ValueError('invalid_timestamp')
    for field in ('vehicle_id', 'command_id', 'key_id'):
        if type(message[field]) is not str or not TOKEN.fullmatch(message[field]):
            raise ValueError('invalid_identifier')
    if type(message['action']) is not str or message['action'] not in ACTIONS:
        raise ValueError('invalid_action')
    if type(message['source']) is not str or message['source'] not in ('cloud', 'sms'):
        raise ValueError('invalid_source')
    if type(message['hmac']) is not str or not TAG.fullmatch(message['hmac']):
        raise ValueError('invalid_tag_format')

def canonical(message):
    # All keys/strings are ASCII and numbers are nonnegative safe integers.
    return json.dumps({k: message[k] for k in FIELDS}, sort_keys=True,
                      separators=(',', ':'), ensure_ascii=True).encode('ascii')

def sign(message, key):
    if type(key) is not bytes or len(key) < 32:
        raise ValueError('key must contain at least 32 bytes')
    return hmac.new(key, b'TCU-COMMAND-V1\n' + canonical(message), hashlib.sha256).hexdigest()

def make_command(vehicle_id, key, timestamp, action='unlock', source='cloud',
                 command_id=None, key_id='v1'):
    m = dict(version=1, vehicle_id=vehicle_id, command_id=command_id or uuid.uuid4().hex,
             action=action, timestamp=timestamp, source=source, key_id=key_id)
    m['hmac'] = sign(m, key)
    validate(m)
    return m

def parse_wire(raw):
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise ValueError('invalid_size')
    def unique(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError('duplicate_json_key')
            obj[k] = v
        return obj
    try:
        result = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
        validate(result)
        return result
    except (UnicodeError, json.JSONDecodeError, TypeError, RecursionError) as e:
        raise ValueError('invalid_json') from e
