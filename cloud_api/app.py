import hmac
import secrets
import time
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

try:  # use Member 3's real gateway if it has been merged into the repo
    from tcu_gateway import Gateway, Store, SimulatedECU, make_command
except ImportError:
    from .gateway_stub import Gateway, Store, SimulatedECU, make_command

from .sessions import SessionStore

USERS = {'alaina': 'alaina-pass', 'chris': 'chris-pass'}  # test fixtures only
OWNERS = {'veh01': 'alaina', 'veh02': 'chris'}


def create_app(secure=True, ttl=900, clock=time.time, db='state.sqlite'):
    app = Flask(__name__, static_folder='static')
    keys = {(v, 'cloud', 'v1'): secrets.token_bytes(32) for v in OWNERS}  # per-vehicle secrets
    ecu, events = SimulatedECU(), []
    # The gateway always runs secured, so the session check is the only variable under test.
    gw = Gateway(Store(Path(db)), keys, ecu, clock=lambda: int(clock()),
                 secure=True, event_sink=events.append)
    sessions = SessionStore(ttl=ttl, clock=clock, secure=secure)
    app.config.update(ECU=ecu, EVENTS=events, SESSIONS=sessions)

    def log(outcome, reason, vid=None, action=None):
        # Security event in the shared format. Never log tokens or secrets.
        events.append(dict(time=int(clock()), component='cloud_api',
                           test_id=request.headers.get('X-Test-Id', 'session'),
                           vehicle_id=vid, action=action, outcome=outcome, reason=reason))

    def auth():
        h = request.headers.get('Authorization', '')
        token = h[7:] if h.startswith('Bearer ') else ''
        user, reason = sessions.validate(token)
        if reason:
            log('rejected', reason)
            return None, token, (jsonify(error=reason), 401)
        return user, token, None

    def owned(user, vid):
        return OWNERS.get(vid) == user

    @app.post('/login')
    def login():
        b = request.get_json(silent=True) or {}
        pw = USERS.get(b.get('username'))
        if pw is None or not hmac.compare_digest(pw.encode(), str(b.get('password', '')).encode()):
            log('rejected', 'bad_credentials')
            return jsonify(error='bad_credentials'), 401
        token, exp = sessions.login(b['username'])
        log('accepted', 'login')
        return jsonify(token=token, expires_at=int(exp))

    @app.post('/logout')
    def logout():
        user, token, err = auth()
        if err:
            return err
        sessions.revoke(token)
        log('accepted', 'logout')
        return jsonify(ok=True)

    @app.get('/vehicle/<vid>/status')
    def status(vid):
        user, _, err = auth()
        if err:
            return err
        if secure and not owned(user, vid):
            log('rejected', 'not_owner', vid)
            return jsonify(error='forbidden'), 403
        return jsonify(vehicle_id=vid, door=ecu.states.get(vid, 'locked'))

    @app.post('/vehicle/<vid>/command')
    def command(vid):
        user, _, err = auth()
        if err:
            return err
        action = (request.get_json(silent=True) or {}).get('action')
        if action not in ('lock', 'unlock'):
            return jsonify(error='invalid_action'), 400
        if secure and not owned(user, vid):
            log('rejected', 'not_owner', vid, action)
            return jsonify(error='forbidden'), 403
        key = keys.get((vid, 'cloud', 'v1'))
        if key is None:
            return jsonify(error='unknown_vehicle'), 404
        r = gw.handle(make_command(vid, key, int(clock()), action=action))
        log('accepted' if r.accepted else 'rejected', r.reason or 'ok', vid, action)
        return jsonify(accepted=r.accepted, reason=r.reason), (200 if r.accepted else 409)

    @app.get('/')
    def index():
        return send_from_directory(app.static_folder, 'index.html')

    return app