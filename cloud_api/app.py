import copy
import tempfile
import time
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory
from tcu_gateway import Gateway, Store, make_command
from tcu_gateway.sms import SMSAdapter, SMSEmulator

from config import TestbedConfig
from vehicle_net.modes import SecurityMode

from .key_rotation import CommandKeyManager, KeyRing
from .login_guard import CredentialStore, LoginGuard
from .rate_limiter import RateLimiter
from .sessions import SessionStore
from monitoring.dashboard import EventJournal
from monitoring.telemetry_validator import TelemetryPublisher, TelemetryValidator
from monitoring.telemetry_adapter import TelemetryTestAdapter
from monitoring.vehicle_bridge import VehicleTelemetryBridge
from monitoring.results_table import collect_results
from testing.lab_fixtures import LAB_OWNERS, LAB_TRUSTED_SMS, LAB_USERS

USERS = LAB_USERS  # lab fixtures only
OWNERS = LAB_OWNERS


class CommandTap:
    """Capture/replay tap between cloud_api::command and Gateway.handle."""

    def __init__(self, gateway: Gateway) -> None:
        self.gateway = gateway
        self.last_captured: dict[str, dict] = {}
        self.captured: list[dict] = []

    def send(self, cmd: dict, ingress: str = 'cloud', test_id: str = ''):
        snap = copy.deepcopy(cmd)
        vid = snap.get('vehicle_id', '')
        if vid:
            self.last_captured[vid] = snap
        self.captured.append(snap)
        return self.gateway.handle(cmd, ingress=ingress, test_id=test_id)

    def replay(self, cmd: dict | None = None, vehicle_id: str = 'veh01',
               ingress: str = 'cloud', test_id: str = ''):
        payload = copy.deepcopy(cmd if cmd is not None else self.last_captured[vehicle_id])
        return self.gateway.handle(payload, ingress=ingress, test_id=test_id)


def create_app(secure=True, ttl=900, clock=time.time, db=None,
               rate_limit_max=10, rate_limit_window_s=60.0, config: TestbedConfig | None = None):
    app = Flask(__name__, static_folder='static')
    if config is None:
        config = TestbedConfig(
            mode=SecurityMode.SECURED if secure else SecurityMode.VULNERABLE,
            token_ttl_s=ttl,
            rate_limit_max=rate_limit_max,
            rate_limit_window_s=rate_limit_window_s,
            db_path=Path(db) if db is not None else None,
        )
    else:
        secure = config.secure
        ttl = config.token_ttl_s
        rate_limit_max = config.rate_limit_max
        rate_limit_window_s = config.rate_limit_window_s

    if db is not None:
        db_path, tmp_dir = Path(db), None
    else:
        db_path, tmp_dir = config.resolve_db_path()

    cloud_keys, sms_keys, telemetry_keys = config.build_keys()
    # independent per-vehicle/ingress secrets; KeyRing hides keys once rotated out
    keys = KeyRing({**cloud_keys, **sms_keys}, clock=clock)
    key_manager = CommandKeyManager(keys, grace_s=config.key_grace_s, clock=clock)
    journal = EventJournal()
    validator = TelemetryValidator(
        telemetry_keys,
        secure=secure,
        clock=clock,
        sink=journal,
        max_age_s=config.telemetry_max_age_s,
        future_skew_s=config.telemetry_future_skew_s,
    )
    adapter = TelemetryTestAdapter(validator)
    publishers = {vid: TelemetryPublisher(vid, key, clock=clock)
                  for vid, key in telemetry_keys.items()}
    # Real Member 5 ECU/CAN network is the command sink and telemetry source.
    can_keys = config.build_can_keys() if (secure and config.can_auth) else None
    ecu = VehicleTelemetryBridge(OWNERS, secure=secure, clock=clock, sink=journal,
                                 publishers=publishers, adapter=adapter,
                                 can_keys=can_keys, ids=secure)
    gw = Gateway(
        Store(db_path),
        keys,
        ecu,
        clock=lambda: int(clock()),
        max_age=config.tcu_max_age_s,
        future_skew=config.tcu_future_skew_s,
        secure=secure,
        event_sink=journal.append,
    )
    gw.keys = keys  # Gateway copies its keys; share the live KeyRing so rotation applies
    tap = CommandTap(gw)
    sms_adapter = SMSAdapter(gw, trusted_numbers=set(LAB_TRUSTED_SMS.values()),
                             event_sink=journal.append)
    sms_emulator = SMSEmulator(sms_adapter)
    sessions = SessionStore(ttl=ttl, clock=clock, secure=secure)
    limiter = RateLimiter(max_requests=rate_limit_max, window_s=rate_limit_window_s,
                          clock=clock, secure=secure)
    credentials = CredentialStore(USERS, secure=secure)
    login_guard = LoginGuard(max_failures=config.login_max_failures,
                             window_s=config.login_window_s,
                             lockout_s=config.login_lockout_s,
                             ip_max_failures=config.login_ip_max_failures,
                             clock=clock, secure=secure)
    app.config.update(CONFIG=config, DB_PATH=db_path, _TEMP_DIR=tmp_dir,
                      ECU=ecu, EVENTS=journal, GATEWAY=gw, COMMAND_TAP=tap,
                      RATE_LIMITER=limiter, SESSIONS=sessions,
                      CREDENTIALS=credentials, LOGIN_GUARD=login_guard,
                      SMS_ADAPTER=sms_adapter, SMS_EMULATOR=sms_emulator,
                      SMS_KEYS=sms_keys, CLOUD_KEYS=cloud_keys, KEY_MANAGER=key_manager,
                      OWNER_CHECK=lambda user, vid: OWNERS.get(vid) == user,
                      TELEMETRY=validator, TELEMETRY_ADAPTER=adapter,
                      TELEMETRY_PUBLISHERS=publishers, VEHICLES=ecu.networks)

    def log(outcome, reason, vid=None, action=None):
        # Security event in the shared format. Never log tokens or secrets.
        journal.append(dict(time=int(clock()), component='cloud_api',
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
        return app.config['OWNER_CHECK'](user, vid)

    def rate_limit_check(user, vid=None, action=None):
        if not limiter.allow(user):
            log('rejected', 'rate_limited', vid, action)
            return jsonify(error='rate_limited'), 429
        return None

    @app.post('/login')
    def login():
        b = request.get_json(silent=True) or {}
        username, password = b.get('username'), b.get('password', '')
        client = request.remote_addr or 'unknown'
        blocked = login_guard.check(username, client)
        if blocked:  # brute-force lockout: refused before the password is even checked
            log('rejected', blocked)
            return jsonify(error=blocked), 429
        if not credentials.verify(username, password):
            login_guard.record_failure(username, client)
            log('rejected', 'bad_credentials')
            return jsonify(error='bad_credentials'), 401
        login_guard.record_success(username, client)
        token, exp = sessions.login(username)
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

    @app.get('/vehicles')
    def vehicles():
        user, _, err = auth()
        if err:
            return err
        return jsonify(vehicles=[vid for vid, owner in OWNERS.items() if owner == user])

    @app.get('/vehicle/<vid>/status')
    def status(vid):
        user, _, err = auth()
        if err:
            return err
        rl_err = rate_limit_check(user, vid, 'status')
        if rl_err:
            return rl_err
        if secure and not owned(user, vid):
            log('rejected', 'not_owner', vid)
            return jsonify(error='forbidden'), 403
        state = validator.last_verified(vid)
        if state is None:
            log('rejected', 'telemetry_unavailable', vid, 'status')
            return jsonify(error='telemetry_unavailable'), 503
        return jsonify(state)

    @app.post('/vehicle/<vid>/command')
    def command(vid):
        user, _, err = auth()
        if err:
            return err
        rl_err = rate_limit_check(user, vid, 'command')
        if rl_err:
            return rl_err
        action = (request.get_json(silent=True) or {}).get('action')
        if action not in ('lock', 'unlock'):
            return jsonify(error='invalid_action'), 400
        if secure and not owned(user, vid):
            log('rejected', 'not_owner', vid, action)
            return jsonify(error='forbidden'), 403
        active = key_manager.active_key(vid, 'cloud')
        if active is None:
            return jsonify(error='unknown_vehicle'), 404
        key_id, key = active
        test_id = request.headers.get('X-Test-Id', 'session')
        r = tap.send(make_command(vid, key, int(clock()), action=action, key_id=key_id),
                     ingress='cloud', test_id=test_id)
        log('accepted' if r.accepted else 'rejected', r.reason or 'ok', vid, action)
        net = ecu.networks.get(vid)
        door = net.ecu.state.value if net and net.ecu else None
        exec_count = net.ecu.execution_count if net and net.ecu else None
        return jsonify(
            accepted=r.accepted,
            reason=r.reason,
            door=door,
            execution_count=exec_count,
        ), (200 if r.accepted else 409)

    @app.post('/vehicle/<vid>/speed')
    def set_speed(vid):
        user, _, err = auth()
        if err:
            return err
        rl_err = rate_limit_check(user, vid, 'set_speed')
        if rl_err:
            return rl_err
        raw_speed = (request.get_json(silent=True) or {}).get('speed_kph')
        if isinstance(raw_speed, bool) or not isinstance(raw_speed, (int, float)) or raw_speed < 0:
            return jsonify(error='invalid_speed'), 400
        if secure and not owned(user, vid):
            log('rejected', 'not_owner', vid, 'set_speed')
            return jsonify(error='forbidden'), 403
        if vid not in ecu.networks:
            return jsonify(error='unknown_vehicle'), 404
        kph = int(raw_speed)
        ecu.set_speed(vid, kph, broadcast=True)
        return jsonify(vehicle_id=vid, speed_kph=kph), 200

    @app.post('/sms/send')
    def sms_send():
        b = request.get_json(silent=True) or {}
        sender, text = b.get('sender'), b.get('text')
        if not isinstance(sender, str) or not isinstance(text, str):
            return jsonify(error='invalid_sms_payload'), 400
        test_id = request.headers.get('X-Test-Id', 'sms')
        r = sms_emulator.send(sender, text, test_id=test_id)
        vid = r.frame.get('vehicle_id') if r.frame else None
        net = ecu.networks.get(vid) if vid else None
        door = net.ecu.state.value if net and net.ecu else None
        exec_count = net.ecu.execution_count if net and net.ecu else None
        code = 200 if r.accepted else (400 if r.reason in ('invalid_json', 'invalid_sms_format') else 403)
        return jsonify(
            accepted=r.accepted,
            reason=r.reason,
            door=door,
            execution_count=exec_count,
        ), code

    @app.get('/monitor')
    def monitor_page():
        # Page is public, but the event and results APIs below require login.
        return send_from_directory(str(Path(__file__).resolve().parent.parent / 'monitoring' / 'static'), 'dashboard.html')

    def monitor_auth():
        user, _, err = auth()
        if err:
            return err
        if user != 'alaina':  # lab-only monitoring administrator
            return jsonify(error='forbidden'), 403
        return None

    @app.get('/monitor/events')
    def monitor_events():
        err = monitor_auth()
        if err:
            return err
        return jsonify(events=journal.snapshot(), total=len(journal.events))

    @app.get('/monitor/status')
    def monitor_status():
        err = monitor_auth()
        if err:
            return err
        return jsonify(vehicles={vid: validator.last_verified(vid) for vid in OWNERS})

    @app.get('/monitor/results')
    def monitor_results():
        err = monitor_auth()
        if err:
            return err
        return jsonify(rows=collect_results())

    @app.post('/admin/rotate-keys')
    def rotate_keys():
        # Lab admin only (same account as the monitoring dashboard). Never returns key bytes.
        err = monitor_auth()
        if err:
            return err
        b = request.get_json(silent=True) or {}
        vid, source = b.get('vehicle_id'), b.get('source', 'cloud')
        if source not in ('cloud', 'sms') or key_manager.active_key(vid, source) is None:
            return jsonify(error='unknown_key'), 404
        info = key_manager.rotate(vid, source)
        new_index = (vid, source, info['active_key_id'])
        (cloud_keys if source == 'cloud' else sms_keys)[new_index] = keys[new_index]
        log('accepted', f"key_rotated_{info['retiring_key_id']}_to_{info['active_key_id']}", vid, 'rotate_key')
        return jsonify(info)

    @app.after_request
    def security_headers(resp):
        # Cheap browser hardening; secured mode only so the baseline stays a baseline.
        if secure:
            resp.headers.setdefault('X-Content-Type-Options', 'nosniff')
            resp.headers.setdefault('X-Frame-Options', 'DENY')
            resp.headers.setdefault('Referrer-Policy', 'no-referrer')
            if request.path != '/' and not request.path.endswith('.html') and request.path != '/monitor':
                resp.headers.setdefault('Cache-Control', 'no-store')
            if request.is_secure:
                resp.headers.setdefault('Strict-Transport-Security', 'max-age=31536000')
        return resp

    @app.get('/')
    def index():
        return send_from_directory(app.static_folder, 'index.html')

    return app