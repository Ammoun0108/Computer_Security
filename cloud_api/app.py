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
from shared.can_frame import ACTIONS
from testing.lab_fixtures import LAB_LOCATIONS, LAB_OWNERS, LAB_TRUSTED_SMS, LAB_USERS
from vehicle_trust.provenance import ProvenanceMonitor

USERS = LAB_USERS  # lab fixtures only
OWNERS = LAB_OWNERS


class CommandTap:
    """Capture/replay tap between cloud_api::command and Gateway.handle."""

    def __init__(self, gateway: Gateway) -> None:
        self.gateway = gateway
        self.last_captured: dict[str, dict] = {}
        self.captured: list[dict] = []

    def send(self, cmd: dict, ingress: str = 'cloud', test_id: str = '', attachment=None):
        snap = copy.deepcopy(cmd)
        vid = snap.get('vehicle_id', '')
        if vid:
            self.last_captured[vid] = snap
        self.captured.append(snap)
        return self.gateway.handle(cmd, ingress=ingress, test_id=test_id, attachment=attachment)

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
    zero_trust = bool(secure and config.zero_trust)
    provenance = (ProvenanceMonitor(journal, clock, zero_trust=zero_trust)
                  if (secure and config.provenance) else None)
    ecu = VehicleTelemetryBridge(OWNERS, secure=secure, clock=clock, sink=journal,
                                 publishers=publishers, adapter=adapter,
                                 can_keys=can_keys, ids=secure, zero_trust=zero_trust,
                                 tamper_guard=bool(secure and config.tamper_guard),
                                 provenance=provenance,
                                 vault_options=dict(cooling_off_s=config.cooling_off_s))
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
    read_limiter = RateLimiter(max_requests=config.read_rate_limit_max, window_s=rate_limit_window_s,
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
                      TELEMETRY_PUBLISHERS=publishers, VEHICLES=ecu.networks,
                      PROVENANCE=provenance, ZERO_TRUST=zero_trust, DEVICE_DIRECTORY={})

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

    def car_trusts(user, vid):
        # Zero-trust: a user whose published phone key the *vehicle* trusts (e.g. a
        # shared driver key) may reach the car; the car still checks every signature.
        net = ecu.networks.get(vid)
        entry = app.config['DEVICE_DIRECTORY'].get(user)
        return bool(net is not None and net.vault is not None and entry
                    and entry['key_id'] in net.vault.devices)

    def owned(user, vid):
        return app.config['OWNER_CHECK'](user, vid) or car_trusts(user, vid)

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
        return jsonify(vehicles=[vid for vid, owner in OWNERS.items()
                                 if owner == user or car_trusts(user, vid)])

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
        b = request.get_json(silent=True) or {}
        action = b.get('action')
        if action not in ACTIONS:
            return jsonify(error='invalid_action'), 400
        if secure and not owned(user, vid):
            log('rejected', 'not_owner', vid, action)
            return jsonify(error='forbidden'), 403
        intent = b.get('intent')
        if zero_trust:
            body = intent.get('body') if isinstance(intent, dict) else None
            if not isinstance(body, dict) or body.get('action') != action or body.get('vehicle_id') != vid:
                # The vehicle would refuse it anyway; fail early with a clear message.
                log('rejected', 'owner_intent_required', vid, action)
                return jsonify(error='owner_intent_required'), 400
        else:
            intent = None
        active = key_manager.active_key(vid, 'cloud')
        if active is None:
            return jsonify(error='unknown_vehicle'), 404
        key_id, key = active
        test_id = request.headers.get('X-Test-Id', 'session')
        cmd = make_command(vid, key, int(clock()), action=action, key_id=key_id)
        if provenance is not None:
            provenance.record_intent(cmd['command_id'], vid, action, user, signed=intent is not None,
                                     device_key_id=(intent or {}).get('body', {}).get('device_key_id', ''),
                                     test_id=test_id)
        n_events = len(journal.events)
        r = tap.send(cmd, ingress='cloud', test_id=test_id, attachment=intent)
        ecu_events = [e for e in journal.snapshot(1000)[:max(0, len(journal.events) - n_events)]
                      if e['component'] in ('door_ecu', 'body_ecu', 'powertrain_ecu')][::-1]
        vehicle_result = ecu.last_result.get(vid)
        accepted = bool(r.accepted and (vehicle_result is None or vehicle_result.ok))
        reason = (vehicle_result.reason if vehicle_result is not None else r.reason) if r.accepted else r.reason
        if provenance is not None:
            provenance.record_stage(cmd['command_id'], 'tcu', 'accepted' if r.accepted else 'rejected',
                                    r.reason, position=1)
            if vehicle_result is not None:
                provenance.record_stage(cmd['command_id'], 'vsm', 'accepted' if vehicle_result.ok else 'rejected',
                                        vehicle_result.reason, position=2)
            for e in ecu_events:
                provenance.record_ecu(cmd['command_id'], e['outcome'], f"{e['component']}: {e['reason']}")
        log('accepted' if accepted else 'rejected', reason or 'ok', vid, action)
        net = ecu.networks.get(vid)
        door = net.ecu.state.value if net and net.ecu else None
        exec_count = net.ecu.execution_count if net and net.ecu else None
        # What the target ECU itself decided (its safety interlocks run after the TCU
        # accepts, so a 200 alone does not mean the car acted).
        last_ecu = ecu_events[-1] if ecu_events else None
        return jsonify(
            accepted=accepted,
            reason=reason,
            ecu_outcome=last_ecu['outcome'] if last_ecu else None,
            ecu_reason=last_ecu['reason'] if last_ecu else None,
            door=door,
            execution_count=exec_count,
            command_id=cmd['command_id'],
            state=ecu.vehicle_state(vid) if net else None,
        ), (200 if accepted else 409)

    def owner_or_error(vid):
        user, _, err = auth()
        if err:
            return None, err
        if vid not in ecu.networks:
            return None, (jsonify(error='unknown_vehicle'), 404)
        if secure and not owned(user, vid):
            log('rejected', 'not_owner', vid)
            return None, (jsonify(error='forbidden'), 403)
        return user, None

    @app.get('/vehicle/<vid>/state')
    def vehicle_state(vid):
        user, err = owner_or_error(vid)
        if err:
            return err
        if not read_limiter.allow(user):
            log('rejected', 'rate_limited', vid, 'state')
            return jsonify(error='rate_limited'), 429
        st = ecu.vehicle_state(vid)
        lat, lon = LAB_LOCATIONS.get(vid, (None, None))
        st['location'] = dict(lat=lat, lon=lon, simulated=True)
        st['verified_telemetry'] = validator.last_verified(vid)
        return jsonify(st)

    @app.get('/vehicle/<vid>/activity')
    def vehicle_activity(vid):
        user, err = owner_or_error(vid)
        if err:
            return err
        if provenance is None:
            return jsonify(commands=[], enabled=False)
        return jsonify(commands=provenance.recent(vid), enabled=True,
                       alerts=[e for e in journal.snapshot(200)
                               if e['vehicle_id'] == vid and e['outcome'] == 'alert'][:20])

    # --- Idea 1: the cloud as a courier for owner-signed messages -------------------
    @app.post('/me/device')
    def register_device():
        """Publish this user's phone public key so an owner can share a key with them.
        The owner must compare the fingerprint out of band; the directory is untrusted."""
        user, _, err = auth()
        if err:
            return err
        pub = (request.get_json(silent=True) or {}).get('public_b64')
        try:
            from vehicle_trust.crypto import fingerprint, key_id_of, load_public
            load_public(pub)
            kid = key_id_of(pub)
        except (ValueError, TypeError):
            return jsonify(error='invalid_public_key'), 400
        app.config['DEVICE_DIRECTORY'][user] = dict(public_b64=pub, key_id=kid, fingerprint=fingerprint(kid))
        return jsonify(app.config['DEVICE_DIRECTORY'][user])

    @app.get('/directory/<username>')
    def directory(username):
        _user, _, err = auth()
        if err:
            return err
        entry = app.config['DEVICE_DIRECTORY'].get(username)
        return (jsonify(entry), 200) if entry else (jsonify(error='no_device'), 404)

    @app.get('/vehicle/<vid>/keys')
    def vehicle_keys(vid):
        user, err = owner_or_error(vid)
        if err:
            return err
        net = ecu.networks[vid]
        if net.vault is None:
            return jsonify(zero_trust=False)
        return jsonify(zero_trust=True, **net.vault.state())

    @app.post('/vehicle/<vid>/secure-message')
    def secure_message(vid):
        # Pairing must work before the user owns the car in the cloud's records, so
        # only a login is required: the vehicle itself decides.
        user, _, err = auth()
        if err:
            return err
        if vid not in ecu.networks:
            return jsonify(error='unknown_vehicle'), 404
        msg = (request.get_json(silent=True) or {}).get('message')
        if not zero_trust:
            return jsonify(error='zero_trust_disabled'), 400
        res, frames = ecu.deliver_secure_message(vid, msg, request.headers.get('X-Test-Id', 'session'))
        if res is None:
            return jsonify(error='vehicle_no_response', can_frames=frames), 502
        return jsonify(ok=res.ok, reason=res.reason, type=res.msg_type, data=res.data,
                       can_frames=frames), (200 if res.ok else 409)

    @app.post('/admin/clear-lockdown')
    def admin_clear_lockdown():
        # Without zero-trust, the cloud admin clears a tamper lockdown. With zero-trust
        # only an owner-signed clear_lockdown message (via /secure-message) can.
        err = monitor_auth()
        if err:
            return err
        vid = (request.get_json(silent=True) or {}).get('vehicle_id')
        net = ecu.networks.get(vid)
        if net is None or net.sentinel is None:
            return jsonify(error='unknown_vehicle'), 404
        if zero_trust:
            return jsonify(error='owner_signature_required'), 403
        net.sentinel.clear(by='cloud_admin')
        return jsonify(ok=True)

    # --- Lab controls: simulate PHYSICAL access to the car (not reachable by a
    # remote attacker in the threat model). Disabled with lab_controls=False. ---
    def lab_net(vid):
        if not config.lab_controls:
            return None, (jsonify(error='lab_controls_disabled'), 404)
        _user, _, err = auth()
        if err:
            return None, err
        net = ecu.networks.get(vid)
        if net is None:
            return None, (jsonify(error='unknown_vehicle'), 404)
        net.tick()
        return net, None

    @app.get('/lab/vehicle/<vid>/cabin')
    def lab_cabin(vid):
        net, err = lab_net(vid)
        if err:
            return err
        return jsonify(pending=net.vault.cabin_screen() if net.vault else [], zero_trust=net.vault is not None)

    @app.post('/lab/vehicle/<vid>/cabin/approve')
    def lab_cabin_approve(vid):
        net, err = lab_net(vid)
        if err:
            return err
        if net.vault is None:
            return jsonify(error='zero_trust_disabled'), 400
        res = net.vault.cabin_approve((request.get_json(silent=True) or {}).get('key_id', ''))
        return jsonify(ok=res.ok, reason=res.reason, data=res.data), (200 if res.ok else 409)

    @app.post('/lab/vehicle/<vid>/headlight')
    def lab_headlight(vid):
        net, err = lab_net(vid)
        if err:
            return err
        plug = bool((request.get_json(silent=True) or {}).get('connected', False))
        body = net.segment('body')
        if plug and net.lighting.segment is None:
            net.lighting.attach(body)
        elif not plug and net.lighting.segment is not None:
            body.detach(net.lighting)
        return jsonify(ecu.vehicle_state(vid))

    def attack_outcome(start):
        """What the car actually did with an attacker's frame, from the events it caused."""
        new = journal.snapshot(1000)[:max(0, len(journal.events) - start)][::-1]
        for e in new:
            if e['component'] == 'tamper_sentinel' and e['reason'] == 'tamper_guard_blocked':
                return dict(result='blocked', by='tamper_guard', reason=e['reason'])
        for e in new:
            if e['component'] in ('door_ecu', 'body_ecu', 'powertrain_ecu'):
                if e['outcome'] == 'accepted':
                    return dict(result='executed', by=e['component'], reason=e['reason'])
                return dict(result='blocked', by=e['component'], reason=e['reason'])
        for e in new:
            if e['component'] == 'gateway' and e['outcome'] == 'rejected':
                return dict(result='blocked', by='gateway', reason=e['reason'])
        return dict(result='no_effect', by='', reason='')

    @app.post('/lab/vehicle/<vid>/inject')
    def lab_inject(vid):
        """A CAN injector wired into the body bus (headlight harness) sends an
        unauthenticated actuator frame, like the RAV4 theft tool."""
        net, err = lab_net(vid)
        if err:
            return err
        from attacks.rogue_node import RogueNode
        from shared.can_frame import ORIGIN_LOCAL, action_frame
        action = (request.get_json(silent=True) or {}).get('action', 'unlock')
        if action not in ACTIONS:
            return jsonify(error='invalid_action'), 400
        rogue = next((n for n in net.segment('body').nodes() if n.name == 'lab_injector'), None)
        if rogue is None:
            rogue = RogueNode('lab_injector')
            rogue.attach(net.segment('body'))
        net.speed_sender.broadcast()
        start = len(journal.events)
        rogue.send(action_frame(action, ORIGIN_LOCAL, trace={'test_id': 'lab_inject'}))
        return jsonify(dict(ecu.vehicle_state(vid), attack=attack_outcome(start)))

    @app.post('/lab/vehicle/<vid>/compromised-tcu')
    def lab_compromised_tcu(vid):
        """Compromised TCU firmware sends an actuator command directly, bypassing the cloud."""
        net, err = lab_net(vid)
        if err:
            return err
        from shared.can_frame import action_frame
        action = (request.get_json(silent=True) or {}).get('action', 'unlock')
        if action not in ACTIONS:
            return jsonify(error='invalid_action'), 400
        net.speed_sender.broadcast()
        start = len(journal.events)
        net.tcu_send(action_frame(action, trace={'test_id': 'lab_tcu'}))
        return jsonify(dict(ecu.vehicle_state(vid), attack=attack_outcome(start)))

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
        if user != 'owner':  # lab-only monitoring administrator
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