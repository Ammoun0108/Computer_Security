# End-to-End Integration Plan — Connected Vehicle Cybersecurity Testbed

**Scope:** audited base `6f9d0b2` (`main`); correction commit hash is recorded as `HEAD` in `git log -1` (prior plan drafts: `d7b79af`, `caf2adb`, `164c2f8`).  
**Document Path:** `docs/integration_plan.md`  
**Important Policy:** Per `local_instructions/Connected_Vehicle_Group_Project_Plan.md`, every result is framed as an observed test outcome under defined testbed conditions, never as a universal security guarantee. Member 5's finalized design decisions (segments `telematics`/`diagnostic`/`body`, frame IDs `0x2A0`/`0x2A1`/`0x1F0`, routing allowlist, default deny, `VehicleNetwork.tcu_send`, and the `SecurityMode` conditional sites in `docs/member5_design_and_decisions.md`) are preserved unchanged.

---

## 1. Current State Report (Observed)

### Baseline Environments Executed
1. **Default System Python (`Python 3.14.8`, without `flask`):** `pytest tests/ -v` failed collecting `tests/test_sessions.py` (`ModuleNotFoundError: No module named 'flask'`; `results/integration_baseline_pytest.txt`). Excluding `tests/test_sessions.py` passed 114 tests (`results/integration_baseline_pytest_no_flask.txt`).
2. **Pinned Virtual Environment (`.venv`, `Python 3.14.8`, `pip freeze` in `results/integration_baseline3_env.txt`: `Flask==3.1.3`, `pytest==9.2.0`):**
   - **Comparison of `requirements.txt` vs. codebase imports (`results/integration_baseline3_py_imports.txt` & `results/integration_baseline4_pip_editable.txt`):** All `.py` files outside `api/` and `.venv/` import only Python standard library modules (`sqlite3`, `hmac`, `hashlib`, `json`, `argparse`, `unittest`, etc.) plus `flask` and `pytest`. Zero Python files import `requests`, so **`requests` must NOT be added**. **`requirements.txt` must pin `Flask==3.1.3` and `pytest==9.2.0`.** Testing `pip install --no-build-isolation --no-deps -e <tmpdir>` inside `.venv` failed with `pip._vendor.pyproject_hooks._impl.BackendUnavailable: Cannot import 'setuptools.build_meta'` (`results/integration_baseline4_pip_editable.txt`) because `setuptools` is not installed in `.venv`. Standard `pip install -e .` resolves `setuptools` dynamically in an online build env, **but `setuptools` MUST be added to `requirements.txt` for offline/reproducible `--no-build-isolation` installs.**
   - **Stub-Gateway `.venv` Baseline (default `PYTHONPATH`, loads `cloud_api.gateway_stub.Gateway`):**
     - `.\.venv\Scripts\python.exe -m pytest tests/ -v`: `118 passed, 4 subtests passed in 0.40s` (`results/integration_baseline2_pytest.txt`).
     - `.\.venv\Scripts\python.exe -m unittest tests.test_sessions -v`: `Ran 4 tests in 0.072s` / `OK` (`results/integration_baseline2_sessions.txt`).
     - `.\.venv\Scripts\python.exe run_server.py --mode secured`: Starts on `http://127.0.0.1:5001` (`GET /` `200`, `POST /login` `200`, `GET /vehicles` `404`, `GET /vehicle/veh01/status` `200` `locked` seq `1`, `POST /vehicle/veh01/command` `200` `{"accepted":true,"reason":null}`, `GET /vehicle/veh01/status` `200` `unlocked` seq `2`; `results/integration_baseline2_run_server.txt`).
     - In-process Flask E2E probe (`results/integration_baseline2_flask_e2e.txt`): `GATEWAY_CLASS: cloud_api.gateway_stub.Gateway`, `ECU_STATE: unlocked`, `ECU_EXECUTION_COUNT: 1`, `GATEWAY_STATS: {('body', 496, 'local'): 1, ('body', 673, 'forwarded'): 1, ('telematics', 672, 'forwarded'): 1}`.
   - **Real-Gateway `.venv` Baseline (`PYTHONPATH=".;tcu-gateway"`, loads `tcu_gateway.gateway.Gateway`):**
     - `.\.venv\Scripts\python.exe -m pytest tests/ -v`: **`4 failed, 114 passed, 4 subtests passed in 0.48s`** (`results/integration_baseline3_pytest.txt`). Every test in `tests/test_sessions.py` (`test_expired_token`, `test_logged_out_token_cannot_read_status`, `test_normal_operation`, `test_revoked_token`) passes assertions (`SUBPASSED`) but fails in `TemporaryDirectory` cleanup (`PermissionError: [WinError 32]` on `True.sqlite`/`False.sqlite`) because real `tcu_gateway.Store.__init__` leaks its SQLite handle.
     - `.\.venv\Scripts\python.exe -m unittest tests.test_sessions -v`: **`FAILED (errors=2)`** (`test_expired_token` and `test_normal_operation` error on `True.sqlite` unlink; `results/integration_baseline3_sessions.txt`).
     - In-process Flask E2E probe with real gateway (`results/integration_baseline3_flask_e2e.txt`): **`GATEWAY_CLASS = tcu_gateway.gateway.Gateway`**, `POST /vehicle/veh01/command (unlock): 200 {'accepted': True, 'reason': 'forwarded'}`, `ECU_STATE: unlocked`, `ECU_EXECUTION_COUNT: 1`, `GATEWAY_STATS: {('body', 496, 'local'): 1, ('body', 673, 'forwarded'): 1, ('telematics', 672, 'forwarded'): 1}`.
   - **Vulnerable-Mode Live HTTP Probes (`PYTHONPATH=".;tcu-gateway"`, `run_server.py --mode vulnerable --ttl 1`, `results/integration_baseline3_vuln_probes.txt`):**
     - *Warning:* **These HTTP probes are not clean baselines (shared server state across sequential requests against one live server process; e.g., probe 1 unlocked `veh01` seq `2`, probe 2 locked it seq `3`).** All automated suites must instantiate completely **fresh state per row** (`create_app`, `Store`, `RateLimiter`, `VehicleNetwork`, `SimClock`).
     - `[Observed]` Expired token (`ttl=1`, `Start-Sleep 2`): `VULN_EXPIRED_TOKEN_CMD: {"accepted":true,"reason":"forwarded"}`, `door: "unlocked"`, `sequence: 2`.
     - `[Observed]` Revoked token (after `POST /logout`): `VULN_REVOKED_TOKEN_CMD: {"accepted":true,"reason":"forwarded"}`, `door: "locked"`, `sequence: 3`.
     - `[Observed]` IDOR (`alaina` accessing `veh02`): `GET /vehicle/veh02/status` returns `veh02` telemetry (`locked`, seq `1`); `POST /vehicle/veh02/command` unlocks `veh02` (`door: "unlocked"`, seq `2`).
     - `[Observed]` 50 rapid requests: `VULN_50_RAPID_CODES: {"200":50}` (all 50 succeed).
     - `[Observed]` Secured mode IDOR (`run_server.py --mode secured`): `SEC_IDOR_READ_VEH02_ERR: 403`, `SEC_IDOR_CMD_VEH02_ERR: 403`.

### Saved Baseline Evidence Files
- Round 1 (System Python & M2 Express): `results/integration_baseline_pytest.txt`, `results/integration_baseline_pytest_no_flask.txt`, `results/integration_baseline_member1_sessions.txt`, `results/integration_baseline_run_server.txt`, `results/integration_baseline_member2_npm_test.txt`, `results/integration_baseline_member2_server_crash.txt`, `results/integration_baseline_member2_e2e.txt`, `results/integration_baseline_member3_4_tests.txt`, `results/integration_baseline_member3_demo.txt`, `results/integration_baseline_member4_sms_demo.txt`, `results/integration_baseline_member5_suite.txt`, `results/integration_baseline_member6_results_table.txt`, `results/integration_baseline_tcu_bridge_probe.txt`.
- Round 2 (`.venv` w/ stub & initial hex/pw greps): `results/integration_baseline2_pip_install.txt`, `results/integration_baseline2_pytest.txt`, `results/integration_baseline2_sessions.txt`, `results/integration_baseline2_run_server.txt`, `results/integration_baseline2_flask_e2e.txt`, `results/integration_baseline2_secret_grep_hex.txt`, `results/integration_baseline2_secret_grep_pw.txt`.
- Round 3 (`.venv` w/ real `tcu_gateway` & vulnerable probes): `results/integration_baseline3_env.txt`, `results/integration_baseline3_py_imports.txt`, `results/integration_baseline3_pytest.txt`, `results/integration_baseline3_sessions.txt`, `results/integration_baseline3_flask_e2e.txt`, `results/integration_baseline3_vuln_probes.txt`, `results/integration_baseline3_key_fixtures_grep.txt`, `results/integration_baseline3_reasons_grep.txt`, `results/integration_baseline3_m6_reasons_grep.txt`.
- **This Round (Round 4):** `results/integration_baseline4_pip_editable.txt`, `results/integration_baseline4_compare_digest.txt`, `results/integration_baseline4_m3_frame_grep.txt`, `results/integration_baseline4_secret_grep_pw.txt`.

### Per-Member Status Table

| Member | Assignment Summary (Plan) | Exists in Merged Code (`integration`) | What Runs | What Fails / Missing | Evidence File |
|---|---|---|---|---|---|
| **M1 — Driver App & Sessions** | Phone-style UI, login/logout, status & lock/unlock controls, expired/revoked token tests | `cloud_api/static/index.html`, `cloud_api/sessions.py` (`SessionStore`), `cloud_api/app.py`, `run_server.py`, `tests/test_sessions.py` | `[Observed]` Vulnerable HTTP probes show expired and revoked tokens execute (`200`); secured HTTP server enforces session expiry/revocation. `test_sessions.py` passes with stub (`4 tests OK`). | `[Observed]` With real `tcu_gateway` (`PYTHONPATH=".;tcu-gateway"`), **all 4 tests in `tests/test_sessions.py` fail** at Windows SQLite cleanup (`results/integration_baseline3_pytest.txt`). `GET /vehicles` returns `404` (`results/integration_baseline3_flask_e2e.txt`). `[Read from code]` `index.html:38` hardcodes `VEHICLE='veh01'`. No `run_member1_suite.py` or `results/member1.csv`. | `results/integration_baseline3_pytest.txt`, `results/integration_baseline3_sessions.txt`, `results/integration_baseline3_vuln_probes.txt` |
| **M2 — Cloud API & Authorization** | `/login`, `/status`, `/command`, 2 users & 2 vehicles, IDOR attack & ownership checks, bounded rate limiter & API-abuse test | **Two disconnected APIs:**<br>1. `api/` (Node.js/Express: `server.js`, `routes/*.js`, `middleware/*.js`, `data/*.js`, 758 tracked `node_modules` files)<br>2. `cloud_api/app.py` (Python/Flask with ownership check) | `[Observed]` In Flask: vulnerable probes permit IDOR read/unlock of `veh02` and `50/50` HTTP `200` burst; secured mode blocks IDOR with `403` (`results/integration_baseline3_vuln_probes.txt`). Express `api/server.js` runs only with manual `JWT_SECRET`, returning `403` on IDOR read (`results/integration_baseline_member2_e2e.txt`). | `[Observed]` `npm --prefix api test` exits `1` (`"Error: no test specified"`); **zero Node tests exist**, so M2 authorization tests are **new**. Express `/command` stops at `// TCU NEEDED` leaving `doorLocked: true`. `cloud_api/app.py` has **no** rate limiter and no `tests/test_cloud_authorization.py` or `results/member2.csv`. | `results/integration_baseline_member2_npm_test.txt`, `results/integration_baseline_member2_e2e.txt`, `results/integration_baseline3_vuln_probes.txt` |
| **M3 — TCU Gateway & Replay** | Cloud/SMS validation (HMAC, timestamp, atomic replay ID store), build plain CAN frame, call `VehicleNetwork.tcu_send`, evidence via M5 execution count | `tcu-gateway/tcu_gateway/` (`protocol.py`, `gateway.py`, `demo.py`), `tcu-gateway/tests/test_gateway.py`, `tcu-gateway/evidence/*`; obsolete `cloud_api/gateway_stub.py` still active by default | `[Observed]` `PYTHONPATH=".;tcu-gateway"` Flask probe confirms `GATEWAY_CLASS = tcu_gateway.gateway.Gateway` drives M5 ECU via M6 bridge (`ECU_STATE: unlocked`, `EXECUTION_COUNT: 1`; `results/integration_baseline3_flask_e2e.txt`). | `[Observed]` `unittest discover -s tcu-gateway/tests -v` reports `FAILED (errors=29)` on Windows (`PermissionError: [WinError 32]` in `Store.__init__`), `tcu_gateway.demo.run` crashes identically, and all 4 `tests/test_sessions.py` tests fail (`results/integration_baseline3_pytest.txt`). `[Read from code]` `cloud_api/app.py:40` hardcodes `Gateway(..., secure=True)`. No `run_member3_suite.py` or `results/member3.csv`. | `results/integration_baseline_member3_4_tests.txt`, `results/integration_baseline_member3_demo.txt`, `results/integration_baseline3_flask_e2e.txt` |
| **M4 — SMS Entry & Spoofing** | Local SMS emulator + parser forwarding into M3 common validator, forged-sender attack in both modes | `tcu-gateway/tcu_gateway/sms.py`, `sms_demo.py`, `tcu-gateway/tests/test_sms.py` | `[Observed]` `test_sms.py` (`16 tests`) and `sms_demo.py` pass against `SimulatedECU` in both vulnerable (spoofed `UNLOCK veh01` unlocks) and secured (`invalid_json`/`bad_hmac` blocked) modes. | `[Read from code]` Disconnected from `cloud_api/`, `monitoring/`, and `vehicle_net/`. No `/sms/send` path into shared `VehicleNetwork`. `SMSAdapter._done` omits `test_id`, `vehicle_id`, `action`. No `run_member4_suite.py` or `results/member4.csv`. | `results/integration_baseline_member3_4_tests.txt`, `results/integration_baseline_member4_sms_demo.txt` |
| **M5 — CAN Segmentation & ECU** | 3-segment CAN bus, `CentralGateway` default deny (`0x2A0`, `0x2A1`, `local_ids: 0x1F0`), `DoorLockECU` speed interlock + `execution_count`, `RogueNode`, suite runner | `shared/`, `vehicle_net/`, `attacks/rogue_node.py`, `testing/`, `tests/test_*.py` (9 M5 test files), `run_member5_suite.py` | `[Observed]` All 114 M5 tests pass inside `pytest tests/ -v`; `python run_member5_suite.py` passes all 8 vulnerable/secured rows (`results/integration_baseline_member5_suite.txt`). | `[Read from code]` Scenarios & M5 tests use `"V001"` instead of `"veh01"`/`"veh02"`. Live `VehicleTelemetryBridge:73` broadcasts `speed=0` before `tcu_send`, so live server cannot run moving-interlock (`5.4`). | `results/integration_baseline3_pytest.txt`, `results/integration_baseline_member5_suite.txt` |
| **M6 — Telemetry & Monitoring** | Status return path, HMAC + sequence telemetry validator, tamper adapter, shared `EventJournal` dashboard, consolidated results table | `monitoring/` (`telemetry_validator.py`, `telemetry_adapter.py`, `vehicle_bridge.py`, `dashboard.py`, `results_table.py`, `static/dashboard.html`), edits to `cloud_api/app.py` | `[Observed]` `python -m monitoring.results_table` outputs 8 rows; real-gateway Flask probe updates verified telemetry `sequence 1 -> 2` (`unlocked`) from CAN `0x2A1` (`results/integration_baseline3_flask_e2e.txt`). | `[Read from code]` `run_member6_suite.py`, `tests/test_member6_*.py`, and `results/member6.csv` are **missing** (`MEMBER6_TEAM_HANDOFF.md:48-54`). `battery=85` is hardcoded simulated. `_LiveClock` uses `time.time()`. Only M5 rows exist in `consolidated.csv`. | `results/integration_baseline_member6_results_table.txt`, `results/integration_baseline_tcu_bridge_probe.txt`, `results/integration_baseline3_flask_e2e.txt` |

### Windows SQLite Leak (`P4`) Exact Evidence
`[Read from code: tcu-gateway/tcu_gateway/gateway.py:22-58]` & `git grep -n "connect(" -- tcu-gateway/tcu_gateway/gateway.py`:
- Lines 25–32 (`Store.__init__`): uses `with self.connect() as db:` — in Python `sqlite3`, `Connection.__exit__` commits/rolls back without closing the file descriptor.
- Lines 38–55 (`Store.reserve`): acquires `db = self.connect()` and closes it in `finally: db.close()`. Returns `counter: int` when reserved, or `None` on duplicate (`sqlite3.IntegrityError`).
- **Conclusion:** Only `Store.__init__` (line 25) leaks. Wrapping line 25 with `contextlib.closing(self.connect())` closes the handle without masking errors.

### Secrets, Credentials, & Key-Fixture Audit (Complete, Un-Elided Outputs)
1. **`git grep -n -E "[0-9a-f]{32,}" -- . ':!api/node_modules' ':!results' ':!docs'`** ([results/integration_baseline2_secret_grep_hex.txt](file:///c:/Users/hualm/Documents/Computer_Security/results/integration_baseline2_secret_grep_hex.txt)):
   ```text
   tcu-gateway/evidence/sms_events.jsonl:1:{"time": 1000, "component": "tcu", "outcome": "accepted", "reason": "forwarded", "vehicle_id": "veh01", "command_id": "434501712dab4cbbb3b6702d0b8099ce", "action": "unlock", "source": "sms", "mode": "vulnerable", "test_id": "sms_spoofing"}
   tcu-gateway/evidence/sms_events.jsonl:3:{"time": 1000, "component": "tcu", "outcome": "accepted", "reason": "forwarded", "vehicle_id": "veh01", "command_id": "e2f9727af87c4a29bd82acf57331d210", "action": "unlock", "source": "sms", "mode": "vulnerable", "test_id": "sms_spoofing"}
   ```
   *(Zero committed HMAC secrets; those two 32-hex values are non-secret `command_id` UUIDs.)*
2. **`git grep -n -E "alaina-pass|chris-pass|password[12]" -- . ':!api/node_modules' ':!docs' ':!results'`** ([results/integration_baseline4_secret_grep_pw.txt](file:///c:/Users/hualm/Documents/Computer_Security/results/integration_baseline4_secret_grep_pw.txt)):
   ```text
   README_MEMBER6.md:83:   - Demo monitor login: **alaina / alaina-pass** (the monitored `alaina` account
   api/data/user.js:5:        password: "password1"
   api/data/user.js:10:        password: "password2"
   cloud_api/app.py:20:USERS = {'alaina': 'alaina-pass', 'chris': 'chris-pass'}  # test fixtures only
   tests/test_sessions.py:18:        r = self.c.post('/login', json=dict(username='alaina', password='alaina-pass'))
   ```
3. **`git grep -n -E "b'[^']+'\s*\*\s*32|bytes\(range\(|token_bytes" -- tests/ tcu-gateway/tests/ cloud_api/ monitoring/`** ([results/integration_baseline3_key_fixtures_grep.txt](file:///c:/Users/hualm/Documents/Computer_Security/results/integration_baseline3_key_fixtures_grep.txt)):
   ```text
   cloud_api/app.py:26:    keys = {(v, 'cloud', 'v1'): secrets.token_bytes(32) for v in OWNERS}  # per-vehicle secrets
   cloud_api/app.py:29:    telemetry_keys = {vid: secrets.token_bytes(32) for vid in OWNERS}
   tcu-gateway/tests/test_gateway.py:15:        self.key = bytes(range(32))  # Public test fixture, never a deployment key.
   tcu-gateway/tests/test_gateway.py:16:        self.sms_key = bytes(range(32,64))
   tcu-gateway/tests/test_gateway.py:18:                     ('veh02','cloud','v1'):b'B'*32}
   tcu-gateway/tests/test_gateway.py:99:        self.assertTrue(self.g.handle(make_command('veh02',b'B'*32,1000,command_id='same')).accepted)
   tcu-gateway/tests/test_gateway.py:175:        k=b'C'*32; self.g.keys[('veh01','cloud','v2')]=k
   tcu-gateway/tests/test_sms.py:9:SMS_KEY = b'S' * 32      # public test fixtures, not real keys
   tcu-gateway/tests/test_sms.py:10:CLOUD_KEY = b'C' * 32
   tcu-gateway/tests/test_sms.py:51:        text = make_sms_text('veh01', b'X' * 32, NOW)  # attacker's own key
   tcu-gateway/tests/test_sms.py:64:        self.assertEqual(self.sms.send(OWNER, make_sms_text('veh01', b'X' * 32, NOW)).reason, 'bad_hmac')
   ```
4. **`git grep -n "compare_digest" -- cloud_api tcu-gateway/tcu_gateway monitoring`** ([results/integration_baseline4_compare_digest.txt](file:///c:/Users/hualm/Documents/Computer_Security/results/integration_baseline4_compare_digest.txt)):
   ```text
   cloud_api/app.py:68:        if pw is None or not hmac.compare_digest(pw.encode(), str(b.get('password', '')).encode()):
   cloud_api/gateway_stub.py:47:        if not hmac.compare_digest(good, m['hmac']):
   monitoring/telemetry_validator.py:146:            if not hmac.compare_digest(expected, message["hmac"]):
   tcu-gateway/tcu_gateway/gateway.py:102:            if not hmac.compare_digest(sign(m, key), m['hmac']):
   ```
   *(Confirms `cloud_api/app.py:68` and `monitoring/telemetry_validator.py:146` both use `hmac.compare_digest` — Mutation 5 MUST NOT patch `hmac.compare_digest` globally!)*

---

## 2. Integration Map

```mermaid
flowchart LR
    subgraph CurrentMerged["Current Merged State"]
        UI1["Phone UI (index.html, veh01 hardcoded)"] --> Flask["cloud_api/app.py:5001 (GET /vehicles -> 404)"]
        Flask -->|"Default PYTHONPATH"| Stub["cloud_api/gateway_stub.py (reason=None)"]
        Flask -->|"With PYTHONPATH=tcu-gateway (secure=True hardcoded)"| M3GW["tcu_gateway.Gateway (0x101 dict)"]
        M3GW --> Bridge["M6 VehicleTelemetryBridge (speed=0 hardcoded)"]
        Bridge --> M5Net["VehicleNetwork.tcu_send (0x2A0/0x2A1/0x1F0)"]
        Express["api/server.js:3000 (Node M2, 0 tests)"] -->|"// TCU NEEDED stub"| DeadEnd["Static vehicles.js"]
        SMS["tcu_gateway/sms.py (M4)"] --> SimECU["SimulatedECU stub"]
    end

    subgraph TargetIntegrated["Target Integrated System (Single Config & Process)"]
        UI2["Phone UI (/) Multi-vehicle"] --> API2["Unified Cloud API (cloud_api/app.py) + Ownership + RateLimit (/vehicle/*) + /sms/send"]
        API2 -->|"CommandTap (between handler & Gateway)"| TCU2["Real tcu_gateway.Gateway (mode-aware, shared SQLite Store)"]
        SMS2["SMSEmulator -> SMSAdapter (SMS Parser)"] -->|"Wire JSON / Legacy SMS"| TCU2
        TCU2 -->|"Bridge sink (M6 owns handoff)"| Bridge2["VehicleTelemetryBridge -> VehicleNetwork.tcu_send(CanFrame 0x2A0)"]
        Bridge2 -->|"0x2A1 status"| TV2["TelemetryPublisher -> TelemetryTestAdapter -> TelemetryValidator"]
        API2 & TCU2 & SMS2 & Bridge2 & TV2 -->|"7-field SecurityEvent w/ test_id"| EJ2["EventJournal -> /monitor/events"]
        M1_6["run_member1..6_suite.py"] -->|"results/member*.csv"| RT2["monitoring.results_table -> results/consolidated.csv"]
    end
```

### Component-by-Component Connection Audit

| Connection | Caller -> Callee | Exact Endpoint / Function | Message Fields | Wired Today? | Mocked / Stubbed | Broken / Mismatched |
|---|---|---|---|---|---|---|
| **1. Phone App -> Cloud API** | `cloud_api/static/index.html` -> `cloud_api/app.py` (vs `api/server.js`) | `POST /login`, `POST /logout`, `GET /vehicles`, `GET /vehicle/<vid>/status`, `POST /vehicle/<vid>/command` | `{username, password}` -> `{token, expires_at}`; `{action}` + `Bearer <token>` + `X-Test-Id` | Flask works in `.venv` except `/vehicles` (`404`); Express `api/` incompatible | `api/` mocks `vehicles.js` | `index.html:38` hardcodes `veh01`; `/vehicles` missing (`404`); `api/` untested & disconnected. |
| **2. Cloud API -> TCU** | `cloud_api/app.py::command` -> `tcu_gateway.Gateway.handle` | `gw.handle(make_command(vid, key, ts, action=action))` | `{version, vehicle_id, command_id, action, timestamp, source, key_id, hmac}` | Stub loaded by default (`results/integration_baseline2_flask_e2e.txt`); real gateway via `PYTHONPATH=tcu-gateway` (`results/integration_baseline3_flask_e2e.txt`) | `cloud_api/gateway_stub.py` | `app.py:40` hardcodes `secure=True`; no `CommandTap` between handler and `gw.handle`; `test_id` not forwarded. |
| **3. SMS Emulator -> TCU** | `SMSEmulator` -> `SMSAdapter.receive` -> `Gateway` | `sms.send(sender, text)` -> `gw.handle_wire(raw, ingress='sms')` | Secured: JSON (`source='sms'`); Vuln: `"UNLOCK veh01"` + `sender` | Standalone in `tcu-gateway/` only | `SimulatedECU` in `test_sms.py` & `sms_demo.py` | Not wired into `cloud_api/app.py`, shared `Store`, live `VehicleNetwork`, or 7-field `EventJournal`. |
| **4. TCU -> `VehicleNetwork.tcu_send`** | `tcu_gateway.Gateway.handle` -> `self.sink(frame)` -> `VehicleTelemetryBridge.__call__` -> `VehicleNetwork.tcu_send` | `self.sink(frame)` -> `network.tcu_send(door_command(...))` | M3 emits dict (`can_id=0x101`, `data_hex`); M6 bridge translates to `CanFrame(0x2A0, [action, 0x00, origin], trace=...)` | **Works end-to-end via M6 bridge** (`results/integration_baseline_tcu_bridge_probe.txt`, `results/integration_baseline3_flask_e2e.txt`) | `SimulatedECU` in M3/M4 tests; `FakeTcu`/`RecordingBus` in M5 | `vehicle_bridge.py:74` hardcodes `ORIGIN_CLOUD`; line 73 broadcasts `0` without preserving set non-zero speed. |
| **5. ECU & Gateway -> Telemetry & Dashboard** | `DoorLockECU` / `CentralGateway` -> `_CanStatusReceiver` -> `TelemetryPublisher` -> `TelemetryTestAdapter` -> `TelemetryValidator` -> `EventJournal` | `CanSegment` (`0x2A1`) -> `on_frame` -> `TelemetryValidator.receive` & `EventJournal.emit` | Telemetry: `{vehicle_id, sequence, timestamp, door, battery, speed_kph, hmac}`; Event: `SecurityEvent` (7 fields) | Works in Flask (`results/integration_baseline3_flask_e2e.txt`) | `battery=85` simulated constant | Nested event order (`door_ecu` -> `telemetry_validator` -> `gateway(0x2a1)` -> `gateway(0x2a0)` -> `tcu`); decimal stats vs hex actions; `test_id` lost after `cloud_api`. |
| **6. Member Runners -> Results Table** | `run_member1..6_suite.py` -> `results/member*.csv` -> `monitoring.results_table` -> `/monitor/results` | `python -m monitoring.results_table` | `test_id, attack, owner, mode, input, observed_outcome, pass_fail` | Only `results/member5.csv` exists | `tcu-gateway/evidence/*.csv` use 6 columns | Missing `run_member1..4_suite.py`, `run_member6_suite.py`, and their CSV outputs. |

---

## 3. Problem List

| ID | Severity | Owner | File & Line | Evidence | Proposed Fix |
|---|---|---|---|---|---|
| **P1** | `environment issue` (non-code) | All | `requirements.txt:1-2` | `[Observed]` `results/integration_baseline3_env.txt` (`Flask==3.1.3`, `pytest==9.2.0`), `results/integration_baseline4_pip_editable.txt` (missing `setuptools` blocks `--no-build-isolation -e .`). Zero files import `requests` (`results/integration_baseline3_py_imports.txt`). | Pin `Flask==3.1.3`, `pytest==9.2.0`, and `setuptools` in `requirements.txt`; do **not** add `requests`. |
| **P2** | `blocks everything` | M2 | `api/server.js`, `api/routes/vehicleRoutes.js:19`, `cloud_api/app.py:84-115` | `[Observed]` `npm --prefix api test` exits `1`; **zero Node tests exist**. Express `/command` stops at `// TCU NEEDED` leaving `doorLocked: true` (`results/integration_baseline_member2_e2e.txt`). Flask `cloud_api/app.py` lacks rate limiting (`results/integration_baseline3_vuln_probes.txt`). | Deprecate `api/` (D-INT-1); implement per-user rate limiter (`10/min` on `/vehicle/*`, `/login` excluded, off in vulnerable mode) and **new** tests (`tests/test_cloud_authorization.py`) in `cloud_api/`. |
| **P3** | `blocks everything` | M3 / M1 | `cloud_api/app.py:8-11`, `cloud_api/gateway_stub.py` | `[Observed]` Default Python runs `cloud_api.gateway_stub.Gateway` (`reason: None`, `results/integration_baseline2_flask_e2e.txt`) unless `PYTHONPATH=tcu-gateway` (`results/integration_baseline3_flask_e2e.txt`). | Add root `pyproject.toml` mapping `tcu_gateway = "tcu-gateway/tcu_gateway"`, delete `cloud_api/gateway_stub.py` (D-INT-7). |
| **P4** | `blocks everything` | M3 | `tcu-gateway/tcu_gateway/gateway.py:22-58` | `[Observed]` With real `tcu_gateway`: `test_gateway.py` has **29 errors** (`integration_baseline_member3_4_tests.txt`), `demo.py` crashes (`integration_baseline_member3_demo.txt`), and **all 4 `tests/test_sessions.py` tests fail** (`integration_baseline3_pytest.txt`). `[Read from code]` Only `Store.__init__` (line 25) leaks; lines 38–55 close in `finally:`. | **Step 1 (no `D-INT` approval needed):** wrap `Store.__init__` line 25 with `contextlib.closing(self.connect())` (no `ignore_cleanup_errors`); verify all 4 `test_sessions.py` + 45 `tcu-gateway/tests` + `demo.py` pass on Windows (`results/tcu_gateway_rerun.txt`). |
| **P5** | `low (interface cleanup)` | M6 / M3 | `tcu-gateway/tcu_gateway/gateway.py:122-126`, `monitoring/vehicle_bridge.py:67-75`, `tcu-gateway/docs/INTEGRATION.md:63-72` | `[Observed]` Live TCU-to-`tcu_send` path **already works via M6's bridge**: `results/integration_baseline_tcu_bridge_probe.txt` and `results/integration_baseline3_flask_e2e.txt` (real `tcu_gateway.gateway.Gateway`) verify `ECU_STATE: unlocked`, `EXECUTION_COUNT: 1`, `GATEWAY_STATS` forwarding `0x2A0` & `0x2A1`. *(Earlier `integration_baseline2_flask_e2e.txt` hit the stub.)* | Formalize **M6 (`VehicleTelemetryBridge`)** as sole owner of the live `tcu_gateway -> VehicleNetwork.tcu_send` handoff (D-INT-2). Leave M3's `can_id=0x101`/`data_hex` untouched internally; update `tcu-gateway/docs/INTEGRATION.md`. |
| **P6** | `blocks everything` | M1 / M3 / M6 | `cloud_api/app.py:39-40, 112` | `[Read from code]` `cloud_api/app.py:40` hardcodes `Gateway(..., secure=True)` in `--mode vulnerable`, and line 112 signs a fresh `command_id` per HTTP request. | Propagate `secure=secure` into `Gateway` (Step 3, D-INT-3), and add `CommandTap` between `command()` and `Gateway.handle` (Step 7c, D-INT-3). |
| **P7** | `blocks one attack test` | M2 | `cloud_api/app.py`, `api/middleware/rateLimiter.js:2-4` | `[Observed]` `results/integration_baseline3_vuln_probes.txt`: 50/50 HTTP `200` in vulnerable mode; `[Read from code]` `cloud_api/app.py` has no limiter in secured mode. | Add per-user `RateLimiter` (`10 req/60s` on `/vehicle/*`; `/login` excluded; active when `secure=True`, clock-injected) emitting `rate_limited` (`429`) in Step 7a. |
| **P8** | `blocks one attack test` | M4 | `tcu-gateway/tcu_gateway/sms.py`, `cloud_api/app.py` | `[Read from code]` `SMSEmulator`/`SMSAdapter` only talk to `SimulatedECU` in `test_sms.py`; no Flask path exists. | Wire `SMSAdapter`/`SMSEmulator` inside `create_app` sharing `Gateway`, `Store`, SMS keys, `clock`, and `EventJournal` via `POST /sms/send` (Step 8). |
| **P9** | `blocks one attack test` | M6 / M5 | `monitoring/vehicle_bridge.py:39, 73`, `cloud_api/app.py:114` | `[Read from code]` `run_member6_suite.py` and `tests/test_member6_*.py` are absent; `vehicle_bridge.py:73` broadcasts `speed_kph`; `cloud_api/app.py:114` ignores ECU interlock rejection. | Rebroadcast current `speed_sender.speed_kph` before `tcu_send`; add `set_speed` hook (D-INT-4); create `run_member6_suite.py` & `tests/test_member6_*.py` (Step 14). |
| **P10** | `blocks one attack test` | M1 | `cloud_api/static/index.html:24, 38`, `cloud_api/app.py` | `[Observed]` `GET /vehicles` returns `404` (`results/integration_baseline3_flask_e2e.txt`); `index.html:38` hardcodes `veh01`. | Add `GET /vehicles` (Step 7a) and multi-vehicle selector + custom ID input in `index.html` (Step 7b). |
| **P11** | `blocks one attack test` | M3 / M5 | `tcu-gateway/tcu_gateway/gateway.py:68`, `monitoring/vehicle_bridge.py:67-83` | `[Read from code]` M3 tests inspect `SimulatedECU`, not M5 `DoorLockECU.execution_count`; `VehicleTelemetryBridge.execution_count` sums across both vehicles. | Verify replay via M6 bridge into M5 `VehicleNetwork` using per-vehicle `net.ecu.execution_count` (`1` vs `2`). |
| **P12** | `blocks one attack test` | M2 / M3 / M5 / M6 | `cloud_api/app.py:24`, `tcu-gateway/tcu_gateway/gateway.py:68`, `testing/scenarios.py:78` | `[Read from code]` Default `db='state.sqlite'` persists across runs; M3 `_vulnerable_counter` is shared across vehicles; M5 uses `"V001"` instead of `"veh01"`/`"veh02"`. | Require fresh per-row state (`TemporaryDirectory`), scope M3 counters per vehicle, update M5 scenarios/tests from `"V001"` to `"veh01"`/`"veh02"` (Step 6, D-INT-5). |
| **P13** | `blocks one attack test` | M6 / M3 / M4 / M5 | `monitoring/dashboard.py`, `tcu-gateway/tcu_gateway/gateway.py:72`, `sms.py:44` | `[Observed]` `results/integration_baseline_tcu_bridge_probe.txt`: nested event order; `tcu`/`sms` omit `test_id`; `sms` omits `vehicle_id`/`action`; HTTP `X-Test-Id` stops at `cloud_api`. | Emit 7-field `SecurityEvent`s in `tcu_gateway` & `sms.py`, propagate `X-Test-Id` cleanly (verify M3 dict grep `results/integration_baseline4_m3_frame_grep.txt`), match by `(component, reason)`. |
| **P14** | `cosmetic` (security hygiene) | All | `cloud_api/app.py:20`, `api/data/user.js`, `tests/test_sessions.py:18` | `[Observed]` `results/integration_baseline4_secret_grep_pw.txt`: demo passwords scattered across files. | Move lab demo credentials to `testing/lab_fixtures.py` marked lab-only (Step 3, D-INT-7). |
| **P15** | `blocks one attack test` | M5 / M3 / M6 | `monitoring/vehicle_bridge.py:17-22`, `vehicle_net/sim_clock.py` | `[Read from code]` Suites need deterministic clocks (`1.0s` speed staleness, `30s` TCU, `120s` telemetry, session TTL). | Reuse `vehicle_net.sim_clock.SimClock(start=1_700_000_000.0)` + `lambda: int(sim_clock.now())` helper in `testing/clock_utils.py`; keep `time.time` in `run_server.py`. |
| **P16** | `blocks everything` | All | `run_server.py`, `cloud_api/app.py:40` | `[Read from code]` No single `config.py` or `run_all.py` switches all 6 defences. | Create `config.py` (Step 9) and `run_all.py` (Step 16). |
| **P17** | `blocks consolidated results` | M6 / M1–M4 | `monitoring/results_table.py:11-22`, `results/` | `[Observed]` `results/integration_baseline_member6_results_table.txt`: only `member5.csv` (8 rows) exists. | Build individual `run_member1..4_suite.py` & `run_member6_suite.py` (Steps 10–14) with `expected_layer` checks. |
| **P18** | `cosmetic` (repo hygiene) | All | `api/node_modules/` | `[Observed]` 758 files tracked under `api/node_modules/`. | Untrack `api/node_modules/` and ignore `node_modules/` in `.gitignore` (Step 2). |

---

## 4. Deviations and Sign-Off

> [!IMPORTANT]
> **Approval Gate:** Execution of any build step in Section 7 that touches a `D-INT` item below **stops until its `Status` is updated to `approved`** by every listed approver. Steps 1 and 2 require no `D-INT` approval and may run immediately.

| ID | Deviation / Architectural Decision | Files Affected | Required Approvers | Status |
|---|---|---|---|---|
| **D-INT-1** | **Deprecate Node.js `api/` (`server.js`)** and consolidate Member 2's endpoints, ownership checks, rate limiter (`10/min` on `/vehicle/*`, excluding `/login`), and new Python authorization tests into `cloud_api/app.py`. | `api/DEPRECATED.md`, `cloud_api/app.py`, `cloud_api/rate_limiter.py`, `tests/test_cloud_authorization.py` | **Member 2 (Cloud API Owner), Member 1 (Driver App Owner), Member 6 (Integration/Results Aggregator)** | `approved on branch by integration lead; teammate review pending` |
| **D-INT-2** | **Assign Member 6's `VehicleTelemetryBridge` as sole owner of the live `tcu_gateway -> VehicleNetwork.tcu_send` handoff**, keeping `tcu_gateway`'s internal `can_id=0x101`/`data_hex` untouched for M3 tests and updating `tcu-gateway/docs/INTEGRATION.md`. | `monitoring/vehicle_bridge.py`, `tcu-gateway/docs/INTEGRATION.md` | **Member 6 (Telemetry Owner), Member 3 (TCU Owner), Member 5 (CAN/ECU Owner)** | `approved on branch by integration lead; teammate review pending` |
| **D-INT-3** | **Propagate `secure=` mode flag into `tcu_gateway.Gateway` in `cloud_api/app.py:40`** (reversing M6's hardcoded `secure=True`) and add `CommandTap` between `cloud_api/app.py::command` and `Gateway.handle` for E2E-3.2 replay. | `cloud_api/app.py` | **Member 6 (Telemetry Owner), Member 3 (TCU Owner), Member 1 (Driver App Owner)** | `approved on branch by integration lead; teammate review pending` |
| **D-INT-4** | **Rebroadcast `network.speed_sender.speed_kph` (current speed) in `VehicleTelemetryBridge.__call__`** instead of fixed `0`, and add explicit `set_speed` / `skip_speed_broadcast` hooks for moving-interlock (`5.4`) and staleness tests. | `monitoring/vehicle_bridge.py`, `cloud_api/app.py` | **Member 6 (Telemetry Owner), Member 5 (CAN/ECU Owner)** | `approved on branch by integration lead; teammate review pending` |
| **D-INT-5** | **Change Member 5 scenario & test vehicle IDs from `"V001"` to `"veh01"` / `"veh02"`** while preserving frame IDs (`0x2A0`, `0x2A1`, `0x1F0`), routing rules, `tcu_send`, and `SecurityMode` split. | `testing/scenarios.py`, `testing/trace_scenario3.py`, `tests/conftest.py`, `tests/test_*.py` | **Member 5 (CAN/ECU Owner), Member 6 (Telemetry Owner)** | `approved on branch by integration lead; teammate review pending` |
| **D-INT-6** | **Standardize 7-field `SecurityEvent` emission & `test_id` propagation** in `tcu_gateway` (`gateway.py`, `sms.py`), `cloud_api`, and `VehicleTelemetryBridge`. | `tcu-gateway/tcu_gateway/gateway.py`, `sms.py`, `cloud_api/app.py`, `monitoring/vehicle_bridge.py` | **Member 3 (TCU Owner), Member 4 (SMS Owner), Member 6 (Telemetry Owner)** | `approved on branch by integration lead; teammate review pending` |
| **D-INT-7** | **Delete `cloud_api/gateway_stub.py`** once `tcu_gateway` is packaged (`pyproject.toml`), and **move demo credentials into `testing/lab_fixtures.py`** (lab-only). | `cloud_api/gateway_stub.py`, `cloud_api/app.py`, `testing/lab_fixtures.py` | **Member 1 (Driver App Owner), Member 2 (Cloud API Owner), Member 3 (TCU Owner)** | `approved on branch by integration lead; teammate review pending` |
| **D-INT-8** | **Extract `_verify_hmac(self, message, key) -> bool` seam on `tcu_gateway.Gateway`** (`tcu-gateway/tcu_gateway/gateway.py:102`) so Mutation 5 disables only TCU HMAC verification without globally patching `hmac.compare_digest` (used by `cloud_api/app.py:68` & `telemetry_validator.py:146`). | `tcu-gateway/tcu_gateway/gateway.py` | **Member 3 (TCU Owner), Member 4 (SMS Owner)** | `approved on branch by integration lead; teammate review pending` |
| **D-INT-9** | **Add standalone attack scripts under `attacks/` and align `docs/final_project_definition.md` and `docs/member_tasks.md` to the real layout** (without renaming folders). | `attacks/*.py`, `tests/test_attack_scripts.py`, `docs/final_project_definition.md`, `docs/member_tasks.md`, `docs/member5_design_and_decisions.md` | **Member 1, Member 2, Member 3, Member 4, Member 5, Member 6** | `approved on branch by integration lead; teammate review pending` |

---

## 5. Target Behaviour, Reason-String Vocabulary, & Layer Attribution

### Reason-String Vocabulary (Verified from Code Grep)
From `results/integration_baseline3_reasons_grep.txt` and `results/integration_baseline3_m6_reasons_grep.txt`:

| Component | Reason String | Outcome | Status | Code Location / Step |
|---|---|---|---|---|
| `cloud_api` (M1) | `bad_credentials`, `invalid_token`, `token_revoked`, `token_expired` | `rejected` | `exists` | `cloud_api/app.py:69`, `sessions.py:31,34,36` |
| `cloud_api` (M1) | `login`, `logout` | `accepted` | `exists` | `cloud_api/app.py:72,81` |
| `cloud_api` (M2) | `not_owner`, `telemetry_unavailable`, `invalid_action`, `unknown_vehicle` | `rejected` | `exists` | `cloud_api/app.py:90,94,105,107,111` |
| `cloud_api` (M2) | **`rate_limited`** | `rejected` | **`to add`** | **Step 7a** (`cloud_api/rate_limiter.py` / `app.py`) |
| `tcu` (M3) | `forwarded` | `accepted` | `exists` | `tcu-gateway/tcu_gateway/gateway.py:129` |
| `tcu` (M3) | `invalid_ingress`, `unknown_key`, `bad_hmac`, `source_mismatch`, `expired`, `future_timestamp`, `store_unavailable`, `duplicate_command`, `delivery_uncertain`, `invalid_schema`, `invalid_version`, `invalid_timestamp`, `invalid_identifier`, `invalid_action`, `invalid_source`, `invalid_tag_format`, `invalid_size`, `duplicate_json_key`, `invalid_json` | `rejected` | `exists` | `tcu-gateway/tcu_gateway/gateway.py:96-128`, `protocol.py:15-63` |
| `sms` (M4) | `invalid_json`, `sender_not_trusted`, `invalid_sms_format` (and surfaces M3 `tcu` results via `_done`) | `rejected` | `exists` | `tcu-gateway/tcu_gateway/sms.py:57,65,68` |
| `gateway` (M5) | `allowed` (forwarded), `no_route` (rejected), `local_traffic` (internal stat) | `accepted`/`rejected`/stat | `exists` | `vehicle_net/gateway.py:70,72,73` |
| `door_ecu` (M5) | `accepted` (`lock_always_allowed`, `interlock_disabled` internal) | `accepted` | `exists` | `vehicle_net/door_ecu.py:57,59,110` |
| `door_ecu` (M5) | `malformed_frame`, `speed_unknown`, `speed_stale`, `speed_nonzero` | `rejected` | `exists` | `vehicle_net/door_ecu.py:61,63,65,82` |
| `telemetry_validator` (M6) | `verified`, `unchecked_baseline` | `accepted` | `exists` | `monitoring/telemetry_validator.py:162` |
| `telemetry_validator` (M6) | `invalid_telemetry_schema`, `unknown_vehicle`, `bad_hmac`, `expired_telemetry`, `future_telemetry`, `stale_sequence` | `rejected` | `exists` | `monitoring/telemetry_validator.py:136-157` |

### Replay Capture Tap & `X-Test-Id` Flow
- **Capture Tap (`CommandTap` in Step 7c):** Sits directly **between `cloud_api/app.py::command` and `tcu_gateway.Gateway.handle`**. It records `last_captured[vid] = deepcopy(cmd)` for the signed dictionary returned by `make_command(...)` right before calling `gw.handle(cmd, ingress='cloud', test_id=test_id)`. `E2E-3.2` captures `C1 = tap.last_captured['veh01']` and replays identical `C1` via `tap.replay(C1, test_id=...)` directly into `gw.handle(C1, ingress='cloud', test_id=...)`.
- **`test_id` Propagation:** HTTP header `X-Test-Id` -> `cloud_api/app.py::log` & `gw.handle(..., test_id=...)` -> `tcu_gateway.Gateway._result` & `frame['trace']={'command_id': ..., 'test_id': test_id}` (`results/integration_baseline4_m3_frame_grep.txt` confirms no M3 test does exact dict equality on `ecu.frames` or `result.frame`; M3 tests index `['counter']` and serialize `self.events`, keeping `'hmac'`/secrets absent) -> `VehicleTelemetryBridge` passes `trace` to `door_command(...)` & stores `_active_test_id[vid]` synchronously -> `CentralGateway`/`DoorLockECU` read `frame.trace.get('test_id', '')` -> `_CanStatusReceiver` passes `bridge.active_test_id(vid)` to `TelemetryTestAdapter.forward(..., test_id=...)` -> `TelemetryValidator.receive(..., test_id=...)`.

### Normal Operation, Rate Limiter Isolation, & Layer Attribution

- **Normal Operation (`Secured`):** Login (`alaina`/`alaina-pass`) -> `GET /vehicles` (`["veh01"]`) -> `GET /vehicle/veh01/status` (`"locked"`, seq `1`) -> `POST /vehicle/veh01/command {unlock}` -> `Gateway` validates HMAC/age/ingress/SQLite -> `VehicleTelemetryBridge` rebroadcasts current `speed_sender.speed_kph` (`0`) and calls `tcu_send(CanFrame(0x2A0))` -> `CentralGateway` forwards to `body` -> `DoorLockECU` unlocks (`execution_count = 1`) -> `0x2A1` updates telemetry (`"unlocked"`, seq `2`). Valid `SMSEmulator` JSON (`source='sms'`, `ORIGIN_SMS`) uses the same validator and CAN path.
- **Rate Limiter Rules & `E2E-L1` Standalone State:**
  - `/login` does **not** count toward the per-user rate limit; limiting applies strictly to authenticated requests on `/vehicle/*` routes using the `auth()`-derived username.
  - Every suite row in `run_member1..6_suite.py` builds a **fresh `create_app`, `RateLimiter`, `Store`, `VehicleNetwork`, and `SimClock`**.
  - **`E2E-L1` builds its own isolated `create_app` + `SimClock`** (no dependence on test execution order): (1) `alaina` exhausts `10 req/60s` on `/vehicle/veh01/status` and receives HTTP `429` (`rate_limited`); (2) immediately, `chris` (separate user bucket) unlocks `veh02` (`200`, `veh02` count `1`, `veh01` unchanged); (3) `sim_clock.advance(61.0)` expires `alaina`'s 60s window within `ttl=900s`, and `alaina` unlocks `veh01` (`200`, `veh01` count `1`).

| Attack & ID | Vulnerable Outcome (Source Label) | Secured Outcome | `expected_layer` | Exact Derived Signal (`component`, `reason`, HTTP / Stat) |
|---|---|---|---|---|
| **1. Expired / Revoked Token (`1.3`, `1.4`)** | `[Observed: integration_baseline3_vuln_probes.txt]` HTTP `200`, door changes, count increments | HTTP `401`, `locked`, `count==0` | `"TokenAuth"` | `component="cloud_api"`, `outcome="rejected"`, `reason in ("token_expired", "token_revoked")`, HTTP `401`, `ecu.execution_count` unchanged |
| **2. IDOR Cross-Owner (`2.2`, `2.4`)** | `[Observed: integration_baseline3_vuln_probes.txt]` HTTP `200`, reads/unlocks `veh02` | HTTP `403`, `veh02` `locked`, `count==0` | `"Ownership"` | `component="cloud_api"`, `outcome="rejected"`, `reason="not_owner"`, HTTP `403`, `veh02` `ecu.execution_count == 0` |
| **3. Cloud Replay (`3.2`)** | `[Read from code: gateway.py:118-121]` (`[Observed]` standalone `test_gateway.py`) 2nd `C1` forwards -> `count==2` | 2nd `C1` rejected -> `count==1` | `"TCU Replay Store"` | `component="tcu"`, `outcome="rejected"`, `reason="duplicate_command"`, `ecu.execution_count == 1` |
| **4a. SMS Spoof — Unstructured / Untrusted (`4.2`)** | `[Read from code: sms.py:62-72]` (`[Observed]` `sms_demo.py`) `"UNLOCK veh01"` from owner number unlocks (`count==1`) | Rejected at SMS wire parse -> `locked`, `count==0` | `"SMS Parser"` | `component="sms"`, `outcome="rejected"`, `reason in ("invalid_json", "sender_not_trusted", "invalid_sms_format")`, `ecu.execution_count == 0` |
| **4b. SMS Spoof — Bad Key / Wrong Source (`4.3`)** | `[Read from code: sms.py:62-72, gateway.py:118]` Signed w/ wrong key accepts when auth disabled | Rejected at TCU cryptographic/source check -> `locked`, `count==0` | `"TCU Validator"` | `component="tcu"`, `outcome="rejected"`, `reason in ("bad_hmac", "unknown_key", "source_mismatch")`, `ecu.execution_count == 0` |
| **5a. CAN Injection (`5.1`, `5.2`)** | `[Observed: integration_baseline_member5_suite.txt]` Flat bus unlocks (`count==1`) | Gateway drops -> `locked`, `count==0`, `0` `0x2A0` on `body` | `"Gateway DROP"` | `component="gateway"`, `outcome="rejected"`, `reason="no_route"`, `gateway.stats()[("diagnostic", 0x2A0, "dropped")] > 0`, `ecu.execution_count == 0` |
| **5b. Moving Interlock (`5.4`)** | `[Observed: integration_baseline_member5_suite.txt]` Flat bus unlocks at speed `60` (`count==1`) | Gateway forwards; ECU rejects -> `locked`, `count==0` | `"Interlock reject"` | `component="door_ecu"`, `outcome="rejected"`, `reason in ("speed_nonzero", "speed_stale", "speed_unknown")`, `ecu.execution_count == 0` |
| **6. Telemetry Tamper / Replay (`6.2`, `6.3`)** | `[Read from code: telemetry_validator.py:141,156]` Cloud shows tampered `"unlocked"` while `ecu=="locked"` | Rejected -> cloud retains `"locked"` | `"Telemetry Validator"` | `component="telemetry_validator"`, `outcome="rejected"`, `reason in ("bad_hmac", "stale_sequence", "expired_telemetry")`, `last_verified(vid)["door"] == "locked"` |
| **7. API Abuse Burst (`2.5`)** | `[Observed: integration_baseline3_vuln_probes.txt]` `50x 200`, `0x 429` | `10x 200`, `40x 429` | `"Rate Limiter"` | `component="cloud_api"`, `outcome="rejected"`, `reason="rate_limited"`, HTTP `429` count `== 40` |

---

## 6. Single Configuration and One-Command Run

- **Files Created/Edited:** Create `config.py` and `run_all.py`; edit `run_server.py`, `cloud_api/app.py`, `monitoring/vehicle_bridge.py`.
- **`config.py` (`TestbedConfig`):** `mode: SecurityMode`, `host="127.0.0.1"`, `port=5001`, `token_ttl_s=900`, `rate_limit_max=10`, `rate_limit_window_s=60`, `tcu_max_age_s=30`, `tcu_future_skew_s=5`, `telemetry_max_age_s=120`, `telemetry_future_skew_s=5`, `speed_staleness_s=1.0`, `db_path: Path` (fresh `TemporaryDirectory` per run or `--db`), and runtime `secrets.token_bytes(32)` key generation per `(vehicle_id, purpose)` (`cloud`, `sms`, `telemetry`).
- **One-Command Start/Stop:** `.\.venv\Scripts\python.exe run_server.py --mode secured` (or `--mode vulnerable --ttl 10 --port 5001`); stop with `Ctrl+C`.
- **One-Command Full Suite (`run_all.py`):** Runs `run_member1_suite.py`..`run_member6_suite.py` with fresh per-row state using `vehicle_net.sim_clock.SimClock(start=1_700_000_000.0)` and `lambda: int(sim_clock.now())`, writes `results/consolidated.csv`, prints table, exits nonzero on any failure or layer mismatch.

---

## 7. Fix and Build Order

> [!NOTE]
> **Invariant:** The test suite (`pytest tests/ -v` and `unittest discover -s tcu-gateway/tests -v`) must remain green after every step.

### Forward-Dependency Check (Resolved)
1. **Step 1 runs without `D-INT` approval:** Narrow `Store.__init__` SQLite handle fix unblocks Windows testing of real `tcu_gateway` in `tests/test_sessions.py` and `tcu-gateway/tests/` before packaging (`Step 2`).
2. **Steps 3+ honor `D-INT` gates:** `Gateway(..., secure=secure)`, `cloud_api/gateway_stub.py` removal, and `testing/lab_fixtures.py` require `D-INT-3`/`D-INT-7` sign-off in Step 3 before later API/SMS/suite steps run.
3. **`SimClock` reuse (`Step 4`) precedes suites (`Steps 10–15`):** `testing/clock_utils.py` uses non-test names so `pytest` never mis-collects clock helpers.
4. **M5 `V001` -> `veh01`/`veh02` (`Step 6`) precedes Cloud/E2E/Suites (`Steps 7c–16`):** Guarantees consistent vehicle IDs across all layers.

### Steps

- **Step 1 — Narrow `Store.__init__` SQLite Fix (`P4`, No `D-INT` Approval Needed)** *(Owner: M3)*
  - **Files:** Edit `tcu-gateway/tcu_gateway/gateway.py` line 25 only (`with contextlib.closing(self.connect()) as db:` — **no** `ignore_cleanup_errors`).
  - **Tests first:** `tests/test_tcu_store_windows.py::test_store_tempdir_cleanup_closes_handle`.
  - **Acceptance:** `test_log_does_not_contain_tag_or_secret` + all 28 other errors in `tcu-gateway/tests/test_gateway.py` + `tcu_gateway.demo.run` + all 4 `tests/test_sessions.py` tests pass on Windows with `PYTHONPATH=".;tcu-gateway"`.
  - **Verify:** `$env:PYTHONPATH=".;tcu-gateway"; .\.venv\Scripts\python.exe -m unittest discover -s tcu-gateway/tests -v | Out-File -FilePath results\tcu_gateway_rerun.txt -Encoding utf8; .\.venv\Scripts\python.exe -m pytest tests/ -v`
  - **Commit:** `fix(tcu): close SQLite connection cleanly in Store.__init__`

- **Step 2 — Packaging (`pyproject.toml`), Pinned Requirements, & `node_modules` Cleanup (No `D-INT` Approval Needed)** *(Owner: All)*
  - **Files:** Create `pyproject.toml` (`[build-system] requires = ["setuptools>=61.0"]`, `build-backend = "setuptools.build_meta"`, `[tool.setuptools] packages = ["shared", "vehicle_net", "attacks", "testing", "cloud_api", "monitoring", "tcu_gateway"]`, `[tool.setuptools.package-dir] tcu_gateway = "tcu-gateway/tcu_gateway"`); edit `requirements.txt` (pin `Flask==3.1.3`, `pytest==9.2.0`, `setuptools>=61.0`; do **not** add `requests`); edit `.gitignore` (`node_modules/`); `git rm -r --cached api/node_modules`.
  - **Tests first:** `tests/test_repo_imports.py::test_all_packages_importable`.
  - **Verify:** `.\.venv\Scripts\python.exe -m pip install --no-build-isolation -e . && .\.venv\Scripts\python.exe -m pytest tests/ -v && .\.venv\Scripts\python.exe -m unittest discover -s tcu-gateway/tests -v` (`git ls-files api/node_modules` == 0).
  - **Commit:** `chore: add pyproject.toml mapping, pin requirements with setuptools, untrack node_modules`

- **Step 3 — Delete `gateway_stub.py`, Propagate `Gateway.secure`, & Lab Fixtures (`Requires D-INT-3, D-INT-7 Approval`)** *(Owners: M1 / M2 / M3 / M6)*
  - **Files:** Create `testing/lab_fixtures.py` (`LAB_USERS`, `LAB_OWNERS`, `LAB_TRUSTED_SMS`, `# LAB FIXTURES ONLY — NOT FOR PRODUCTION`); edit `cloud_api/app.py` (remove stub fallback, pass `secure=secure` at line 40, import `testing.lab_fixtures`) & `tests/test_sessions.py`; delete `cloud_api/gateway_stub.py`.
  - **Tests first:** `tests/test_lab_fixtures.py::test_two_owners_two_vehicles_distinct`, `tests/test_tcu_mode_wiring.py::test_create_app_propagates_secure_to_gateway`.
  - **Verify:** `.\.venv\Scripts\python.exe -m pytest tests/ -v`
  - **Commit:** `refactor(cloud): remove gateway_stub, propagate Gateway.secure, centralize lab_fixtures`

- **Step 4 — 7-Field `SecurityEvent` Schema, `test_id` Dict Trace, `_verify_hmac` Seam, & `SimClock` Adapter (`Requires D-INT-6, D-INT-8 Approval`)** *(Owners: M3 / M4 / M6)*
  - **Files:** Edit `tcu-gateway/tcu_gateway/gateway.py` (`handle(..., test_id="")`, `handle_wire(..., test_id="")`, `_result` includes `test_id`, extract `_verify_hmac(self, message, key)` at line 102 [D-INT-8], attach `trace={'command_id': ..., 'test_id': test_id}` onto forwarded dict [safe per `integration_baseline4_m3_frame_grep.txt`]), `tcu-gateway/tcu_gateway/sms.py` (`receive(..., test_id="")`, `_done` adds `test_id`, `vehicle_id`, `action`); create `testing/clock_utils.py` (`epoch_sim_clock(start=1_700_000_000.0)` returning `(SimClock, int_clock_fn)`).
  - **Tests first:** `tests/test_event_vocabulary.py::test_tcu_and_sms_emit_7_standard_fields`, `test_no_secrets_or_tokens_in_events`.
  - **Verify:** `.\.venv\Scripts\python.exe -m pytest tests/ -v; .\.venv\Scripts\python.exe -m unittest discover -s tcu-gateway/tests -v`
  - **Commit:** `feat(events,tcu): add 7-field events, _verify_hmac seam, and SimClock epoch helper`

- **Step 5 — Finalize M6 `VehicleTelemetryBridge` Handoff & Current-Speed Rebroadcast (`Requires D-INT-2, D-INT-4 Approval`)** *(Owner: M6)*
  - **Files:** Edit `monitoring/vehicle_bridge.py`, `tcu-gateway/docs/INTEGRATION.md`.
  - **Behaviour:** `VehicleTelemetryBridge.__call__` is the sole handoff to `VehicleNetwork.tcu_send`: translates `action`, `source` (`ORIGIN_CLOUD`/`ORIGIN_SMS`), and `trace` into `CanFrame(0x2A0)`, stores `_active_test_id[vid]` synchronously for `0x2A1`, **rebroadcasts current `network.speed_sender.speed_kph` before every `tcu_send`** (unless `skip_speed_broadcast=True`), and exposes `set_speed(vid, kph, broadcast=True)`. Live-server staleness (`DoorLockECU.SPEED_MAX_AGE_S = 1.0`) is thus satisfied for normal UI clicks (fresh current speed) while moving (`speed > 0`) rejects with `speed_nonzero` and explicit staleness tests skip rebroadcast + advance clock `> 1.0s`.
  - **Tests first:** `tests/test_tcu_to_can_wiring.py::test_real_tcu_via_bridge_executes_once_on_replay`, `test_bridge_rebroadcasts_current_speed_and_preserves_test_id`, `test_real_tcu_moving_rejected_by_ecu_interlock`.
  - **Verify:** `.\.venv\Scripts\python.exe -m pytest tests/ -v`
  - **Commit:** `feat(bridge): finalize M6 bridge handoff, current-speed rebroadcast, and test_id trace`

- **Step 6 — Align Member 5 Scenarios & Tests to `veh01`/`veh02` (`Requires D-INT-5 Approval`)** *(Owner: M5)*
  - **Files:** Edit `testing/scenarios.py`, `testing/trace_scenario3.py`, `tests/conftest.py`, `tests/test_can_frame.py`, `tests/test_door_ecu.py`, `tests/test_gateway.py`, `tests/test_injection.py`, `tests/test_suite_runner.py`, `tests/test_tcu_integration.py`, `docs/member5_design_and_decisions.md`.
  - **Tests first:** `tests/test_injection.py::test_two_vehicles_veh01_and_veh02_isolated`.
  - **Verify:** `.\.venv\Scripts\python.exe -m pytest tests/ -v; .\.venv\Scripts\python.exe run_member5_suite.py`
  - **Commit:** `refactor(m5): align vehicle IDs from V001 to veh01/veh02`

- **Step 7a — Cloud API Authorization, Rate Limiter (`rate_limited`, `/login` excluded), `/vehicles`, & Node Deprecation (`Requires D-INT-1, D-INT-4 Approval`)** *(Owners: M2 / M1)*
  - **Files:** Create `cloud_api/rate_limiter.py`, `api/DEPRECATED.md`; edit `cloud_api/app.py` (per-user `RateLimiter` `10 req/60s` on `/vehicle/*` only, `/login` excluded, `GET /vehicles`, lab `POST /vehicle/<vid>/speed`, ECU `door` & `execution_count` in response).
  - **Tests first:** `tests/test_cloud_authorization.py` (new tests: IDOR vuln/sec, 50-request burst `10x 200` + `40x 429`, `/login` not counted, `GET /vehicles`, `chris` controls `veh02`).
  - **Verify:** `.\.venv\Scripts\python.exe -m pytest tests/ -v`
  - **Commit:** `feat(cloud): add rate limiter, GET /vehicles, speed hook, and deprecate api/`

- **Step 7b — Driver App Multi-Vehicle Phone UI** *(Owner: M1)*
  - **Files:** Edit `cloud_api/static/index.html` (fetch `/vehicles`, render dropdown + custom target ID field for IDOR demo, display door/speed/battery).
  - **Tests first:** `tests/test_cloud_ui.py::test_index_html_served_with_vehicle_selector_hooks`.
  - **Verify:** `.\.venv\Scripts\python.exe -m pytest tests/ -v`
  - **Commit:** `feat(ui): add multi-vehicle selector and IDOR target field to driver app`

- **Step 7c — `CommandTap` Replay Boundary & `X-Test-Id` HTTP Trace (`Requires D-INT-3, D-INT-6 Approval`)** *(Owners: M1 / M2 / M3 / M6)*
  - **Files:** Edit `cloud_api/app.py` (`CommandTap` between `command()` and `gw.handle`, pass `X-Test-Id` header into `gw.handle(..., test_id=...)`).
  - **Tests first:** `tests/test_command_tap_and_trace.py::test_command_tap_replay_vuln_vs_sec_real_ecu`, `test_x_test_id_propagates_to_ecu_and_telemetry_events`.
  - **Verify:** `.\.venv\Scripts\python.exe -m pytest tests/ -v`
  - **Commit:** `feat(cloud): add CommandTap capture/replay boundary and X-Test-Id tracing`

- **Step 8 — Live Member 4 SMS Integration (`POST /sms/send`)** *(Owner: M4)*
  - **Files:** Edit `cloud_api/app.py` (provision SMS keys, wire `SMSAdapter` & `SMSEmulator` to shared `Gateway`/`Store`/`EventJournal`, add `POST /sms/send`).
  - **Tests first:** `tests/test_sms_integration.py::test_sms_spoof_unstructured_and_bad_hmac_live_app`, `test_valid_signed_sms_live_ecu`, `test_sms_cannot_replay_cloud_command_id`.
  - **Verify:** `.\.venv\Scripts\python.exe -m pytest tests/ -v; .\.venv\Scripts\python.exe -m unittest discover -s tcu-gateway/tests -v`
  - **Commit:** `feat(sms): integrate SMSEmulator and SMSAdapter into Flask and shared Store`

- **Step 9 — Unified `config.py` & `run_server.py`** *(Owner: M6 / All)*
  - **Files:** Create `config.py` (`TestbedConfig`); edit `run_server.py` & `cloud_api/app.py`.
  - **Tests first:** `tests/test_mode_switch.py::test_vulnerable_config_disables_all_defences`, `test_secured_config_enables_all_defences`.
  - **Verify:** `.\.venv\Scripts\python.exe -m pytest tests/ -v`
  - **Commit:** `feat(config): add TestbedConfig and unified mode switching`

- **Step 10 — Member 1 Suite Runner (`run_member1_suite.py`)** *(Owner: M1)*
  - **Files:** Create `run_member1_suite.py` (`1.1`–`1.5`, fresh state per row, writes `results/member1.csv` verifying `expected_layer="TokenAuth"`).
  - **Tests first:** `tests/test_member_suites_schema.py::test_member1_suite_pass_and_layer_mismatch_fails`.
  - **Verify:** `.\.venv\Scripts\python.exe run_member1_suite.py; .\.venv\Scripts\python.exe -m pytest tests/ -v`
  - **Commit:** `test(m1): add run_member1_suite.py with fresh per-row state and layer checks`

- **Step 11 — Member 2 Suite Runner (`run_member2_suite.py`)** *(Owner: M2)*
  - **Files:** Create `run_member2_suite.py` (`2.1`–`2.6`, fresh state per row, writes `results/member2.csv` verifying `"Ownership"` / `"Rate Limiter"`).
  - **Tests first:** `tests/test_member_suites_schema.py::test_member2_suite_pass_and_layer_mismatch_fails`.
  - **Verify:** `.\.venv\Scripts\python.exe run_member2_suite.py; .\.venv\Scripts\python.exe -m pytest tests/ -v`
  - **Commit:** `test(m2): add run_member2_suite.py with IDOR and rate-limit layer checks`

- **Step 12 — Member 3 Suite Runner (`run_member3_suite.py`)** *(Owner: M3)*
  - **Files:** Create `run_member3_suite.py` (`3.1`–`3.5`, fresh state per row, uses `CommandTap` + real ECU `execution_count`, writes `results/member3.csv` verifying `"TCU Replay Store"` / `"TCU Validator"`).
  - **Tests first:** `tests/test_member_suites_schema.py::test_member3_suite_pass_and_layer_mismatch_fails`.
  - **Verify:** `.\.venv\Scripts\python.exe run_member3_suite.py; .\.venv\Scripts\python.exe -m pytest tests/ -v`
  - **Commit:** `test(m3): add run_member3_suite.py backed by real M5 ECU execution counts`

- **Step 13 — Member 4 Suite Runner (`run_member4_suite.py`)** *(Owner: M4)*
  - **Files:** Create `run_member4_suite.py` (`4.1`–`4.4`, fresh state per row, writes `results/member4.csv` distinguishing `"SMS Parser"` (`4.2`) vs `"TCU Validator"` (`4.3`)).
  - **Tests first:** `tests/test_member_suites_schema.py::test_member4_suite_pass_and_layer_mismatch_fails`.
  - **Verify:** `.\.venv\Scripts\python.exe run_member4_suite.py; .\.venv\Scripts\python.exe -m pytest tests/ -v`
  - **Commit:** `test(m4): add run_member4_suite.py with split SMS/TCU layer checks`

- **Step 14 — Member 6 Missing Tests & Suite Runner (`run_member6_suite.py`)** *(Owner: M6)*
  - **Files:** Create `tests/test_member6_telemetry.py`, `tests/test_member6_api.py`, `run_member6_suite.py` (`6.1`–`6.4`, fresh state per row, writes `results/member6.csv` & `results/member6_events.jsonl` verifying `"Telemetry Validator"`).
  - **Tests first:** `tests/test_member6_telemetry.py`, `tests/test_member6_api.py`, `tests/test_member_suites_schema.py::test_member6_suite_pass_and_layer_mismatch_fails`.
  - **Verify:** `.\.venv\Scripts\python.exe run_member6_suite.py; .\.venv\Scripts\python.exe -m pytest tests/ -v`
  - **Commit:** `test(m6): add Member 6 unit/API tests and run_member6_suite.py`

- **Step 15 — Cross-Member E2E Integration & 7 Single-Layer Mutation Tests** *(Owner: All)*
  - **Files:** Create `tests/test_e2e_integration.py` (normal + 7 attacks + standalone `E2E-L1` + all **7** single-layer mutation tests listed in Section 8).
  - **Verify:** `.\.venv\Scripts\python.exe -m pytest tests/ -v`
  - **Commit:** `test(integration): add cross-member E2E tests and 7 single-layer mutation tests`

- **Step 16 — `run_all.py`, Aggregator Unit Tests, Evidence Capture, & Regression** *(Owners: M6 / All)*
  - **Files:** Create `run_all.py`, `tests/test_results_table.py`; edit `README.md`; regenerate `results/member1..6.csv`, `results/consolidated.csv`, `results/pytest_full.txt`.
  - **Rule:** **`run_all.py` must NOT be called from any `pytest` test.** `tests/test_results_table.py` unit-tests `monitoring.results_table.collect_results` and `write_consolidated` directly on synthetic temp CSVs.
  - **Verify:** `.\.venv\Scripts\python.exe run_all.py; .\.venv\Scripts\python.exe -m pytest tests/ -v | Out-File -FilePath results\pytest_full.txt -Encoding utf8; .\.venv\Scripts\python.exe -m unittest discover -s tcu-gateway/tests -v`
  - **Commit:** `feat(suite): add run_all.py, aggregator tests, consolidated evidence, and README`

- **Step 17 — Standalone Attack Scripts & Documentation Alignment (`Requires D-INT-9 Approval`)** *(Owners: All)*
  - **Files:** Create `attacks/expired_token.py` (M1: expired and revoked), `attacks/idor.py` and `attacks/api_abuse.py` (M2), `attacks/replay.py` (M3), `attacks/sms_spoof.py` (M4), `attacks/telemetry_tamper.py` (M6), `attacks/can_injection.py` (M5 wrapping existing scenarios), and `tests/test_attack_scripts.py`; edit `docs/final_project_definition.md` (Repository Layout, commands, demo script, results table template), `docs/member_tasks.md` (per-member file lists matching real repo without renaming folders), and `docs/member5_design_and_decisions.md` (`veh01` update).
  - **Behaviour:** Each attack script is a thin CLI wrapper (`--mode vulnerable|secured|both`, default `both`) that imports and calls the owner's `run_attack()` function without re-implementing the attack. It prints the input, observed result, stopping layer, door state and execution count, and a clear before-and-after line, exiting `0` only if `observed_layer == expected_layer` in both modes (nonzero otherwise).
  - **Tests first:** `tests/test_attack_scripts.py` (per script: run in both modes on fresh state and assert exit code, output, stopping layer; assert each script's result matches the matching row in `results/memberN.csv`; plus a mutation test where a disabled defence makes the script exit nonzero).
  - **Verify:** `.\.venv\Scripts\python.exe -m pytest tests/test_attack_scripts.py -v; .\.venv\Scripts\python.exe -m pytest tests/ -v; .\.venv\Scripts\python.exe -m unittest discover -s tcu-gateway/tests -v`
  - **Commit:** `feat(attacks): add per-attack runner scripts and align docs`

---

## 8. Integration Test Suite

### End-to-End Test Matrix

| Test ID | Attack / Flow | Mode | Input | Starting State | Expected Result (Observable) | `expected_layer` | File |
|---|---|---|---|---|---|---|---|
| **E2E-1.1/1.2** | Normal login & unlock | Secured | Valid `alaina` login + `POST /vehicle/veh01/command {unlock}` | Fresh app; `veh01` `locked`, `count=0`, `speed=0` | `200`, `ecu.state=="unlocked"`, `count==1`, telemetry `seq==2` `"unlocked"` | `N/A (Allowed)` | `tests/test_e2e_integration.py` |
| **E2E-1.3** | Expired token | Vuln / Sec | Unlock past TTL (`SimClock.advance(ttl+1)`) | Fresh app; logged in; `locked`, `count=0` | Vuln: `200`, `unlocked`, `count=1`. Sec: `401` (`token_expired`), `locked`, `count=0` | `"TokenAuth"` | `tests/test_sessions.py`, `run_member1_suite.py` |
| **E2E-1.4** | Revoked token | Vuln / Sec | `POST /logout`, reuse same token | Fresh app; logged in; `locked`, `count=0` | Vuln: `200`, `unlocked`, `count=1`. Sec: `401` (`token_revoked`), `locked`, `count=0` | `"TokenAuth"` | `tests/test_sessions.py`, `run_member1_suite.py` |
| **E2E-2.2/2.4** | IDOR read & unlock | Vuln / Sec | `alaina` calls `GET /vehicle/veh02/status` & `POST /vehicle/veh02/command` | Fresh app; `alaina` logged in; `veh02` `locked`, `count=0` | Vuln: `200`, reads/unlocks `veh02` (`count=1`). Sec: `403` (`not_owner`), `veh02` `locked`, `count=0` | `"Ownership"` | `tests/test_cloud_authorization.py`, `run_member2_suite.py` |
| **E2E-2.5** | API abuse burst | Vuln / Sec | 50 rapid `/vehicle/veh01/status` requests from `alaina` (`/login` excluded) | Fresh app; `10/min` limit | Vuln: `50x 200`. Sec: `10x 200`, `40x 429` (`rate_limited`) | `"Rate Limiter"` | `tests/test_cloud_authorization.py`, `run_member2_suite.py` |
| **E2E-3.2** | Cloud replay | Vuln / Sec | Capture `C1` at `CommandTap`, replay identical `C1` at `CommandTap` | Fresh app; `veh01` `locked`, `count=0` | Vuln: `count==2`. Sec: 2nd rejected (`duplicate_command`), `count==1` | `"TCU Replay Store"` | `tests/test_command_tap_and_trace.py`, `run_member3_suite.py` |
| **E2E-4.2** | SMS spoof (unstructured) | Vuln / Sec | Spoofed owner number `"UNLOCK veh01"` | Fresh app; `veh01` `locked`, `count=0` | Vuln: unlocks (`count=1`). Sec: rejected (`invalid_json` at SMS parse), `locked`, `count=0` | `"SMS Parser"` | `tests/test_sms_integration.py`, `run_member4_suite.py` |
| **E2E-4.3** | SMS spoof (wrong key / HMAC) | Vuln / Sec | Signed JSON w/ attacker key `b'X'*32` | Fresh app; `veh01` `locked`, `count=0` | Vuln: unlocks (`count=1`). Sec: rejected (`bad_hmac`), `locked`, `count=0` | `"TCU Validator"` | `tests/test_sms_integration.py`, `run_member4_suite.py` |
| **E2E-5.1/5.2** | CAN injection | Vuln / Sec | `RogueNode` on `diagnostic` injects `0x2A0` unlock (speed `0`/`60`) | Fresh net; `veh01` `locked`, `count=0` | Vuln: unlocks (`count=1`). Sec: `no_route`, `0` `0x2A0` on `body`, `locked`, `count=0` | `"Gateway DROP"` | `run_member5_suite.py`, `tests/test_injection.py` |
| **E2E-5.4** | Moving interlock | Vuln / Sec | Legitimate `tcu_send(0x2A0, unlock)` at speed `60` | Fresh net; `veh01` `locked`, `speed=60`, `count=0` | Vuln: unlocks (`count=1`). Sec: gateway forwards, ECU `speed_nonzero`, `locked`, `count=0` | `"Interlock reject"` | `run_member5_suite.py`, `tests/test_e2e_integration.py` |
| **E2E-6.2/6.3** | Telemetry tamper & replay | Vuln / Sec | `alter_next(door="unlocked")` (`6.2`); `replay_next(seq=1)` (`6.3`) | Fresh app; `veh01` `locked` | Vuln: cloud shows `"unlocked"` while `ecu=="locked"`. Sec: `bad_hmac`/`stale_sequence`, retains `"locked"` | `"Telemetry Validator"` | `run_member6_suite.py`, `tests/test_member6_telemetry.py` |
| **E2E-L1** | Rate-limit isolation & post-window legitimate | Secured | Own fresh state: `alaina` triggers `429` burst -> `chris` unlocks `veh02` -> `SimClock.advance(61.0)` -> `alaina` unlocks `veh01` | Fresh app + `SimClock` (no test-order dep) | `chris` `veh02` `200` (`count=1`, `veh01` untouched), then `alaina` `veh01` `200` (`count=1`) | `N/A (Allowed)` | `tests/test_e2e_integration.py` |

### Seven Single-Layer Mutation Tests (`tests/test_e2e_integration.py`)

Each test isolates **one layer** without globally patching shared stdlib functions and asserts the suite row marks `FAIL`:

1. **`test_mutation_token_check_disabled_fails`:** `SessionStore.secure = False` only -> expired/revoked token (`1.3`/`1.4`) unlocks door -> M1 row `FAIL`.
2. **`test_mutation_ownership_check_disabled_fails`:** Bypass `owned()` only -> `alaina` unlocks `veh02` (`2.4`, `200`, `count=1`) -> M2 row `FAIL`.
3. **`test_mutation_rate_limiter_disabled_fails`:** Bypass `RateLimiter.allow()` only -> 50 rapid `/vehicle/veh01/status` requests (`2.5`) all return `200` (`0x 429`) -> M2 row `FAIL`.
4. **`test_mutation_tcu_replay_disabled_fails`:** Keep `Gateway.secure = True` (HMAC + freshness stay ON) and patch **only `gw.store.reserve`** to return sequential integers (`1, 2, ...` instead of `None` on duplicate, keeping `frame['counter']` valid) -> replaying `C1` (`3.2`) unlocks ECU twice (`count=2`) -> M3 row `FAIL`.
5. **`test_mutation_tcu_hmac_disabled_fails`:** Keep `Gateway.secure = True` (freshness, `source == ingress`, and `Store.reserve` stay ON; `cloud_api/app.py:68` and `telemetry_validator.py:146` `hmac.compare_digest` calls stay untouched!) and patch **only `gw._verify_hmac = lambda _m, _k: True`** (`D-INT-8`) -> signed SMS with attacker key (`4.3`) unlocks ECU (`count=1`) -> M4 `4.3` row (`expected_layer="TCU Validator"`) `FAIL`.
6. **`test_mutation_gateway_broken_fails`:** Routing policy forwards `diagnostic -> body` `0x2A0` on `5.2` (ECU interlock still holds at speed `60`) -> M5 row `FAIL` (`observed_layer="Interlock reject"` != `"Gateway DROP"`). *(M5's `test_suite_row_fails_when_interlock_broken_on_tcu_moving` in `tests/test_suite_runner.py` also guards `5.4`.)*
7. **`test_mutation_telemetry_check_disabled_fails`:** `TelemetryValidator.secure = False` only -> tampered telemetry (`6.2`) updates cloud view to `"unlocked"` -> M6 row `FAIL`.

---

## 9. Consolidated Results Table and Evidence

- **Schema (`monitoring/results_table.py:8`):** `test_id,attack,owner,mode,input,observed_outcome,pass_fail`.
- **Generation:** `run_all.py` runs `run_member1_suite.py` .. `run_member6_suite.py` with fresh per-row state, aggregates `results/member1..6.csv` via `monitoring.results_table.write_consolidated("results")` into `results/consolidated.csv`, and serves it on `/monitor/results`.
- **Report Deliverables:** Automated (`results/consolidated.csv`, `results/member1..6.csv`, `results/pytest_full.txt`, `results/tcu_gateway_rerun.txt`, `results/member6_events.jsonl`) and manual (`docs/architecture.png`, `docs/screenshots/ui_*.png`, `docs/screenshots/monitor_*.png`).

---

## 10. Team Coordination

| Member | Owns / Modifies | Must Not Touch | Provides & Stage |
|---|---|---|---|
| **M1** | `cloud_api/static/index.html`, `cloud_api/sessions.py`, `run_member1_suite.py`, `tests/test_sessions.py`, `tests/test_cloud_ui.py`, `testing/lab_fixtures.py` | `vehicle_net/`, `shared/`, `tcu_gateway` crypto, `telemetry_validator.py` | Multi-vehicle UI, `results/member1.csv`, UI screenshots (Stage 2–5). |
| **M2** | `cloud_api/rate_limiter.py`, ownership & `/vehicles` routes in `cloud_api/app.py`, `tests/test_cloud_authorization.py`, `run_member2_suite.py`, `api/DEPRECATED.md` | `vehicle_net/`, `shared/can_frame.py`, `tcu_gateway/protocol.py` | Per-user `10/min` limiter (`/login` excluded), new IDOR/abuse tests, `results/member2.csv` (Stage 2–5). |
| **M3** | `tcu-gateway/tcu_gateway/gateway.py` (Step 1 `Store.__init__` fix, Step 4 7-field events, `test_id`, `_verify_hmac` seam), `tcu-gateway/docs/INTEGRATION.md`, `run_member3_suite.py` | `vehicle_net/routing_policy.json`, `vehicle_net/door_ecu.py`, `shared/can_frame.py` | Fixed SQLite `Store`, real `Gateway` integration, `results/member3.csv` (Stage 2–5). |
| **M4** | `tcu-gateway/tcu_gateway/sms.py`, `/sms/send` route in `cloud_api/app.py`, `tests/test_sms_integration.py`, `run_member4_suite.py` | `vehicle_net/`, M3 validation rules (reuse via `Gateway`) | Live SMS path into shared `Gateway` + `VehicleNetwork`, `results/member4.csv` (Stage 2–5). |
| **M5** | `shared/`, `vehicle_net/`, `testing/scenarios.py` (`V001`->`veh01`/`veh02`), `tests/test_*.py`, `run_member5_suite.py` | `cloud_api/sessions.py`, `tcu_gateway/protocol.py`, `telemetry_validator.py` | Stable CAN bus/ECU, `results/member5.csv` (Stage 5 alignment only). |
| **M6** | `monitoring/*`, `tests/test_member6_*.py`, `tests/test_results_table.py`, `run_member6_suite.py`, `config.py`, `run_all.py` | `shared/can_frame.py` IDs/bytes, `vehicle_net/routing_policy.json`, `tcu_gateway` crypto | Sole `VehicleTelemetryBridge` handoff, missing M6 tests, `consolidated.csv`, monitor screenshots (Stage 4–5). |

**Branch & Merge Gate:** Single `integration` branch; owner review on shared files (`cloud_api/app.py`, `monitoring/vehicle_bridge.py`); merges require `0` errors across `pytest tests/ -v` and `unittest discover -s tcu-gateway/tests -v`.

---

## 11. Risks, Assumptions, and Open Items

- **Risks:** Windows SQLite locks (Step 1 `closing()` fix), downstream layer masking broken upstream defences (`expected_layer` + 7 single-layer mutation tests), global `hmac.compare_digest` patch colliding with login/telemetry (prevented by `D-INT-8`), wall-clock staleness flakiness (`SimClock` in suites + current-speed rebroadcast in live UI), dual-API confusion (`api/DEPRECATED.md`).
- **Assumptions (`[Assumed]`):** (1) Team standardizes on `Python 3.14.8` (`3.10+` compatible) + `Flask==3.1.3`; (2) Phone app runs in local browser at `http://127.0.0.1:5001/`; (3) No real carrier, CAN hardware, or OS TLS certs; (4) `battery=85` is a labelled simulated value; (5) Course deadlines set after checking course schedule.
- **Open Decisions:** Confirm `D-INT-1` through `D-INT-8` (`pending` until listed approvers sign off). Keep M6 vs. M3 HMAC roles intact with M6 highlighting sequence/staleness/state retention per plan recommendation.

---

## 12. Definition of Done

Mapped 1-to-1 to `local_instructions/Connected_Vehicle_Group_Project_Plan.md`:

- [ ] Normal command path (`login` -> `cloud` -> `tcu` -> `gateway 0x2A0` -> `ECU` unlock/lock) updates ECU state and increments per-vehicle `execution_count` by `1`.
- [ ] Normal telemetry path (`ECU 0x2A1` -> `gateway` -> `VehicleTelemetryBridge` -> `TelemetryValidator`) updates `/vehicle/<vid>/status` and `/monitor/status`.
- [ ] Live SMS path routes through `SMSAdapter` -> shared `tcu_gateway.Gateway` -> `VehicleNetwork.tcu_send`.
- [ ] Two isolated accounts (`alaina`/`veh01`, `chris`/`veh02`) verified with distinct keys, networks, replay stores, rate-limit buckets, and telemetry.
- [ ] Attack 1 (`1.3`, `1.4` Expired/Revoked Token): vulnerable executes (`200`), secured rejected at `"TokenAuth"` (`401`, count `0`).
- [ ] Attack 2 (`2.2`, `2.4` IDOR): vulnerable accesses `veh02`, secured rejected at `"Ownership"` (`403`, `veh02` count `0`).
- [ ] Attack 3 (`3.2` Cloud Replay via `CommandTap`): vulnerable executes twice (`count==2`), secured rejected at `"TCU Replay Store"` (`duplicate_command`, `count==1`).
- [ ] Attack 4a (`4.2` SMS Spoof — Unstructured): vulnerable executes (`count==1`), secured rejected at `"SMS Parser"` (`invalid_json`, `locked`, `count==0`).
- [ ] Attack 4b (`4.3` SMS Spoof — Forged Key/Source): vulnerable executes (`count==1`), secured rejected at `"TCU Validator"` (`bad_hmac`, `locked`, `count==0`).
- [ ] Attack 5 (`5.1`, `5.2`, `5.4` CAN Injection & Interlock): diagnostic `0x2A0` stopped by `"Gateway DROP"` (`0` frames on `body`); moving TCU unlock stopped by `"Interlock reject"` (`speed_nonzero`); parked TCU unlock succeeds (`count==1`).
- [ ] Attack 6 (`6.2`, `6.3` Telemetry Tamper/Replay): vulnerable corrupts cloud view; secured rejected by `"Telemetry Validator"`, retaining last verified state.
- [ ] Supporting Test (`2.5` API Abuse): vulnerable returns `50x 200`; secured stopped by `"Rate Limiter"` (`10x 200`, `40x 429`; `/login` excluded).
- [ ] Legitimate requests succeed in secured mode under isolated `E2E-L1` state (including `chris`/`veh02` during `alaina` throttle and `alaina`/`veh01` after `61s` advance).
- [ ] All **7** single-layer mutation tests fail their corresponding suite rows as expected.
- [ ] Deliverables complete & tracked: `run_all.py`, `run_server.py`, unified `README.md`, `docs/architecture.png`, `results/member1..6.csv`, `results/consolidated.csv`, `results/pytest_full.txt`, `results/tcu_gateway_rerun.txt`, manual UI & monitor screenshots, and report.
