# End-to-End Integration Plan — Connected Vehicle Cybersecurity Testbed

**Scope:** audited base `6f9d0b2` (`main`); plan committed as `d7b79af` (correction pass applied).  
**Document Path:** `docs/integration_plan.md`  
**Important Policy:** Per `local_instructions/Connected_Vehicle_Group_Project_Plan.md`, every result is framed as an observed test outcome under defined testbed conditions, never as a universal security guarantee. Member 5's finalized design decisions (segments `telematics`/`diagnostic`/`body`, frame IDs `0x2A0`/`0x2A1`/`0x1F0`, routing allowlist, default deny, `VehicleNetwork.tcu_send`, and the `SecurityMode` conditional sites in `docs/member5_design_and_decisions.md`) are preserved unchanged.

---

## 1. Current State Report (Observed)

### Baseline Environments Executed
1. **Default system Python (`Python 3.14.8`, without `flask` installed):** `pytest tests/ -v` failed collecting `tests/test_sessions.py` (`ModuleNotFoundError: No module named 'flask'`; `results/integration_baseline_pytest.txt`). Running with `--ignore=tests/test_sessions.py` passed 114 tests (`results/integration_baseline_pytest_no_flask.txt`).
2. **Pinned Project Virtual Environment (`.venv` created with `Python 3.14.8` + `pip install -r requirements.txt` installing `flask-3.1.3`, `pytest-9.2.0`; `results/integration_baseline2_pip_install.txt`):**
   - `.\.venv\Scripts\python.exe -m pytest tests/ -v`: `118 passed, 4 subtests passed in 0.40s` (`results/integration_baseline2_pytest.txt`).
   - `.\.venv\Scripts\python.exe -m unittest tests.test_sessions -v`: `Ran 4 tests in 0.072s` / `OK` (`results/integration_baseline2_sessions.txt`).
   - `.\.venv\Scripts\python.exe run_server.py --mode secured`: Starts on `http://127.0.0.1:5001`. HTTP probe observes `GET /` `200`, `POST /login` `200`, `GET /vehicles` `404` (route absent), `GET /vehicle/veh01/status` `200` (`locked`, seq `1`), `POST /vehicle/veh01/command` `unlock` `200`, and `GET /vehicle/veh01/status` `200` (`unlocked`, seq `2`) (`results/integration_baseline2_run_server.txt`).
   - In-process Flask E2E probe (`create_app(secure=True)`): Confirms real Member 5 ECU transitions to `ECU_STATE: unlocked`, `ECU_EXECUTION_COUNT: 1`, `GATEWAY_STATS: {('body', 496, 'local'): 1, ('body', 673, 'forwarded'): 1, ('telematics', 672, 'forwarded'): 1}`, **but** `GATEWAY_CLASS: cloud_api.gateway_stub.Gateway` — meaning without `PYTHONPATH=tcu-gateway`, Flask silently uses the temporary stub instead of Member 3's gateway (`results/integration_baseline2_flask_e2e.txt`).

### Per-Member Status Table

| Member | Assignment Summary (Plan) | Exists in Merged Code (`integration`) | What Runs | What Fails / Missing | Evidence File |
|---|---|---|---|---|---|
| **M1 — Driver App & Sessions** | Phone-style UI, login/logout, status & lock/unlock controls, expired/revoked token tests | `cloud_api/static/index.html`, `cloud_api/sessions.py` (`SessionStore`), `cloud_api/app.py`, `run_server.py`, `tests/test_sessions.py` | `[Observed]` In `.venv` (`Python 3.14.8`), `tests.test_sessions` passes (`4 tests`, `OK`), `run_server.py --mode secured` serves `/` (`200`) and enforces login/logout/expiry. | `[Observed]` Fails outside `.venv` if `flask` is not installed (`results/integration_baseline_pytest.txt`). `[Read from code]` `cloud_api/static/index.html:38` hardcodes `const VEHICLE = 'veh01'` so `chris` (`veh02`) cannot control `veh02`. `GET /vehicles` returns `404` (`results/integration_baseline2_run_server.txt`). No `run_member1_suite.py` or `results/member1.csv`. | `results/integration_baseline2_sessions.txt`, `results/integration_baseline2_run_server.txt`, `results/integration_baseline2_flask_e2e.txt` |
| **M2 — Cloud API & Authorization** | `/login`, `/status`, `/command`, 2 users & 2 vehicles, IDOR attack & ownership checks, bounded rate limiter & API-abuse test | **Two disconnected APIs:**<br>1. `api/` (Node.js/Express: `server.js`, `routes/*.js`, `middleware/*.js`, `data/*.js`, 758 tracked `node_modules` files)<br>2. `cloud_api/app.py` (Python/Flask with M1 sessions + M6 hooks + ownership check) | `[Observed]` Starting `api/server.js` with manual `JWT_SECRET` serves `/api/login` (`user1`/`password1`), returns `403` on IDOR `GET /api/vehicles/102/status`, and returns `200 {"success":true,"message":"Command forwarded"}` on `POST /api/vehicles/101/command`. | `[Observed]` `npm --prefix api test` exits `1` (`"Error: no test specified"`); **zero Node tests exist**, so M2 authorization tests must be written new. `node api/server.js` crashes out-of-the-box (`JWT_SECRET is not defined`). `POST /api/vehicles/101/command` stops at `// TCU NEEDED` leaving `doorLocked: true`. `api/` has no vulnerable mode, no `/logout`, incompatible IDs (`101`/`102`, `user1`/`user2`), and `30/min` IP rate limit (`10/min` per user required). `cloud_api/app.py` has **no** rate limiter and **no** IDOR/API-abuse test files or `results/member2.csv`. | `results/integration_baseline_member2_npm_test.txt`, `results/integration_baseline_member2_server_crash.txt`, `results/integration_baseline_member2_e2e.txt` |
| **M3 — TCU Gateway & Replay** | Cloud/SMS validation (HMAC, timestamp, atomic replay ID store), build plain CAN frame, call `VehicleNetwork.tcu_send`, evidence via M5 execution count | `tcu-gateway/tcu_gateway/` (`protocol.py`, `gateway.py`, `demo.py`), `tcu-gateway/tests/test_gateway.py`, `tcu-gateway/evidence/*`; obsolete `cloud_api/gateway_stub.py` still active by default | `[Observed]` With `PYTHONPATH=".;tcu-gateway"`, `tcu_gateway.Gateway` routes via M6's `VehicleTelemetryBridge` to M5's `VehicleNetwork` (`AFTER_ECU_STATE: {'veh01': 'unlocked'} EXEC_COUNT: 1`). `test_sms.py` passes (16 tests). | `[Observed]` `unittest discover -s tcu-gateway/tests -v` reports `FAILED (errors=29)` on Windows (`PermissionError: [WinError 32]` in `Store.__init__` leaving SQLite open). `tcu_gateway.demo.run` crashes identically on Windows. Without `PYTHONPATH`, `cloud_api/app.py` silently uses `gateway_stub.Gateway` (`reason: None`, `results/integration_baseline2_flask_e2e.txt`). `[Read from code]` `cloud_api/app.py:40` hardcodes `Gateway(..., secure=True)`, breaking vulnerable-mode replay. No `run_member3_suite.py` or `results/member3.csv`. | `results/integration_baseline_member3_4_tests.txt`, `results/integration_baseline_member3_demo.txt`, `results/integration_baseline_tcu_bridge_probe.txt`, `results/integration_baseline2_flask_e2e.txt` |
| **M4 — SMS Entry & Spoofing** | Local SMS emulator + parser forwarding into M3 common validator, forged-sender attack in both modes | `tcu-gateway/tcu_gateway/sms.py` (`SMS`, `SMSAdapter`, `SMSEmulator`, `make_sms_text`), `sms_demo.py`, `tcu-gateway/tests/test_sms.py` | `[Observed]` All 16 tests in `tcu-gateway/tests/test_sms.py` pass (`results/integration_baseline_member3_4_tests.txt`) and `tcu_gateway.sms_demo.run` passes (`results/integration_baseline_member4_sms_demo.txt`). | `[Read from code]` Isolated from `cloud_api/`, `monitoring/`, and `vehicle_net/` (only hits `SimulatedECU` stub). No live `/sms/send` path into shared `VehicleNetwork`. `SMSAdapter._done` emits partial event dict missing `test_id`, `vehicle_id`, `action`. No `run_member4_suite.py` or `results/member4.csv`. | `results/integration_baseline_member3_4_tests.txt`, `results/integration_baseline_member4_sms_demo.txt` |
| **M5 — CAN Segmentation & ECU** | 3-segment CAN bus, `CentralGateway` default deny (`0x2A0`, `0x2A1`, `local_ids: 0x1F0`), `DoorLockECU` speed interlock + `execution_count`, `RogueNode`, suite runner | `shared/`, `vehicle_net/`, `attacks/rogue_node.py`, `testing/`, `tests/test_*.py` (9 M5 test files), `run_member5_suite.py` | `[Observed]` Inside `.venv`, all 114 M5 tests pass inside `pytest tests/ -v` (`118 passed`). `python run_member5_suite.py` outputs `ALL PASSED` (8 rows to `results/member5.csv`). | `[Read from code]` Uses vehicle ID `"V001"` in scenarios/tests instead of `"veh01"`/`"veh02"`. Live `VehicleTelemetryBridge` hardcodes `speed=0` before `tcu_send` (`vehicle_bridge.py:73`), preventing live moving-interlock (`5.4`) demos. | `results/integration_baseline2_pytest.txt`, `results/integration_baseline_member5_suite.txt` |
| **M6 — Telemetry & Monitoring** | Status return path, HMAC + sequence telemetry validator, tamper adapter, shared `EventJournal` dashboard, consolidated results table | `monitoring/` (`telemetry_validator.py`, `telemetry_adapter.py`, `vehicle_bridge.py`, `dashboard.py`, `results_table.py`, `static/dashboard.html`), edits to `cloud_api/app.py` | `[Observed]` `python -m monitoring.results_table` writes `results\consolidated.csv (8 observed rows)`. Probe confirms `VehicleTelemetryBridge` bridges `tcu_gateway.Gateway` -> `VehicleNetwork.tcu_send` -> `0x2A1` -> `TelemetryValidator` (`seq 1 -> 2`). Live server serves `/vehicle/veh01/status` (`results/integration_baseline2_run_server.txt`). | `[Read from code]` `run_member6_suite.py`, `tests/test_member6_*.py`, and `results/member6.csv` are **missing** (`MEMBER6_TEAM_HANDOFF.md:48-54`). `battery=85` is hardcoded simulated. Uses real `time.time()` via `_LiveClock`. Only M5 rows exist in `consolidated.csv`. | `results/integration_baseline_member6_results_table.txt`, `results/integration_baseline_tcu_bridge_probe.txt`, `results/integration_baseline2_flask_e2e.txt` |

### Repository-Level Problems & Secrets Check

1. **Dual Conflicting Cloud APIs & Mixed Languages `[Read from code]`:** `api/` (Node.js/Express, port `3000`, JWT, `user1`/`user2`, `101`/`102`) vs `cloud_api/` (Python/Flask, port `5001`, `SessionStore`, `alaina`/`chris`, `veh01`/`veh02`). Zero Node tests exist (`api/package.json`).
2. **Tracked `node_modules` `[Observed]`:** `git ls-files api/node_modules` tracks **758** files directly in Git.
3. **Environment & Packaging `[Observed]`:** `flask` was absent in default Python 3.14.8 until `.venv` (`Python 3.14.8` + `pip install -r requirements.txt`) was created (`P1` environment issue). Separately, `tcu-gateway/tcu_gateway/` has no `pyproject.toml`/`setup.py`, forcing `PYTHONPATH` or triggering `cloud_api/gateway_stub.py`.
4. **Windows SQLite Connection Leak `[Observed & Read from code]`:** `tcu-gateway/tcu_gateway/gateway.py:22-58` shows `Store.reserve` (lines 38–55) properly closes `db` in `finally: db.close()`, whereas **only `Store.__init__` (line 25)** uses `with self.connect() as db:`, leaving the SQLite file handle open on Windows (`PermissionError: [WinError 32]` in `results/integration_baseline_member3_4_tests.txt`).
5. **Secrets & Credentials Scan (`[Observed]`):**
   - Command: `git grep -n -E "[0-9a-f]{32,}" -- . ':!api/node_modules' ':!results' ':!docs'` (`results/integration_baseline2_secret_grep_hex.txt`):
     ```text
     tcu-gateway/evidence/sms_events.jsonl:1:{"time": 1000, "component": "tcu", "outcome": "accepted", "reason": "forwarded", "vehicle_id": "veh01", "command_id": "434501712dab4cbbb3b6702d0b8099ce", "action": "unlock", "source": "sms", "mode": "vulnerable", "test_id": "sms_spoofing"}
     tcu-gateway/evidence/sms_events.jsonl:3:{"time": 1000, "component": "tcu", "outcome": "accepted", "reason": "forwarded", "vehicle_id": "veh01", "command_id": "e2f9727af87c4a29bd82acf57331d210", "action": "unlock", "source": "sms", "mode": "vulnerable", "test_id": "sms_spoofing"}
     ```
     *(No hardcoded 256-bit HMAC keys or hex secrets exist; those 32-hex strings are generated `command_id` UUIDs.)*
   - Command: `git grep -n -E "alaina-pass|chris-pass|password[12]" -- . ':!api/node_modules'` (`results/integration_baseline2_secret_grep_pw.txt`):
     ```text
     README_MEMBER6.md:83:   - Demo monitor login: **alaina / alaina-pass** (the monitored `alaina` account
     api/data/user.js:5:        password: "password1"
     api/data/user.js:10:        password: "password2"
     cloud_api/app.py:20:USERS = {'alaina': 'alaina-pass', 'chris': 'chris-pass'}  # test fixtures only
     docs/integration_plan.md:...
     tests/test_sessions.py:18:        r = self.c.post('/login', json=dict(username='alaina', password='alaina-pass'))
     ```
   - **Hardcoded vs. Runtime-Generated:** Only lab demo usernames/passwords (`alaina`/`alaina-pass`, `chris`/`chris-pass`, and legacy `user1`/`password1`, `user2`/`password2`) and unit-test public byte fixtures (`tests/test_gateway.py`, `tests/test_sms.py`) are hardcoded in source. All live HMAC keys (`cloud`, `sms`, `telemetry`) are generated fresh at runtime via `secrets.token_bytes(32)` in `cloud_api/app.py:26,29` and never committed; `api/` reads `JWT_SECRET` from environment variables.

---

## 2. Integration Map

### Current Merged Architecture vs. Target End-to-End Architecture

```mermaid
flowchart LR
    subgraph CurrentMerged["Current Merged State"]
        UI1["Phone UI (index.html, veh01 hardcoded)"] --> Flask["cloud_api/app.py:5001 (GET /vehicles -> 404)"]
        Flask -->|"No PYTHONPATH: silent fallback"| Stub["cloud_api/gateway_stub.py (reason=None)"]
        Flask -->|"PYTHONPATH only, secure=True hardcoded"| M3GW["tcu_gateway.Gateway (0x101 dict)"]
        M3GW --> Bridge["M6 VehicleTelemetryBridge (speed=0 hardcoded)"]
        Bridge --> M5Net["VehicleNetwork.tcu_send (0x2A0/0x2A1/0x1F0)"]
        Express["api/server.js:3000 (Node M2, 0 tests)"] -->|"// TCU NEEDED stub"| DeadEnd["Static vehicles.js"]
        SMS["tcu_gateway/sms.py (M4)"] --> SimECU["SimulatedECU stub"]
    end

    subgraph TargetIntegrated["Target Integrated System (Single Config & Process)"]
        UI2["Phone UI (/) Multi-vehicle"] --> API2["Unified Cloud API (cloud_api/app.py) + Ownership + RateLimit + /sms/send"]
        API2 -->|"CommandTap (between handler & Gateway)"| TCU2["Real tcu_gateway.Gateway (mode-aware, shared SQLite Store)"]
        SMS2["SMSEmulator -> SMSAdapter"] -->|"Wire JSON / Legacy SMS"| TCU2
        TCU2 -->|"Bridge sink (M6 owns handoff)"| Bridge2["VehicleTelemetryBridge -> VehicleNetwork.tcu_send(CanFrame 0x2A0)"]
        Bridge2 -->|"0x2A1 status"| TV2["TelemetryPublisher -> TelemetryTestAdapter -> TelemetryValidator"]
        API2 & TCU2 & SMS2 & Bridge2 & TV2 -->|"7-field SecurityEvent w/ test_id"| EJ2["EventJournal -> /monitor/events"]
        M1_6["run_member1..6_suite.py"] -->|"results/member*.csv"| RT2["monitoring.results_table -> results/consolidated.csv"]
    end
```

### Component-by-Component Connection Audit

| Connection | Caller -> Callee | Exact Endpoint / Function | Message Fields | Wired Today? | Mocked / Stubbed | Broken / Mismatched |
|---|---|---|---|---|---|---|
| **1. Phone App -> Cloud API** | `cloud_api/static/index.html` -> `cloud_api/app.py` (vs `api/server.js`) | `POST /login`, `POST /logout`, `GET /vehicles`, `GET /vehicle/<vid>/status`, `POST /vehicle/<vid>/command` | `{username, password}` -> `{token, expires_at}`; `{action}` + `Bearer <token>` + `X-Test-Id` | Flask routes work in `.venv` except `/vehicles` (`404`); Express `api/` uses incompatible `/api/*` paths | `api/` mocks vehicles in `api/data/vehicles.js` | `index.html:38` hardcodes `VEHICLE='veh01'`; `GET /vehicles` missing (`404`); Express `api/` disconnected & untested. |
| **2. Cloud API -> TCU** | `cloud_api/app.py::command` -> `tcu_gateway.Gateway.handle` | `gw.handle(make_command(vid, key, ts, action=action))` | `{version, vehicle_id, command_id, action, timestamp, source, key_id, hmac}` | Fallback-wired: default runtime loads `cloud_api.gateway_stub.Gateway` (`results/integration_baseline2_flask_e2e.txt`) | `cloud_api/gateway_stub.py` active when `PYTHONPATH` lacks `tcu-gateway` | `app.py:40` hardcodes `secure=True`; no capture/replay tap between handler and `gw.handle`; `test_id` not passed into `gw.handle`. |
| **3. SMS Emulator -> TCU** | `tcu_gateway.sms.SMSEmulator` -> `SMSAdapter.receive` -> `Gateway` | `sms.send(sender, text)` -> `gw.handle_wire(raw, ingress='sms')` | Secured: JSON string (`source='sms'`); Vulnerable: `"UNLOCK veh01"` + `sender` | Standalone inside `tcu-gateway/` only | Uses `SimulatedECU` in `test_sms.py` and `sms_demo.py` | Not wired into `cloud_api/app.py`, shared `Store`, live `VehicleNetwork`, or 7-field `EventJournal`. |
| **4. TCU -> `VehicleNetwork.tcu_send`** | `tcu_gateway.Gateway.handle` -> `self.sink(frame)` -> `monitoring.vehicle_bridge.VehicleTelemetryBridge.__call__` -> `VehicleNetwork.tcu_send` | `self.sink(frame)` -> `network.tcu_send(door_command(...))` | M3 emits dict `{vehicle_id, command_id, action, counter, can_id: 0x101, data_hex}`; M6 bridge translates to `CanFrame(0x2A0, [action, 0x00, origin], trace=...)` | **Already working via M6 bridge** (`results/integration_baseline_tcu_bridge_probe.txt`, `results/integration_baseline2_flask_e2e.txt`) | `tcu_gateway.SimulatedECU` in M3/M4 unit tests; `FakeTcu`/`RecordingBus` in M5 | M3's `can_id=0x101`/`data_hex` dict mismatches M5 `0x2A0` (handled by M6 bridge ignoring `can_id`/`data_hex`); `origin` hardcoded `ORIGIN_CLOUD` in `vehicle_bridge.py:74`; `speed` overwritten to `0` at line 73. |
| **5. ECU & Gateway -> Telemetry & Dashboard** | `DoorLockECU` / `CentralGateway` -> `_CanStatusReceiver` -> `TelemetryPublisher` -> `TelemetryTestAdapter` -> `TelemetryValidator` -> `EventJournal` | `CanSegment` (`0x2A1`) -> `on_frame` -> `TelemetryValidator.receive` & `EventJournal.emit` | Telemetry: `{vehicle_id, sequence, timestamp, door, battery, speed_kph, hmac}`; Event: `SecurityEvent(time, component, test_id, vehicle_id, action, outcome, reason)` | Working in Flask (`results/integration_baseline2_flask_e2e.txt`) | `battery=85` simulated constant | Nested event order (`door_ecu` -> `telemetry_validator` -> `gateway(0x2a1)` -> `gateway(0x2a0)` -> `tcu` -> `cloud_api`); decimal gateway stats vs hex event actions; `test_id` lost on `tcu`/`sms`/`0x2A1`/telemetry path. |
| **6. Member Runners -> Results Table** | `run_member1..6_suite.py` -> `results/member*.csv` -> `monitoring.results_table` -> `/monitor/results` | `python -m monitoring.results_table` | 7 columns: `test_id, attack, owner, mode, input, observed_outcome, pass_fail` | Only `results/member5.csv` exists | `tcu-gateway/evidence/*.csv` use 6-column schema | Missing `run_member1..4_suite.py`, `run_member6_suite.py`, and their CSV outputs. |

### Interface Mismatches Summary (`[Read from code]`)
- **Vehicle IDs:** `veh01`/`veh02` (`cloud_api`, `tcu_gateway`, `monitoring`) vs `101`/`102` (`api/`) vs `V001` (`testing/scenarios.py`, M5 tests).
- **TCU Canonical HMAC vs Stub:** `tcu_gateway/protocol.py:38` prepends `b'TCU-COMMAND-V1\n'` with compact JSON (`separators=(',', ':')`); `cloud_api/gateway_stub.py:32` omits both.
- **Event Schemas & Reason Strings:** `shared/security_events.py` defines 7 fields; M3 omits `test_id`; M4 omits `test_id, vehicle_id, action`. Gateway stats keys use decimal IDs (`496`, `672`, `673`) while event actions use hex (`route_0x1f0`, `route_0x2a0`, `route_0x2a1`).

---

## 3. Problem List

| ID | Severity | Owner | File & Line | Evidence | Proposed Fix |
|---|---|---|---|---|---|
| **P1** | `environment issue` (non-code) | All | `requirements.txt:1-2` | `[Observed]` Default Python lacked `flask` (`results/integration_baseline_pytest.txt`); resolved inside pinned `Python 3.14.8` `.venv` (`results/integration_baseline2_pytest.txt`: `118 passed`). | Document `.venv` creation (`Python 3.14.8`) + `pip install -r requirements.txt` in `README.md`; add `requests` for HTTP tests. |
| **P2** | `blocks everything` | M2 | `api/server.js`, `api/routes/vehicleRoutes.js:19`, `cloud_api/app.py:84-115` | `[Observed]` `npm --prefix api test` fails (exit `1`); **no Node tests exist**. Express `/command` hits `// TCU NEEDED` leaving `doorLocked: true` (`results/integration_baseline_member2_e2e.txt`). `cloud_api/app.py` has no rate limiter and no M2 tests. | Deprecate `api/` (require sign-off); implement M2's per-user rate limiter (`10/min`, disabled in vulnerable mode) and **new** authorization/IDOR/abuse tests inside `cloud_api/` (`tests/test_cloud_authorization.py`). |
| **P3** | `blocks everything` | M3 / M1 | `cloud_api/app.py:8-11`, `cloud_api/gateway_stub.py` | `[Observed]` `results/integration_baseline2_flask_e2e.txt`: `GATEWAY_CLASS: cloud_api.gateway_stub.Gateway` (`reason: None`) runs by default because `tcu-gateway` is not packaged on `sys.path`. | Add root `pyproject.toml` packaging `tcu-gateway/tcu_gateway` (`pip install -e .`), remove `try/except ImportError` fallback in `cloud_api/app.py`, and delete `cloud_api/gateway_stub.py`. |
| **P4** | `blocks everything` | M3 | `tcu-gateway/tcu_gateway/gateway.py:22-58` | `[Observed]` `results/integration_baseline_member3_4_tests.txt` (`FAILED (errors=29)`) & `integration_baseline_member3_demo.txt`. `[Read from code]` `git grep "connect("` confirms lines 38–55 (`Store.reserve`) close in `finally: db.close()`, so **only `Store.__init__` (line 25)** leaks via `with self.connect() as db:`. | Narrow fix in `Store.__init__` only: wrap `self.connect()` with `contextlib.closing(...)` so the handle closes immediately. Do **not** use `ignore_cleanup_errors`; require `test_log_does_not_contain_tag_or_secret` and all 28 other errors in `tcu-gateway/tests/test_gateway.py` (and `demo.py`) to pass on Windows and save rerun output. |
| **P5** | `low (interface cleanup)` | M6 / M3 | `tcu-gateway/tcu_gateway/gateway.py:122-126`, `monitoring/vehicle_bridge.py:67-75`, `tcu-gateway/docs/INTEGRATION.md:63-72` | `[Observed]` `results/integration_baseline_tcu_bridge_probe.txt` & `integration_baseline2_flask_e2e.txt` prove the live `tcu_gateway.Gateway -> VehicleTelemetryBridge -> VehicleNetwork.tcu_send` path already works (`ECU_STATE: unlocked`, `EXEC_COUNT: 1`). | Assign **M6 (`VehicleTelemetryBridge`)** as the sole owner of the live `tcu_gateway -> VehicleNetwork.tcu_send` handoff. Leave M3's `can_id=0x101`/`data_hex` fields untouched internally so M3 unit tests remain intact; `VehicleTelemetryBridge.__call__` translates `action`, `source`, and `trace` into `CanFrame(0x2A0)` (`ORIGIN_CLOUD`/`ORIGIN_SMS`) and invokes `network.tcu_send`. Update `tcu-gateway/docs/INTEGRATION.md`. |
| **P6** | `blocks everything` | M1 / M3 / M6 | `cloud_api/app.py:39-40, 112` | `[Read from code]` `cloud_api/app.py:40` hardcodes `Gateway(..., secure=True)` even in `--mode vulnerable`, and line 112 signs a fresh `command_id` on every HTTP request with no capture/replay tap. | Move `secure=secure` propagation into `Gateway` in **Step 2**, and add a capture/replay tap between `cloud_api/app.py::command` and `Gateway.handle` for E2E-3.2. |
| **P7** | `blocks one attack test` | M2 | `cloud_api/app.py`, `api/middleware/rateLimiter.js:2-4` | `[Read from code]` `cloud_api/app.py` has zero rate limiting; no API-abuse (`2.5`) test exists in Python or Node. | Add per-user `RateLimiter` (`10 req/60s`, active when `secure=True`, clock-injected) to `cloud_api` returning `429` (`rate_limited`) and emitting `SecurityEvent`. |
| **P8** | `blocks one attack test` | M4 | `tcu-gateway/tcu_gateway/sms.py`, `cloud_api/app.py` | `[Read from code]` `SMSEmulator`/`SMSAdapter` only talk to `SimulatedECU` in standalone tests; no live SMS path exists in Flask. | Wire `SMSAdapter`/`SMSEmulator` inside `create_app` sharing the same `Gateway`, `Store`, per-vehicle SMS keys, `clock`, and `EventJournal`, exposed via `POST /sms/send`. |
| **P9** | `blocks one attack test` | M6 / M5 | `monitoring/vehicle_bridge.py:39, 73`, `cloud_api/app.py:114` | `[Read from code]` `run_member6_suite.py` and `tests/test_member6_*.py` are absent; `vehicle_bridge.py:73` overwrites speed to `0` before every `tcu_send`; `cloud_api/app.py:114` ignores ECU interlock rejection when returning HTTP `200`. | Restore `run_member6_suite.py` and `tests/test_member6_*.py`; add speed-setting test hook on `VehicleTelemetryBridge` (only broadcast fresh parked speed if not explicitly moving/stale-testing); include ECU state/count/interlock result in command outcome. |
| **P10** | `blocks one attack test` | M1 | `cloud_api/static/index.html:24, 38`, `cloud_api/app.py` | `[Observed]` `GET /vehicles` returns `404` (`results/integration_baseline2_run_server.txt`); `index.html:38` hardcodes `veh01`. | Add `GET /vehicles` returning user's owned vehicles; update `index.html` with vehicle dropdown + optional custom target ID input for IDOR demo. |
| **P11** | `blocks one attack test` | M3 / M5 | `tcu-gateway/tcu_gateway/gateway.py:68`, `monitoring/vehicle_bridge.py:67-83` | `[Read from code]` M3's replay tests check `SimulatedECU` rather than M5 `DoorLockECU.execution_count`; `VehicleTelemetryBridge.execution_count` sums across both vehicles. | Test replay via M6 bridge into M5 `VehicleNetwork` and assert per-vehicle `net.ecu.execution_count` (`1` secured vs `2` vulnerable). |
| **P12** | `blocks one attack test` | M2 / M3 / M5 / M6 | `cloud_api/app.py:24`, `tcu-gateway/tcu_gateway/gateway.py:68`, `testing/scenarios.py:78` | `[Read from code]` Default `db='state.sqlite'` persists across runs; M3 `_vulnerable_counter` is shared across vehicles; M5 scenarios use `"V001"` instead of `"veh01"`/`"veh02"`. | Isolate SQLite paths per run (`TemporaryDirectory`), scope M3 vulnerable counters per vehicle, check per-vehicle `net.ecu`, and update M5 scenarios/tests from `"V001"` to `"veh01"`/`"veh02"`. |
| **P13** | `blocks one attack test` | M6 / M3 / M4 / M5 | `monitoring/dashboard.py`, `tcu-gateway/tcu_gateway/gateway.py:72`, `sms.py:44` | `[Observed]` `results/integration_baseline_tcu_bridge_probe.txt`: nested event order; `tcu`/`sms` omit `test_id`; `sms` omits `vehicle_id`/`action`; `test_id` is not propagated from HTTP `X-Test-Id` through TCU/CAN/telemetry. | Emit all 7 `SecurityEvent` fields in `tcu_gateway` & `sms.py`, propagate `test_id` end-to-end (Section 6 Step 4), document decimal stats vs hex event actions, and derive `expected_layer` from `(component, reason)` without assuming event order. |
| **P14** | `cosmetic` (security hygiene) | All | `cloud_api/app.py:20`, `api/data/user.js`, `tests/test_sessions.py:18` | `[Observed]` `results/integration_baseline2_secret_grep_pw.txt`: lab demo passwords appear in multiple source files. | Consolidate all demo accounts/owners/numbers into one `testing/lab_fixtures.py` module clearly marked lab-only. |
| **P15** | `blocks one attack test` | M5 / M3 / M6 | `monitoring/vehicle_bridge.py:17-22`, `vehicle_net/sim_clock.py` | `[Read from code]` Automated suites need deterministic time (`1.0s` speed staleness, `30s` TCU age, `120s` telemetry age, session TTL) rather than wall-clock `time.time()`. | Inject a shared deterministic `TestClock` across all automated suites (`run_all.py`, `pytest`), keeping `time.time` only for interactive `run_server.py`. |
| **P16** | `blocks everything` | All | `run_server.py`, `cloud_api/app.py:40` | `[Read from code]` No single config or unified runner sets vulnerable/secured mode across all 6 components. | Create `config.py` (`TestbedConfig`) and `run_all.py` controlling all 6 layers from one `--mode` flag. |
| **P17** | `blocks consolidated results` | M6 / M1–M4 | `monitoring/results_table.py:11-22`, `results/` | `[Observed]` `results/integration_baseline_member6_results_table.txt`: only `member5.csv` (8 rows) exists in compatible 7-column CSV format. | Create individual `run_member1_suite.py`..`run_member4_suite.py` and `run_member6_suite.py` writing compatible `results/member*.csv` with `expected_layer` checks. |
| **P18** | `cosmetic` (repo hygiene) | All | `api/node_modules/` | `[Observed]` 758 files tracked under `api/node_modules/`. | Run `git rm -r --cached api/node_modules` and ignore `node_modules/` in `.gitignore`. |

---

## 4. Deviations and Sign-Off

Every deviation from a member's standalone code or original draft requires sign-off before execution:

| # | Deviation / Architectural Decision | Files Affected | Required Approvers |
|---|---|---|---|
| **D-INT-1** | **Deprecate Node.js `api/` (`server.js`)** and consolidate Member 2's endpoints, ownership rules, rate limiter (`10/min`), and new authorization tests into Python/Flask (`cloud_api/app.py`), aligning with the single-language default in `local_instructions/`. | `api/`, `cloud_api/app.py`, `cloud_api/rate_limiter.py`, `tests/test_cloud_authorization.py` | **Member 2, Member 1, Team Lead** |
| **D-INT-2** | **Designate Member 6's `VehicleTelemetryBridge` as sole owner of the live `tcu_gateway -> VehicleNetwork.tcu_send` handoff**, discarding M3's internal `can_id=0x101`/`data_hex` dict at the bridge boundary and keeping `tcu_gateway.Gateway` untouched so M3 unit tests remain valid. Update `tcu-gateway/docs/INTEGRATION.md`. | `monitoring/vehicle_bridge.py`, `tcu-gateway/docs/INTEGRATION.md` | **Member 6, Member 3, Member 5** |
| **D-INT-3** | **Propagate `secure=` mode flag into `tcu_gateway.Gateway` in `cloud_api/app.py:40`** (reversing M6's hardcoded `secure=True`) and add a lab **command capture/replay tap** between `cloud_api/app.py::command` and `Gateway.handle` for E2E-3.2. | `cloud_api/app.py` | **Member 6, Member 3, Member 1** |
| **D-INT-4** | **Add live speed-control hooks on `VehicleTelemetryBridge`** (`set_vehicle_speed` / lab test helper) instead of unconditionally broadcasting `0 km/h` in `__call__`, enabling E2E moving-vehicle interlock (`5.4`) tests. | `monitoring/vehicle_bridge.py`, `cloud_api/app.py` | **Member 6, Member 5** |
| **D-INT-5** | **Change Member 5 scenarios/tests from `"V001"` to `"veh01"` / `"veh02"`** while keeping `0x2A0`, `0x2A1`, `0x1F0`, routing policy, `tcu_send`, and `SecurityMode` split unchanged. | `testing/scenarios.py`, `testing/trace_scenario3.py`, `tests/conftest.py`, `tests/test_*.py` | **Member 5, Member 6** |
| **D-INT-6** | **Standardize 7-field `SecurityEvent` emission & `test_id` propagation** across `tcu_gateway` (`gateway.py`, `sms.py`) and `cloud_api` -> `VehicleTelemetryBridge` -> `TelemetryValidator`. | `tcu-gateway/tcu_gateway/gateway.py`, `sms.py`, `cloud_api/app.py`, `monitoring/vehicle_bridge.py` | **Member 3, Member 4, Member 6** |
| **D-INT-7** | **Delete `cloud_api/gateway_stub.py`** once `tcu_gateway` is packaged via `pyproject.toml`, and **consolidate demo credentials** into one lab-only fixtures module (`testing/lab_fixtures.py`). | `cloud_api/gateway_stub.py`, `cloud_api/app.py`, `testing/lab_fixtures.py` | **Member 1, Member 2, Member 3, All** |

---

## 5. Target Behaviour & Layer-Attribution Signals

### Normal Operation Path (Secured Mode)
1. **Login (`1.1`, `2.1`):** `POST /login` (`alaina`) -> HTTP `200 {token, expires_at}`; `GET /vehicles` -> `200 ["veh01"]`.
2. **Status (`1.5`, `6.1`):** `GET /vehicle/veh01/status` -> HTTP `200 {vehicle_id: "veh01", sequence: 1, door: "locked", battery: 85, speed_kph: 0}`.
3. **Cloud Unlock (`1.2`, `2.3`, `3.1`, `5.3`):** `POST /vehicle/veh01/command {action: "unlock"}` -> `Gateway` checks HMAC (`TCU-COMMAND-V1\n...`), age (`-5..30s`), ingress (`cloud`), SQLite `Store.reserve` -> `VehicleTelemetryBridge` calls `VehicleNetwork.tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))` -> `CentralGateway` forwards `0x2A0` (`telematics -> body`) -> `DoorLockECU` sees speed `0` (`<= 1.0s`), unlocks (`execution_count = 1`), emits `0x2A1` -> `CentralGateway` forwards `0x2A1` (`body -> telematics`) -> `TelemetryPublisher` signs `sequence: 2` -> `TelemetryValidator` accepts -> HTTP `200` & `GET /vehicle/veh01/status` shows `"unlocked"`, `sequence: 2`.
4. **SMS Unlock (`4.1`):** Valid signed JSON SMS (`source="sms"`, SMS key) via `SMSEmulator` -> `SMSAdapter` -> shared `Gateway.handle_wire(..., ingress='sms')` -> `VehicleNetwork.tcu_send(door_command(UNLOCK, ORIGIN_SMS))` -> `ecu.execution_count += 1`.
5. **Post-Defence Legitimate Requests (`4.4`, `6.4`, `5.3`):** After every attack rejection in secured mode, a valid request by `alaina` (`veh01`) or `chris` (`veh02`) still succeeds.

### Replay Capture Tap Design (`E2E-3.2`)
- **Exact Tap Location:** Directly **between `cloud_api/app.py::command` and `tcu_gateway.Gateway.handle`**.
- **Mechanism:** `create_app` attaches a `CommandTap` (stored at `app.config['COMMAND_TAP']`). Whenever `/vehicle/<vid>/command` builds a signed command dict `msg = make_command(...)`, the tap stores `last_captured[vid] = deepcopy(msg)` right before calling `gw.handle(msg, ingress='cloud', test_id=test_id)`. For `E2E-3.2`, the test sends one valid `POST /vehicle/veh01/command` (`unlock`, executing once -> `ecu.execution_count == 1`), captures `C1 = tap.last_captured['veh01']`, and replays `C1` unchanged via `tap.replay(C1, test_id=...)` directly into `gw.handle(C1, ingress='cloud', test_id=...)`.

### HTTP-to-CAN-to-Telemetry `test_id` Propagation
1. HTTP caller sets header `X-Test-Id` (e.g., `"1.3"`, `"2.4"`, `"E2E-3.2"`). `cloud_api/app.py::log` records `test_id` directly on `cloud_api` events.
2. `cloud_api` passes `test_id` to `gw.handle(..., ingress='cloud', test_id=test_id)` (default `""`).
3. `tcu_gateway.Gateway._result` stamps `test_id` on its `tcu` `SecurityEvent` and attaches `trace={"command_id": m["command_id"], "test_id": test_id}` onto the forwarded `frame` dict passed to `self.sink(frame)`.
4. `VehicleTelemetryBridge.__call__` forwards `trace` into `door_command(..., trace=frame.get("trace"))` before `network.tcu_send(...)`, and sets an active per-vehicle `_active_test_id[vid] = test_id` during the synchronous `tcu_send` call (`try/finally` reset).
5. `CentralGateway.route` and `DoorLockECU.handle_command` **already** extract `frame.trace.get("test_id", "")` (`gateway.py:105`, `door_ecu.py:71`).
6. `_CanStatusReceiver.on_frame(0x2A1)` passes `bridge.active_test_id(vid)` into `TelemetryTestAdapter.forward(..., test_id=...)` -> `TelemetryValidator.receive(..., test_id=...)`, which **already** stamps `test_id` onto `SecurityEvent` (`telemetry_validator.py:116`).

### Target Behaviour & Layer-Attribution Signals for All 7 Attacks

Each suite (`M1`–`M6`) defines an `expected_layer` per row derived strictly from observed event `(component, reason)` (plus HTTP status / gateway stats), marking any mismatch `FAIL` identically to `run_member5_suite.py`:

| Attack & ID | Vulnerable Result | Secured Result | `expected_layer` | Exact Observed Stopping Signal (`component`, `outcome`, `reason`, State/HTTP) |
|---|---|---|---|---|
| **1. Expired / Revoked Token (`1.3`, `1.4`)** | `200`, door unlocks, `ecu.execution_count == 1` | `401`, door `locked`, `ecu.execution_count == 0` | `"TokenAuth"` | `component="cloud_api"`, `outcome="rejected"`, `reason in ("token_expired", "token_revoked")`, HTTP `401`, `ecu.execution_count` unchanged |
| **2. IDOR Cross-Owner (`2.2`, `2.4`)** | `200`, reads/unlocks `veh02` (`count == 1`) | `403`, `veh02` untouched (`locked`, `count == 0`) | `"Ownership"` | `component="cloud_api"`, `outcome="rejected"`, `reason="not_owner"`, HTTP `403`, `veh02` `ecu.execution_count == 0` |
| **3. Cloud Replay (`3.2`)** | 2nd `C1` accepted -> `ecu.execution_count == 2` | 2nd `C1` rejected -> `ecu.execution_count == 1` | `"TCU Replay Store"` | `component="tcu"`, `outcome="rejected"`, `reason="duplicate_command"`, `ecu.execution_count == 1` |
| **4. SMS Spoofing (`4.2`, `4.3`)** | Spoofed number `"UNLOCK veh01"` unlocks (`count == 1`) | Rejected -> door `locked`, `ecu.execution_count == 0` | `"TCU/SMS Validator"` | `component in ("tcu", "sms")`, `outcome="rejected"`, `reason in ("invalid_json", "bad_hmac", "unknown_key", "source_mismatch")`, `ecu.execution_count == 0` |
| **5a. CAN Injection (`5.1`, `5.2`)** | Flat bus unlocks (`count == 1`) | Dropped at gateway -> `locked`, `count == 0`, 0 `0x2A0` on `body` | `"Gateway DROP"` | `component="gateway"`, `outcome="rejected"`, `reason="no_route"`, `gateway.stats()[("diagnostic", 0x2A0, "dropped")] > 0`, `ecu.execution_count == 0` |
| **5b. Moving Interlock (`5.4`)** | Flat bus unlocks at speed `60` (`count == 1`) | Gateway forwards `0x2A0`; ECU rejects -> `locked`, `count == 0` | `"Interlock reject"` | `component="door_ecu"`, `outcome="rejected"`, `reason in ("speed_nonzero", "speed_stale", "speed_unknown")`, `ecu.execution_count == 0` |
| **6. Telemetry Tamper / Replay (`6.2`, `6.3`)** | Cloud accepts tampered/old record (`door=="unlocked"` while `ecu=="locked"`) | Rejected -> cloud retains last verified `"locked"` | `"Telemetry Validator"` | `component="telemetry_validator"`, `outcome="rejected"`, `reason in ("bad_hmac", "stale_sequence", "expired_telemetry")`, `last_verified(vid)["door"] == "locked"` |
| **7. API Abuse Burst (`2.5`)** | 50 rapid requests all `200` (0x `429`) | 10x `200`, 40x `429` | `"Rate Limiter"` | `component="cloud_api"`, `outcome="rejected"`, `reason="rate_limited"`, HTTP `429` count `== 40` |

---

## 6. Single Configuration and One-Command Run

- **Files Created/Edited:** Create `config.py` and `run_all.py`; edit `run_server.py`, `cloud_api/app.py`, and `monitoring/vehicle_bridge.py`.
- **`config.py` (`TestbedConfig` dataclass):** Holds `mode: SecurityMode` (`VULNERABLE` or `SECURED`), `host="127.0.0.1"`, `port=5001`, `token_ttl_s=900`, `rate_limit_max=10`, `rate_limit_window_s=60`, `tcu_max_age_s=30`, `tcu_future_skew_s=5`, `telemetry_max_age_s=120`, `telemetry_future_skew_s=5`, `speed_staleness_s=1.0`, `db_path: Path` (auto-created inside `TemporaryDirectory` for test runs or explicit `--db`), and runtime per-vehicle/per-purpose key generation (`secrets.token_bytes(32)` for `cloud`, `sms`, `telemetry`, never persisted to Git).
- **One-Command Interactive Start/Stop:**
  - `.\.venv\Scripts\python.exe run_server.py --mode secured` (or `--mode vulnerable --ttl 10 --port 5001`) starts the unified Flask server hosting Phone UI (`/`), Monitor UI (`/monitor`), Auth & Vehicle API (`/login`, `/logout`, `/vehicles`, `/vehicle/<vid>/status`, `/vehicle/<vid>/command`), SMS emulator (`POST /sms/send`), and Monitor APIs (`/monitor/*`). Stop with `Ctrl+C`.
- **One-Command Full Suite & Reset (`run_all.py`):**
  - `.\.venv\Scripts\python.exe run_all.py` runs every suite (`run_member1_suite.py` .. `run_member6_suite.py`) using isolated fresh temporary directories (`TemporaryDirectory`), clocks, SQLite DBs, and `VehicleNetwork` instances per mode (`Vulnerable` then `Secured`), invokes `monitoring.results_table.write_consolidated("results")`, prints the consolidated table, and exits nonzero on any failure or layer mismatch.

---

## 7. Fix and Build Order

### Forward-Dependency Audit (Resolved)
1. **Old P6 placement fixed:** Moving `Gateway(..., secure=secure)` propagation into **Step 2** ensures Step 8 (SMS live wiring), Step 9 (config), and all suite steps never hit hardcoded `secure=True`.
2. **Lab fixtures extracted early (Step 3):** Extracting demo credentials into `testing/lab_fixtures.py` before Cloud UI/API (Step 7) and Member 1–4 suites (Steps 10–13) prevents circular imports with `cloud_api/app.py`.
3. **M5 `"V001"` -> `"veh01"`/`"veh02"` moved before E2E & Suites (Step 6):** Updating Member 5 scenarios and tests prior to Member suites (Steps 10–15) ensures unified vehicle IDs everywhere without breaking `run_member5_suite.py`.
4. **Step 8 split per member (Steps 10–14):** Each member builds and verifies their own `run_memberN_suite.py` independently before cross-member E2E tests (Step 15) and `run_all.py` (Step 16).
5. **No pytest recursion in Step 16:** `tests/test_results_table.py` tests `monitoring.results_table` directly on temp CSVs instead of invoking `run_all.py` from inside `pytest`.

---

### Step 1 — Repository Hygiene, Dependencies, and Package Packaging
- **Goal:** Configure packaging (`pyproject.toml`), complete `requirements.txt`, and untrack committed `node_modules`.
- **Files created/edited:** Create `pyproject.toml` (mapping packages `shared`, `vehicle_net`, `attacks`, `testing`, `cloud_api`, `monitoring`, `tcu-gateway/tcu_gateway`), edit `requirements.txt` (add `requests`), edit `.gitignore` (add `node_modules/`), untrack `api/node_modules/` (`git rm -r --cached api/node_modules`).
- **Owner:** All (Integration Lead).
- **Behaviour:** Installing `-r requirements.txt` and `-e .` into the pinned Python `3.14.8` `.venv` makes every package (including `tcu_gateway`) importable without `PYTHONPATH`.
- **Tests to write first:** `tests/test_repo_imports.py::test_all_packages_importable`.
- **Acceptance criteria:** All packages import without `PYTHONPATH`; `git ls-files api/node_modules` prints 0 lines.
- **Verify command:** `.\.venv\Scripts\python.exe -m pip install -e . && .\.venv\Scripts\python.exe -m pytest tests/test_repo_imports.py tests/test_sessions.py -v`
- **Commit message:** `chore: configure packaging, requirements, and untrack node_modules`

### Step 2 — Fix Windows SQLite Connection Leak (`P4`), Remove Stub (`P3`), Propagate `Gateway.secure` (`P6`)
- **Goal:** Fix `Store.__init__` connection leak narrowly, remove `cloud_api/gateway_stub.py`, and wire `Gateway(..., secure=secure)`.
- **Files created/edited:** Edit `tcu-gateway/tcu_gateway/gateway.py` (line 25 only: use `contextlib.closing(self.connect())` in `Store.__init__`; do **not** add `ignore_cleanup_errors` to `demo.py` or tests), edit `cloud_api/app.py` (remove `try/except ImportError` stub fallback and pass `secure=secure` at line 40); delete `cloud_api/gateway_stub.py`.
- **Owner:** Member 3 / Member 1 / Member 6.
- **Behaviour:** `tcu_gateway.Store` closes its initialization handle immediately so Windows temp dir cleanup succeeds; `cloud_api.create_app(secure=False)` creates an actually vulnerable `tcu_gateway.Gateway`.
- **Tests to write first:** `tests/test_tcu_store_windows.py::test_store_tempdir_cleanup_closes_handle`, `test_create_app_propagates_secure_to_gateway`.
- **Acceptance criteria:** `test_log_does_not_contain_tag_or_secret` and all 28 other errored tests in `tcu-gateway/tests/test_gateway.py` pass on Windows (`0` errors out of `45` tests) without `ignore_cleanup_errors`; `tcu_gateway.demo.run` passes on Windows; `cloud_api/gateway_stub.py` does not exist.
- **Verify command:** `.\.venv\Scripts\python.exe -m unittest discover -s tcu-gateway/tests -v | Out-File -FilePath results\tcu_gateway_rerun.txt -Encoding utf8; .\.venv\Scripts\python.exe -m pytest tests/test_tcu_store_windows.py tests/test_sessions.py -v`
- **Commit message:** `fix(tcu,cloud): close Store.__init__ handle, remove gateway_stub, propagate Gateway.secure`

### Step 3 — Consolidate Lab Demo Credentials into One Lab-Only Fixtures Module
- **Goal:** Move all hardcoded lab usernames, passwords, ownership mappings, and demo phone numbers into one centralized module marked lab-only.
- **Files created/edited:** Create `testing/lab_fixtures.py` (exporting `LAB_USERS`, `LAB_OWNERS`, `LAB_TRUSTED_SMS` with explicit `# LAB FIXTURES ONLY — NOT FOR PRODUCTION` notice); edit `cloud_api/app.py` and `tests/test_sessions.py` to import from `testing.lab_fixtures`.
- **Owner:** Member 1 / Member 2.
- **Behaviour:** Single authoritative fixture source for `alaina`/`chris`, `veh01`/`veh02`, and `+15550001111`/`+15550002222`; runtime HMAC keys continue generating via `secrets.token_bytes(32)`.
- **Tests to write first:** `tests/test_lab_fixtures.py::test_two_owners_two_vehicles_distinct`.
- **Acceptance criteria:** `git grep -n "alaina-pass"` only appears in `testing/lab_fixtures.py` (outside `docs/`/`README*`).
- **Verify command:** `.\.venv\Scripts\python.exe -m pytest tests/test_lab_fixtures.py tests/test_sessions.py -v`
- **Commit message:** `refactor(fixtures): centralize lab-only demo accounts and vehicle mappings`

### Step 4 — Standardize 7-Field `SecurityEvent` Schema, `test_id` Propagation, and Deterministic Clock
- **Goal:** Ensure every component emits 7-field events matching `shared/security_events.py`, propagates `test_id` from HTTP/harness down to ECU/Telemetry, and supports deterministic clocks.
- **Files created/edited:** Edit `tcu-gateway/tcu_gateway/gateway.py` (`handle(..., test_id="")`, `handle_wire(..., test_id="")`, `_result` includes `test_id` and passes `trace={"command_id": ..., "test_id": test_id}` in frame dict), `tcu-gateway/tcu_gateway/sms.py` (`_done` emits `test_id`, `vehicle_id`, `action`), create `testing/test_clock.py` (`TestClock` with float `now()`, `advance(seconds)`).
- **Owner:** Member 6 / Member 3 / Member 4.
- **Behaviour:** All `SecurityEvent` emissions populate `(time, component, test_id, vehicle_id, action, outcome, reason)` with no keys/tokens; tests consume `TestClock` deterministically.
- **Tests to write first:** `tests/test_event_vocabulary.py::test_tcu_and_sms_emit_7_standard_fields`, `test_no_secrets_or_tokens_in_events`.
- **Acceptance criteria:** Zero events missing any of the 7 `EventJournal.FIELDS`; zero HMACs/tokens present in serialized events.
- **Verify command:** `.\.venv\Scripts\python.exe -m pytest tests/test_event_vocabulary.py -v; .\.venv\Scripts\python.exe -m unittest discover -s tcu-gateway/tests -v`
- **Commit message:** `feat(events): standardize 7-field SecurityEvent emission, test_id propagation, and TestClock`

### Step 5 — Finalize M6 `VehicleTelemetryBridge` as Sole TCU-to-CAN Handoff Owner
- **Goal:** Formalize `monitoring/vehicle_bridge.py::VehicleTelemetryBridge` as the single bridge converting Member 3's accepted commands into Member 5 `CanFrame(0x2A0)` calls on `VehicleNetwork.tcu_send`, propagate `source` -> `ORIGIN_CLOUD`/`ORIGIN_SMS` and `test_id` cleanly, and support live speed hooks.
- **Files created/edited:** Edit `monitoring/vehicle_bridge.py` (`__call__` reads `source` and `trace`, passes `ORIGIN_SMS` when `source=='sms'`, sets `_active_test_id[vid]` during synchronous `tcu_send` so `0x2A1` -> `_CanStatusReceiver` carries `test_id`, adds `set_speed(vid, kph, broadcast=True)` and stops overwriting non-zero speed with `0` unless explicit; leaves M3's `can_id=0x101`/`data_hex` untouched internally); edit `tcu-gateway/docs/INTEGRATION.md` (document finalized `0x2A0` handoff via M6 bridge without CAN MAC).
- **Owner:** Member 6 (with Member 3 & Member 5 sign-off).
- **Behaviour:** Valid `Gateway.handle` calls pass `CanFrame(0x2A0)` via `VehicleNetwork.tcu_send`; moving vehicles (`set_speed("veh01", 60)`) reject unlock at ECU interlock (`speed_nonzero`); parked vehicles (`0`) unlock and trigger `0x2A1` -> `TelemetryValidator` with matching `test_id`.
- **Tests to write first:** `tests/test_tcu_to_can_wiring.py::test_real_tcu_via_bridge_executes_once_on_replay`, `test_real_tcu_moving_rejected_by_ecu_interlock`, `test_test_id_reaches_gateway_ecu_and_telemetry`.
- **Acceptance criteria:** Replay produces `ecu.execution_count == 1` in secured mode and `2` in vulnerable mode; moving unlock stops at `door_ecu` (`speed_nonzero`, `count == 0`); `test_id` appears on `tcu`, `gateway`, `door_ecu`, and `telemetry_validator` events.
- **Verify command:** `.\.venv\Scripts\python.exe -m pytest tests/test_tcu_to_can_wiring.py -v`
- **Commit message:** `feat(bridge): finalize M6 VehicleTelemetryBridge handoff, speed hooks, and test_id trace`

### Step 6 — Align Member 5 Scenarios & Tests from `V001` to `veh01`/`veh02`
- **Goal:** Update Member 5's scenarios and tests from `"V001"` to `"veh01"`/`"veh02"` without altering frame IDs (`0x2A0`, `0x2A1`, `0x1F0`), routing rules, or `SecurityMode` split.
- **Files created/edited:** Edit `testing/scenarios.py` (`"veh01"`, plus two-vehicle isolation check), `testing/trace_scenario3.py`, `tests/conftest.py`, `tests/test_can_frame.py`, `tests/test_door_ecu.py`, `tests/test_gateway.py`, `tests/test_injection.py`, `tests/test_suite_runner.py`, `tests/test_tcu_integration.py`, `docs/member5_design_and_decisions.md` (note `veh01` update).
- **Owner:** Member 5.
- **Behaviour:** All Member 5 unit/scenario runs produce `vehicle_id="veh01"` in emitted `SecurityEvent`s, matching `cloud_api` and `tcu_gateway`.
- **Tests to write first:** `tests/test_injection.py::test_two_vehicles_veh01_and_veh02_isolated`.
- **Acceptance criteria:** `git grep -n '"V001"'` returns 0 matches in `.py` files; `python run_member5_suite.py` exits `0` with all 8 rows passing.
- **Verify command:** `.\.venv\Scripts\python.exe -m pytest tests/ -v; .\.venv\Scripts\python.exe run_member5_suite.py`
- **Commit message:** `refactor(m5): align vehicle identifiers to veh01 and veh02`

### Step 7 — Cloud API Authorization, Rate Limiter, Multi-Vehicle UI, Capture Tap & Node Deprecation (Members 1 & 2)
- **Goal:** Implement Member 2's per-user rate limiter (`10/min`), `GET /vehicles`, command capture/replay tap, multi-vehicle UI, and deprecate `api/`.
- **Files created/edited:** Create `cloud_api/rate_limiter.py` (per-user sliding/fixed window limiter, active when `secure=True`), `api/DEPRECATED.md`; edit `cloud_api/app.py` (wire rate limiter on `/vehicle/*`, `GET /vehicles`, `X-Test-Id` propagation into `gw.handle`, `CommandTap` between `command()` and `gw.handle`, include ECU `door` & `execution_count` in command response, optional lab `POST /vehicle/<vid>/speed`), edit `cloud_api/static/index.html` (vehicle dropdown populated from `/vehicles` + custom target ID input for IDOR demo).
- **Owner:** Member 2 & Member 1.
- **Behaviour:** Logged-in `chris` controls `veh02`; `alaina` targeting `veh02` gets `403`; 50 rapid requests give `10x 200` + `40x 429` in secured mode (`50x 200` in vulnerable mode); `COMMAND_TAP` captures & replays signed commands cleanly.
- **Tests to write first:** `tests/test_cloud_authorization.py` (`test_idor_status_vulnerable_and_secured`, `test_idor_command_vulnerable_and_secured`, `test_rate_limit_10_per_min_api_abuse`, `test_chris_controls_veh02_ui_route`, `test_command_tap_replay_vulnerable_vs_secured`).
- **Acceptance criteria:** All new Member 2 authorization/rate-limit/tap tests and Member 1 `test_sessions.py` pass.
- **Verify command:** `.\.venv\Scripts\python.exe -m pytest tests/test_sessions.py tests/test_cloud_authorization.py -v`
- **Commit message:** `feat(cloud): add per-user rate limiter, GET /vehicles, CommandTap, and deprecate api/`

### Step 8 — Live Member 4 SMS Integration (`POST /sms/send`)
- **Goal:** Wire `SMSEmulator` and `SMSAdapter` inside `cloud_api/app.py` sharing the exact `Gateway`, SQLite `Store`, SMS keys, `EventJournal`, and `VehicleNetwork` as the cloud path.
- **Files created/edited:** Edit `cloud_api/app.py` (add `('veh01','sms','v1')` & `('veh02','sms','v1')` keys, construct `SMSAdapter` + `SMSEmulator` in `app.config['SMS']`, expose `POST /sms/send` accepting `{sender, text}` + `X-Test-Id`), edit `tcu-gateway/tcu_gateway/sms.py` (`receive(sms, test_id="")`, legacy builds command compatible with `VehicleTelemetryBridge` `ORIGIN_SMS`).
- **Owner:** Member 4.
- **Behaviour:** Spoofed `"UNLOCK veh01"` unlocks real ECU in vulnerable mode (`count += 1`) and rejects in secured mode (`count` unchanged); valid signed SMS unlocks real ECU (`ORIGIN_SMS` on CAN `0x2A0`).
- **Tests to write first:** `tests/test_sms_integration.py::test_sms_spoof_live_app_vulnerable_vs_secured`, `test_valid_signed_sms_live_ecu_and_telemetry`, `test_sms_cannot_replay_cloud_command_id`.
- **Acceptance criteria:** All 3 tests in `tests/test_sms_integration.py` and existing `tcu-gateway/tests/test_sms.py` pass.
- **Verify command:** `.\.venv\Scripts\python.exe -m pytest tests/test_sms_integration.py -v; .\.venv\Scripts\python.exe -m unittest discover -s tcu-gateway/tests -v`
- **Commit message:** `feat(sms): wire SMSEmulator and SMSAdapter into Flask app and live VehicleNetwork`

### Step 9 — Unified `config.py` and Mode-Consistent `run_server.py`
- **Goal:** Introduce `TestbedConfig` in `config.py` and update `run_server.py` to launch all 6 components consistently from one `--mode` flag.
- **Files created/edited:** Create `config.py`, edit `run_server.py` & `cloud_api/app.py` (accept `TestbedConfig`).
- **Owner:** Integration Lead.
- **Behaviour:** Single `--mode vulnerable|secured` configures M1 `SessionStore`, M2 ownership/rate-limit, M3/M4 `Gateway`, M5 `VehicleNetwork`, and M6 `TelemetryValidator` together, using isolated temp DBs by default.
- **Tests to write first:** `tests/test_mode_switch.py::test_vulnerable_config_disables_all_defences`, `test_secured_config_enables_all_defences`.
- **Acceptance criteria:** Both mode assertions pass across all 6 components.
- **Verify command:** `.\.venv\Scripts\python.exe -m pytest tests/test_mode_switch.py -v`
- **Commit message:** `feat(config): add TestbedConfig and unify run_server.py mode configuration`

### Step 10 — Member 1 Suite Runner & CSV (`run_member1_suite.py`)
- **Goal:** Build Member 1's repeatable before/after suite (`1.1`–`1.5`) with `expected_layer` verification writing `results/member1.csv`.
- **Files created/edited:** Create `run_member1_suite.py` (using `TestClock`, fresh `create_app` per mode, checking HTTP status, ECU `execution_count`, and event `(component, reason)` -> `expected_layer`).
- **Owner:** Member 1.
- **Behaviour:** Runs `1.1`–`1.5` in `Vulnerable` and `Secured`, verifies `"TokenAuth"` stopped `1.3`/`1.4`, writes `results/member1.csv` (7 columns), exits nonzero on expectation or layer mismatch.
- **Tests to write first:** `tests/test_member_suites_schema.py::test_member1_suite_pass_and_layer_mismatch_fails`.
- **Acceptance criteria:** `.\.venv\Scripts\python.exe run_member1_suite.py` exits `0` and produces valid `results/member1.csv`.
- **Verify command:** `.\.venv\Scripts\python.exe run_member1_suite.py; .\.venv\Scripts\python.exe -m pytest tests/test_member_suites_schema.py -k member1 -v`
- **Commit message:** `test(m1): add run_member1_suite.py with layer checks and CSV export`

### Step 11 — Member 2 Suite Runner & CSV (`run_member2_suite.py`)
- **Goal:** Build Member 2's repeatable before/after suite (`2.1`–`2.6`, including IDOR & API abuse) with `expected_layer` checks (`"Ownership"`, `"Rate Limiter"`) writing `results/member2.csv`.
- **Files created/edited:** Create `run_member2_suite.py`; update `tests/test_member_suites_schema.py`.
- **Owner:** Member 2.
- **Behaviour:** Verifies `2.2`/`2.4` stopped by `"Ownership"` (`403`) and `2.5` stopped by `"Rate Limiter"` (`429`), while `veh02` ECU count stays `0` on IDOR.
- **Tests to write first:** `tests/test_member_suites_schema.py::test_member2_suite_pass_and_layer_mismatch_fails`.
- **Acceptance criteria:** `.\.venv\Scripts\python.exe run_member2_suite.py` exits `0` and generates `results/member2.csv`.
- **Verify command:** `.\.venv\Scripts\python.exe run_member2_suite.py; .\.venv\Scripts\python.exe -m pytest tests/test_member_suites_schema.py -k member2 -v`
- **Commit message:** `test(m2): add run_member2_suite.py for IDOR and API-abuse CSV evidence`

### Step 12 — Member 3 Suite Runner & CSV (`run_member3_suite.py`)
- **Goal:** Build Member 3's repeatable suite (`3.1`–`3.5`) running through real M5 `VehicleNetwork` and checking `expected_layer` (`"TCU Replay Store"`, `"TCU/SMS Validator"`) + ECU `execution_count`.
- **Files created/edited:** Create `run_member3_suite.py`; update `tests/test_member_suites_schema.py`.
- **Owner:** Member 3.
- **Behaviour:** Uses `CommandTap` replay against live `tcu_gateway.Gateway -> VehicleTelemetryBridge -> VehicleNetwork`, verifying `ecu.execution_count == 2` (vulnerable) vs `1` (secured) and writing `results/member3.csv`.
- **Tests to write first:** `tests/test_member_suites_schema.py::test_member3_suite_pass_and_layer_mismatch_fails`.
- **Acceptance criteria:** `.\.venv\Scripts\python.exe run_member3_suite.py` exits `0` and writes `results/member3.csv`.
- **Verify command:** `.\.venv\Scripts\python.exe run_member3_suite.py; .\.venv\Scripts\python.exe -m pytest tests/test_member_suites_schema.py -k member3 -v`
- **Commit message:** `test(m3): add run_member3_suite.py backed by real M5 ECU execution counts`

### Step 13 — Member 4 Suite Runner & CSV (`run_member4_suite.py`)
- **Goal:** Build Member 4's repeatable suite (`4.1`–`4.4`) driving `SMSEmulator` into live `VehicleNetwork` with `expected_layer` (`"TCU/SMS Validator"`) writing `results/member4.csv`.
- **Files created/edited:** Create `run_member4_suite.py`; update `tests/test_member_suites_schema.py`.
- **Owner:** Member 4.
- **Behaviour:** Demonstrates forged sender unlocking real ECU in vulnerable mode and rejected cleanly (`count == 0`) in secured mode.
- **Tests to write first:** `tests/test_member_suites_schema.py::test_member4_suite_pass_and_layer_mismatch_fails`.
- **Acceptance criteria:** `.\.venv\Scripts\python.exe run_member4_suite.py` exits `0` and generates `results/member4.csv`.
- **Verify command:** `.\.venv\Scripts\python.exe run_member4_suite.py; .\.venv\Scripts\python.exe -m pytest tests/test_member_suites_schema.py -k member4 -v`
- **Commit message:** `test(m4): add run_member4_suite.py with live ECU verification and CSV export`

### Step 14 — Member 6 Missing Tests & Suite Runner (`run_member6_suite.py`)
- **Goal:** Create the missing Member 6 tests (`test_member6_telemetry.py`, `test_member6_api.py`) and `run_member6_suite.py` (`6.1`–`6.4`) with `expected_layer` (`"Telemetry Validator"`) writing `results/member6.csv` and `results/member6_events.jsonl`.
- **Files created/edited:** Create `tests/test_member6_telemetry.py`, `tests/test_member6_api.py`, `run_member6_suite.py`; update `tests/test_member_suites_schema.py`.
- **Owner:** Member 6.
- **Behaviour:** Exercises real `VehicleNetwork` + `TelemetryTestAdapter` tampering/replay and verifies last-verified-state retention in secured mode (`6.1`–`6.4`).
- **Tests to write first:** All tests in `tests/test_member6_telemetry.py` and `tests/test_member6_api.py`.
- **Acceptance criteria:** `pytest tests/test_member6_*.py -v` passes 100%; `python run_member6_suite.py` exits `0`.
- **Verify command:** `.\.venv\Scripts\python.exe -m pytest tests/test_member6_telemetry.py tests/test_member6_api.py -v; .\.venv\Scripts\python.exe run_member6_suite.py`
- **Commit message:** `test(m6): add Member 6 telemetry/monitoring tests and run_member6_suite.py`

### Step 15 — Cross-Member End-to-End Integration & 7 Layer-Attribution Mutation Tests
- **Goal:** Verify all 7 attacks, normal operation, two-vehicle isolation, `test_id` tracing, and **7** single-layer mutation checks in `tests/test_e2e_integration.py` (plus ensure `run_member5_suite.py` maintains consistent `expected_layer` naming).
- **Files created/edited:** Create `tests/test_e2e_integration.py`.
- **Owner:** Integration Lead & All Members.
- **Behaviour:** Tests assert on actual ECU states, per-vehicle `execution_count`, HTTP codes, gateway stats, and `SecurityEvent` `(component, reason)` attribution. The 7 mutation tests each disable/break one defence layer and verify the corresponding suite evaluator returns `FAIL`.
- **Tests to write first:** `tests/test_e2e_integration.py` (normal + 7 attacks in both modes + 7 mutation tests listed in Section 7).
- **Acceptance criteria:** All E2E and 7 mutation tests pass.
- **Verify command:** `.\.venv\Scripts\python.exe -m pytest tests/test_e2e_integration.py -v`
- **Commit message:** `test(integration): add cross-member E2E tests and 7 layer-attribution mutation tests`

### Step 16 — Unified `run_all.py`, Aggregator Tests, Evidence Capture, & Regression
- **Goal:** Wire `run_all.py`, test `monitoring.results_table` directly (without invoking `run_all.py` from pytest), generate `results/consolidated.csv`, update `README.md`, and run complete regression.
- **Files created/edited:** Create `run_all.py`, `tests/test_results_table.py`; edit `README.md`; regenerate `results/member1..6.csv`, `results/consolidated.csv`, `results/pytest_full.txt`.
- **Owner:** All (Member 6 owns aggregator & dashboard verification).
- **Behaviour:** `run_all.py` orchestrates all 6 member suites in isolated environments, runs `monitoring.results_table.write_consolidated`, prints the table, and exits nonzero if any suite fails. `tests/test_results_table.py` unit-tests `collect_results` and `write_consolidated` directly using synthetic temp CSV files (no subprocess call to `run_all.py`).
- **Tests to write first:** `tests/test_results_table.py::test_collect_results_sorts_and_merges_six_members`, `test_incompatible_csv_columns_skipped`.
- **Acceptance criteria:** `python run_all.py` exits `0`; `results/consolidated.csv` contains observed rows from `M1`–`M6`; `pytest tests/ -v` and `unittest discover -s tcu-gateway/tests -v` pass with 0 errors.
- **Verify command:** `.\.venv\Scripts\python.exe run_all.py; .\.venv\Scripts\python.exe -m pytest tests/ -v | Out-File -FilePath results\pytest_full.txt -Encoding utf8; .\.venv\Scripts\python.exe -m unittest discover -s tcu-gateway/tests -v`
- **Commit message:** `feat(suite): add run_all.py, aggregator tests, consolidated evidence, and unified README`

---

## 8. Integration Test Suite

### End-to-End Test Matrix

| Test ID | Attack / Flow | Mode | Input | Starting State | Expected Result (Observable) | `expected_layer` | File |
|---|---|---|---|---|---|---|---|
| **E2E-1.1/1.2** | Normal login & unlock | Secured | Valid `alaina` login + `POST /vehicle/veh01/command {unlock}` | Logged out; `veh01` `locked`, `count=0`, `speed=0` | `200`, `ecu.state=="unlocked"`, `execution_count==1`, telemetry `seq==2` `"unlocked"` | `N/A (Allowed)` | `tests/test_e2e_integration.py` |
| **E2E-1.3** | Expired token | Vuln / Sec | Unlock with token expired (`TestClock += ttl + 1`) | Logged in; `veh01` `locked`, `count=0` | Vuln: `200`, `unlocked`, `count=1`. Sec: `401` (`token_expired`), `locked`, `count=0` | `"TokenAuth"` | `tests/test_sessions.py`, `run_member1_suite.py` |
| **E2E-1.4** | Revoked token | Vuln / Sec | `POST /logout`, then reuse same token to unlock | Logged in; `veh01` `locked`, `count=0` | Vuln: `200`, `unlocked`, `count=1`. Sec: `401` (`token_revoked`), `locked`, `count=0` | `"TokenAuth"` | `tests/test_sessions.py`, `run_member1_suite.py` |
| **E2E-2.2/2.4** | IDOR read & unlock | Vuln / Sec | `alaina` calls `GET /vehicle/veh02/status` & `POST /vehicle/veh02/command` | `alaina` logged in; `veh02` `locked`, `count=0` | Vuln: `200`, reads/unlocks `veh02` (`count=1`). Sec: `403` (`not_owner`), `veh02` `locked`, `count=0` | `"Ownership"` | `tests/test_cloud_authorization.py`, `run_member2_suite.py` |
| **E2E-2.5** | API abuse burst | Vuln / Sec | 50 rapid requests from `alaina` within 60s (`10/min` limit) | Logged in; `veh01` `locked` | Vuln: `50x 200`. Sec: `10x 200`, `40x 429` (`rate_limited`) | `"Rate Limiter"` | `tests/test_cloud_authorization.py`, `run_member2_suite.py` |
| **E2E-3.2** | Cloud replay | Vuln / Sec | Capture `C1` at `CommandTap`, replay identical `C1` at `CommandTap` | `veh01` `locked`, `count=0` | Vuln: `count==2`. Sec: 2nd rejected (`duplicate_command`), `count==1` | `"TCU Replay Store"` | `tests/test_tcu_to_can_wiring.py`, `run_member3_suite.py` |
| **E2E-4.2/4.3** | SMS spoofing | Vuln / Sec | Spoofed owner `"UNLOCK veh01"` (`4.2`) or wrong HMAC (`4.3`) via `SMSEmulator` | `veh01` `locked`, `count=0` | Vuln (`4.2`): unlocks (`count=1`). Sec: rejected (`invalid_json`/`bad_hmac`), `locked`, `count=0` | `"TCU/SMS Validator"` | `tests/test_sms_integration.py`, `run_member4_suite.py` |
| **E2E-5.1/5.2** | CAN injection | Vuln / Sec | `RogueNode` on `diagnostic` injects `0x2A0` unlock (speed `0` or `60`) | `veh01` `locked`, `count=0` | Vuln: unlocks (`count=1`). Sec: `no_route` drop, `0` `0x2A0` on `body`, `locked`, `count=0` | `"Gateway DROP"` | `run_member5_suite.py`, `tests/test_injection.py` |
| **E2E-5.4** | Moving interlock | Vuln / Sec | Legitimate `tcu_send(0x2A0, unlock)` at speed `60` | `veh01` `locked`, `speed=60`, `count=0` | Vuln: unlocks (`count=1`). Sec: gateway forwards, ECU `speed_nonzero`, `locked`, `count=0` | `"Interlock reject"` | `run_member5_suite.py`, `tests/test_e2e_integration.py` |
| **E2E-6.2/6.3** | Telemetry tamper & replay | Vuln / Sec | `alter_next(door="unlocked")` (`6.2`); `replay_next(seq=1)` (`6.3`) | `veh01` `locked`, verified cloud `"locked"` | Vuln: cloud shows `"unlocked"` while `ecu=="locked"`. Sec: `bad_hmac` / `stale_sequence`, cloud retains `"locked"` | `"Telemetry Validator"` | `run_member6_suite.py`, `tests/test_member6_telemetry.py` |
| **E2E-L1** | Multi-vehicle & post-attack legitimate | Secured | `chris` unlocks `veh02` + `alaina` unlocks `veh01` after all 7 attacks | Both vehicles isolated | `veh02` unlocks (`count=1`), `veh01` unaffected, valid `alaina` flow succeeds | `N/A (Allowed)` | `tests/test_e2e_integration.py` |

### Seven Layer-Attribution Mutation Tests (`tests/test_e2e_integration.py`)
1. **`test_mutation_token_check_disabled_fails`:** `SessionStore.secure = False` on `1.3`/`1.4` -> stale token unlocks door (`count=1`) -> M1 suite row evaluates `FAIL`.
2. **`test_mutation_ownership_check_disabled_fails`:** Ownership check bypassed on `2.4` -> `alaina` unlocks `veh02` (`200`, `count=1`) -> M2 suite row evaluates `FAIL`.
3. **`test_mutation_rate_limiter_disabled_fails`:** Rate limiter disabled on `2.5` -> 50 rapid requests all return `200` (`0x 429`) -> M2 suite row evaluates `FAIL`.
4. **`test_mutation_tcu_replay_disabled_fails`:** `Store.reserve` bypassed (`Gateway.secure=False`) on `3.2` -> replayed `C1` increments `ecu.execution_count` to `2` -> M3 suite row evaluates `FAIL`.
5. **`test_mutation_sms_auth_disabled_fails`:** SMS HMAC validation bypassed (`Gateway.secure=False` / legacy trust) on `4.2`/`4.3` -> forged SMS unlocks ECU -> M4 suite row evaluates `FAIL`.
6. **`test_mutation_gateway_broken_fails`:** Routing policy forwards `diagnostic -> body` `0x2A0` on `5.2` (while ECU interlock still holds at speed `60`, keeping door `locked`/`count=0`) -> M5 suite row evaluates `FAIL` because `observed_layer == "Interlock reject"` != `expected_layer == "Gateway DROP"`. *(Note: M5's existing `test_suite_row_fails_when_interlock_broken_on_tcu_moving` in `tests/test_suite_runner.py` additionally guards `5.4`.)*
7. **`test_mutation_telemetry_check_disabled_fails`:** `TelemetryValidator.secure = False` on `6.2` -> tampered telemetry overwrites cloud view to `"unlocked"` -> M6 suite row evaluates `FAIL`.

---

## 9. Consolidated Results Table and Evidence

- **Schema:** Exact 7 columns (`monitoring/results_table.py:8`): `test_id,attack,owner,mode,input,observed_outcome,pass_fail` (with `observed_outcome` encoding `observed_layer (reason)` and concrete ECU/HTTP metrics, e.g. `Rate Limiter (rate_limited); 10x 200, 40x 429`).
- **Generation:** `run_all.py` runs `run_member1_suite.py` .. `run_member6_suite.py` sequentially against clean temporary states, then invokes `monitoring.results_table.write_consolidated("results")` to produce `results/consolidated.csv` and serves it on `GET /monitor/results`.
- **Report Evidence Artifacts:**
  - Automated: `results/consolidated.csv`, `results/member1.csv`..`results/member6.csv`, `results/pytest_full.txt`, `results/tcu_gateway_rerun.txt`, `results/member6_events.jsonl`.
  - Manual: Architecture figure (`docs/architecture.png`), Driver UI screenshots (`docs/screenshots/ui_*.png`: login, vehicle selector, unlock/status, logout, `401`/`403`/`429` feedback), and Monitoring Dashboard screenshots (`docs/screenshots/monitor_*.png`: verified status, live events, consolidated results table).

---

## 10. Team Coordination

### Per-Member Ownership & Merge Policy

| Member | Owns / Modifies | Must Not Touch | Provides & Stage |
|---|---|---|---|
| **M1** | `cloud_api/static/index.html`, `cloud_api/sessions.py`, `run_member1_suite.py`, `tests/test_sessions.py`, `testing/lab_fixtures.py` | `vehicle_net/`, `shared/`, `tcu_gateway` crypto, `telemetry_validator.py` | Multi-vehicle UI, `results/member1.csv`, UI screenshots (Stage 2–5). |
| **M2** | `cloud_api/rate_limiter.py`, ownership & `/vehicles` routes in `cloud_api/app.py`, `tests/test_cloud_authorization.py`, `run_member2_suite.py`, `api/DEPRECATED.md` | `vehicle_net/`, `shared/can_frame.py`, `tcu_gateway/protocol.py` | Per-user `10/min` limiter, new IDOR/abuse tests, `results/member2.csv` (Stage 2–5). |
| **M3** | `tcu-gateway/tcu_gateway/gateway.py` (Step 2 `Store.__init__` fix, 7-field events & `test_id`), `tcu-gateway/docs/INTEGRATION.md`, `run_member3_suite.py` | `vehicle_net/routing_policy.json`, `vehicle_net/door_ecu.py`, `shared/can_frame.py` | Fixed SQLite `Store`, real `Gateway` integration, `results/member3.csv` (Stage 2–5). |
| **M4** | `tcu-gateway/tcu_gateway/sms.py`, `/sms/send` route in `cloud_api/app.py`, `tests/test_sms_integration.py`, `run_member4_suite.py` | `vehicle_net/`, M3 validation rules (reuse via `Gateway`) | Live SMS path into shared `Gateway` + `VehicleNetwork`, `results/member4.csv` (Stage 2–5). |
| **M5** | `shared/`, `vehicle_net/`, `testing/scenarios.py` (`V001`->`veh01`/`veh02`), `tests/test_*.py`, `run_member5_suite.py` | `cloud_api/sessions.py`, `tcu_gateway/protocol.py`, `telemetry_validator.py` | Stable CAN bus/ECU, `results/member5.csv` (Stage 5 alignment only). |
| **M6** | `monitoring/*`, `tests/test_member6_*.py`, `tests/test_results_table.py`, `run_member6_suite.py`, `config.py`, `run_all.py` | `shared/can_frame.py` IDs/bytes, `vehicle_net/routing_policy.json`, `tcu_gateway` crypto | M6 `VehicleTelemetryBridge` handoff, missing M6 tests, `consolidated.csv`, monitor screenshots (Stage 4–5). |

**Branch & Merge Gate:** Single `integration` target branch; owner review required for shared files (`cloud_api/app.py`, `monitoring/vehicle_bridge.py`); merges require `0` errors across `pytest tests/ -v` and `unittest discover -s tcu-gateway/tests -v`.

---

## 11. Risks, Assumptions, and Open Items

- **Risks:** Windows SQLite locks (fixed in Step 2 via `closing()`), downstream layer masking broken upstream defences (prevented by `expected_layer` + 7 mutation tests), wall-clock staleness flakiness (prevented by injected `TestClock` in suites + on-demand speed broadcast in interactive UI), dual-API drift (resolved by `api/DEPRECATED.md`).
- **Assumptions (`[Assumed]`):**
  1. Team adopts `Python 3.14.8` (3.10+ compatible) + Flask as the single runtime stack (`cloud_api/`), retiring Node `api/`.
  2. Phone app runs in a local browser at `http://127.0.0.1:5001/`.
  3. All traffic runs in-process or over localhost HTTP without real cellular/CAN hardware or TLS certs.
  4. Simulated `battery=85` in `monitoring/vehicle_bridge.py:39` fulfills the optional battery telemetry field when labelled simulated.
  5. Exact submission deadlines remain TBD pending course schedule review.
- **Open Decisions (Proposed Defaults):** Common language = Python/Flask (`api/` deprecated); Phone UI = browser page (`cloud_api/static/index.html`); Secrets = runtime `secrets.token_bytes(32)` per vehicle/purpose + `testing/lab_fixtures.py` for demo logins; Clocks = `TestClock` in tests, `time.time` in interactive server; Speed ID/staleness = `0x1F0` / `1.0s`; M6 vs M3 overlap = retain both HMACs with M6 emphasizing state retention & freshness (per plan recommendation); `tcu-gateway/docs/INTEGRATION.md` = updated to finalized `0x2A0` handoff.

---

## 12. Definition of Done

Mapped 1-to-1 to `local_instructions/Connected_Vehicle_Group_Project_Plan.md`:

- [ ] Normal command path (`login` -> `cloud` -> `tcu` -> `gateway 0x2A0` -> `ECU` unlock/lock) updates ECU state and increments per-vehicle `execution_count` by `1`.
- [ ] Normal telemetry path (`ECU 0x2A1` -> `gateway` -> `VehicleTelemetryBridge` -> `TelemetryValidator`) updates `/vehicle/<vid>/status` and `/monitor/status`.
- [ ] Live SMS path routes through `SMSAdapter` -> shared `tcu_gateway.Gateway` -> `VehicleNetwork.tcu_send`.
- [ ] Two isolated accounts (`alaina`/`veh01`, `chris`/`veh02`) verified with distinct keys, networks, replay stores, and telemetry.
- [ ] Attack 1 (`1.3`, `1.4` Expired/Revoked Token): vulnerable executes (`200`), secured rejected at `"TokenAuth"` (`401`, count `0`).
- [ ] Attack 2 (`2.2`, `2.4` IDOR): vulnerable accesses `veh02`, secured rejected at `"Ownership"` (`403`, `veh02` count `0`).
- [ ] Attack 3 (`3.2` Cloud Replay via `CommandTap`): vulnerable executes twice (`count==2`), secured rejected at `"TCU Replay Store"` (`duplicate_command`, `count==1`).
- [ ] Attack 4 (`4.2`, `4.3` SMS Spoof): vulnerable executes (`count==1`), secured rejected at `"TCU/SMS Validator"` (`locked`, `count==0`).
- [ ] Attack 5 (`5.1`, `5.2`, `5.4` CAN Injection & Interlock): diagnostic `0x2A0` stopped by `"Gateway DROP"` (`0` frames on `body`); moving TCU unlock stopped by `"Interlock reject"` (`speed_nonzero`); parked TCU unlock succeeds (`count==1`).
- [ ] Attack 6 (`6.2`, `6.3` Telemetry Tamper/Replay): vulnerable corrupts cloud view; secured rejected by `"Telemetry Validator"`, retaining last verified state.
- [ ] Supporting Test (`2.5` API Abuse): vulnerable returns `50x 200`; secured stopped by `"Rate Limiter"` (`10x 200`, `40x 429`).
- [ ] Legitimate requests still succeed in secured mode after every attack test.
- [ ] All **7** single-layer mutation tests fail their corresponding suite rows as expected.
- [ ] Deliverables complete & tracked: `run_all.py`, `run_server.py`, unified `README.md`, `docs/architecture.png`, `results/member1..6.csv`, `results/consolidated.csv`, `results/pytest_full.txt`, `results/tcu_gateway_rerun.txt`, manual UI & monitor screenshots, and report.
