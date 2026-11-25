# End-to-End Integration Plan — Connected Vehicle Cybersecurity Testbed

**Branch Audited:** `integration` (HEAD `6f9d0b2`)  
**Document Path:** `docs/integration_plan.md`  
**Scope:** Full 6-member repository audit, integration architecture, defect inventory, step-by-step fix/build order, integration & mutation test plan, consolidated results specification, and team coordination rules.  
**Important Policy:** Per the project plan (`local_instructions/Connected_Vehicle_Group_Project_Plan.md`), every result is framed as an observed test outcome under defined testbed conditions, never as a universal security guarantee. Member 5's finalized design decisions (segments `telematics`/`diagnostic`/`body`, frame IDs `0x2A0`/`0x2A1`/`0x1F0`, routing allowlist, default deny, `VehicleNetwork.tcu_send`, and the `SecurityMode` conditional sites documented in `docs/member5_design_and_decisions.md`) are preserved unchanged.

---

## 1. Current State Report (Observed)

### Per-Member Status Table

| Member | Assignment Summary (Plan) | Exists in Merged Code (`integration`) | What Runs | What Fails / Missing | Evidence File |
|---|---|---|---|---|---|
| **M1 — Driver App & Sessions** | Phone-style UI, login/logout, status & lock/unlock controls, expired/revoked token tests | `cloud_api/static/index.html`, `cloud_api/sessions.py` (`SessionStore`), `cloud_api/app.py`, `run_server.py`, `tests/test_sessions.py` | `[Read from code]` Static HTML and `SessionStore` token hashing/expiry/revocation logic exist. | `[Observed]` Cannot execute: `python -m unittest tests.test_sessions -v` and `python run_server.py --mode secured` fail with `ModuleNotFoundError: No module named 'flask'`. `[Read from code]` `cloud_api/static/index.html:38` hardcodes `const VEHICLE = 'veh01'` so `chris` (`veh02`) cannot control `veh02`. No `results/member1.csv`. | `results/integration_baseline_member1_sessions.txt`, `results/integration_baseline_run_server.txt`, `results/integration_baseline_pytest.txt` |
| **M2 — Cloud API & Authorization** | `/login`, `/status`, `/command`, 2 users & 2 vehicles, IDOR attack & ownership checks, bounded rate limiter & API-abuse test | **Two disconnected APIs:**<br>1. `api/` (Node.js/Express: `server.js`, `routes/*.js`, `middleware/*.js`, `data/*.js`, 758 tracked `node_modules` files)<br>2. `cloud_api/app.py` (Python/Flask with M1 sessions + M6 hooks) | `[Observed]` Starting `api/server.js` with manual `JWT_SECRET` serves `/api/login` (`user1`/`password1`), returns `403` on IDOR `GET /api/vehicles/102/status`, and returns `200 {"success":true,"message":"Command forwarded"}` on `POST /api/vehicles/101/command`. | `[Observed]` `npm --prefix api test` exits `1` (`"Error: no test specified"`). `node api/server.js` crashes out-of-the-box (`JWT_SECRET is not defined`). `POST /api/vehicles/101/command` hits `// TCU NEEDED` stub and leaves `doorLocked: true`. `api/` has no vulnerable mode, no `/logout`, incompatible IDs (`101`/`102`, `user1`/`user2`), and `30/min` IP rate limit (`10/min` per user required). `cloud_api/app.py` has **no** rate limiter and **no** API-abuse test. No `results/member2.csv`. | `results/integration_baseline_member2_npm_test.txt`, `results/integration_baseline_member2_server_crash.txt`, `results/integration_baseline_member2_e2e.txt` |
| **M3 — TCU Gateway & Replay** | Cloud/SMS validation (HMAC, timestamp, atomic replay ID store), build plain CAN frame, call `VehicleNetwork.tcu_send`, evidence via M5 execution count | `tcu-gateway/tcu_gateway/` (`protocol.py`, `gateway.py`, `demo.py`), `tcu-gateway/tests/test_gateway.py`, `tcu-gateway/evidence/*`; obsolete `cloud_api/gateway_stub.py` still present | `[Observed]` With `PYTHONPATH=".;tcu-gateway"`, `tcu_gateway.Gateway` routes via `VehicleTelemetryBridge` to Member 5's `VehicleNetwork` (`AFTER_ECU_STATE: {'veh01': 'unlocked'} EXEC_COUNT: 1`). | `[Observed]` `unittest discover -s tcu-gateway/tests -v` reports `FAILED (errors=29)` on Windows (`PermissionError: [WinError 32]` in `TemporaryDirectory` cleanup because `Store.__init__` leaves SQLite connection open). `tcu_gateway.demo.run` crashes identically on Windows. `[Read from code]` Without `PYTHONPATH`, `cloud_api/app.py:8-11` silently falls back to `cloud_api/gateway_stub.py`. `tcu_gateway/gateway.py:122-124` outputs a dict (`can_id=0x101`, `data_hex='01'/'00'`) instead of calling `tcu_send(CanFrame(0x2A0, ...))`. `cloud_api/app.py:40` hardcodes `secure=True` on `Gateway`, preventing vulnerable-mode replay testing. No `results/member3.csv`. | `results/integration_baseline_member3_4_tests.txt`, `results/integration_baseline_member3_demo.txt`, `results/integration_baseline_tcu_bridge_probe.txt` |
| **M4 — SMS Entry & Spoofing** | Local SMS emulator + parser forwarding into M3 common validator, forged-sender attack in both modes | `tcu-gateway/tcu_gateway/sms.py` (`SMS`, `SMSAdapter`, `SMSEmulator`, `make_sms_text`), `sms_demo.py`, `tcu-gateway/tests/test_sms.py` | `[Observed]` All 16 tests in `tcu-gateway/tests/test_sms.py` pass (`results/integration_baseline_member3_4_tests.txt`) and `tcu_gateway.sms_demo.run` passes (`results/integration_baseline_member4_sms_demo.txt`). | `[Read from code]` Completely isolated from `cloud_api/`, `monitoring/`, and `vehicle_net/` (only calls `SimulatedECU` stub in demos/tests). No live endpoint/bridge into shared `VehicleNetwork`. `SMSAdapter._done` emits partial event dict `{time, component, sender, outcome, reason}` missing `test_id`, `vehicle_id`, `action`. No `results/member4.csv`. | `results/integration_baseline_member3_4_tests.txt`, `results/integration_baseline_member4_sms_demo.txt` |
| **M5 — CAN Segmentation & ECU** | 3-segment CAN bus, `CentralGateway` default deny (`0x2A0`, `0x2A1`, `local_ids: 0x1F0`), `DoorLockECU` speed interlock + `execution_count`, `RogueNode`, suite runner | `shared/`, `vehicle_net/`, `attacks/rogue_node.py`, `testing/`, `tests/test_*.py` (9 M5 test files), `run_member5_suite.py` | `[Observed]` `pytest tests/ --ignore=tests/test_sessions.py -v`: `114 passed in 0.17s`. `python run_member5_suite.py`: `ALL PASSED` (8 rows written to `results/member5.csv`). | `[Observed]` Full `pytest tests/ -v` fails collection (`1 error` in `tests/test_sessions.py` due to missing `flask`). `[Read from code]` Live `VehicleTelemetryBridge` hardcodes `speed=0` (`network.speed_sender.broadcast()` at `vehicle_bridge.py:73`), so live app cannot demonstrate moving interlock (`5.4`). | `results/integration_baseline_pytest.txt`, `results/integration_baseline_pytest_no_flask.txt`, `results/integration_baseline_member5_suite.txt` |
| **M6 — Telemetry & Monitoring** | Status return path, HMAC + sequence telemetry validator, tamper adapter, shared `EventJournal` dashboard, consolidated results table | `monitoring/` (`telemetry_validator.py`, `telemetry_adapter.py`, `vehicle_bridge.py`, `dashboard.py`, `results_table.py`, `static/dashboard.html`), edits to `cloud_api/app.py` | `[Observed]` `python -m monitoring.results_table` outputs `Wrote results\consolidated.csv (8 observed rows)`. Direct Python probe confirms `VehicleTelemetryBridge` updates `TelemetryValidator` sequence `1 -> 2` (`unlocked`). | `[Read from code]` `run_member6_suite.py`, `tests/test_member6_*.py`, and `results/member6.csv` are **absent** (`MEMBER6_TEAM_HANDOFF.md:48-54`). Live `/monitor` route cannot start due to missing `flask`. `battery=85` is hardcoded simulated. Uses real `time.time()` via `_LiveClock`. Only M5 rows exist in `consolidated.csv`. | `results/integration_baseline_member6_results_table.txt`, `results/integration_baseline_tcu_bridge_probe.txt` |

### Repository-Level Problems (Observed & Read from Code)

1. **Dual Conflicting Cloud APIs & Mixed Languages `[Read from code]`:** `api/` (Node.js/Express, port `3000`, JWT, `user1`/`user2`, vehicles `101`/`102`) and `cloud_api/` (Python/Flask, port `5001`, bearer tokens in `SessionStore`, `alaina`/`chris`, vehicles `veh01`/`veh02`) implement overlapping endpoints with incompatible authentication, schemas, and ports.
2. **Tracked `node_modules` `[Observed]`:** `git ls-files api/node_modules` shows **758** dependency files committed directly into Git.
3. **Missing Runtime Dependency & Packaging `[Observed]`:** `flask` (listed in `requirements.txt`) is not installed in the active Python 3.14 interpreter (`results/integration_baseline_pytest.txt`). Meanwhile `tcu-gateway/tcu_gateway/` lives under a hyphenated subdirectory with no `pyproject.toml`/`setup.py`, so Python cannot import `tcu_gateway` without manually setting `PYTHONPATH`.
4. **Silent Stub Fallback `[Read from code]`:** `cloud_api/app.py:8-11` catches `ImportError` on `tcu_gateway` and silently substitutes `cloud_api/gateway_stub.py`, which lacks timestamp checks, `source_mismatch` validation, SQLite persistence, and uses a different HMAC canonical format.
5. **Windows SQLite File-Locking Bug `[Observed]`:** `tcu-gateway/tcu_gateway/gateway.py:25-32` uses `with self.connect() as db:` in `Store.__init__`, which commits without closing the connection, causing 29 test errors and `demo.py` crashes on Windows (`PermissionError: [WinError 32]`).
6. **Hardcoded Ports, Paths, and Unseeded Secrets `[Read from code]`:** `api/routes/authRoutes.js:4-7` and `api/middleware/auth.js:2-5` throw immediately if `JWT_SECRET` is unset (no `.env.example` or config bootstrap); `cloud_api/app.py:24` defaults to `state.sqlite` in the working directory; `run_server.py:9` hardcodes port `5001`; `api/server.js:5` hardcodes port `3000`; plaintext passwords exist in `cloud_api/app.py:20` and `api/data/user.js:4-10`.
7. **Gitignore Masking Deliverables `[Read from code]`:** `results/.gitignore` ignores `*.txt` and `*.csv` (requiring `git add -f` for committed evidence logs).

---

## 2. Integration Map

### Current Merged Architecture vs. Target End-to-End Architecture

```mermaid
flowchart LR
    subgraph CurrentBroken["Current Merged State (Disconnected / Partial)"]
        UI1["Phone UI (cloud_api/static/index.html, veh01 hardcoded)"] --> Flask["cloud_api/app.py:5001 (Flask missing in env)"]
        Flask -->|"ImportError fallback"| Stub["cloud_api/gateway_stub.py (No TS/SQLite check)"]
        Flask -->|"PYTHONPATH only, secure=True hardcoded"| M3GW["tcu_gateway.Gateway (can_id 0x101 dict)"]
        M3GW --> Bridge["monitoring/vehicle_bridge.py (speed=0 hardcoded)"]
        Bridge --> M5Net["VehicleNetwork.tcu_send (0x2A0/0x2A1/0x1F0)"]
        Express["api/server.js:3000 (Node.js M2)"] -->|"// TCU NEEDED stub"| DeadEnd["No TCU / No ECU"]
        SMS["tcu_gateway/sms.py (M4)"] --> SimECU["SimulatedECU stub (isolated)"]
    end

    subgraph TargetIntegrated["Target Integrated System (Single Config & Process)"]
        UI2["Phone UI (/) Multi-vehicle"] --> API2["Unified Cloud API (cloud_api/app.py) + Ownership + RateLimit + /sms"]
        SMS2["SMS Emulator (/sms or SMSEmulator)"] --> SMSAdp["SMSAdapter (shared Store & clock)"]
        API2 -->|"Signed Cloud Cmd"| TCU2["Real tcu_gateway.Gateway (mode-aware, shared SQLite Store)"]
        SMSAdp -->|"Wire JSON / Legacy SMS"| TCU2
        TCU2 -->|"CanFrame 0x2A0 via tcu_send"| VN2["VehicleNetwork per vehicle (veh01, veh02)"]
        VN2 -->|"0x2A1 status"| Bridge2["VehicleTelemetryBridge -> TelemetryPublisher"]
        Bridge2 -->|"TelemetryTestAdapter"| TV2["TelemetryValidator -> Cloud /status & /monitor/status"]
        API2 & TCU2 & SMSAdp & VN2 & TV2 -->|"7-field SecurityEvent"| EJ2["EventJournal -> /monitor/events"]
        M1_6["Member 1-6 Suites"] -->|"results/member*.csv"| RT2["monitoring.results_table -> results/consolidated.csv"]
    end
```

### Component-by-Component Connection Audit

| Connection | Caller -> Callee | Exact Endpoint / Function | Message Fields | Wired Today? | Mocked / Stubbed | Broken / Mismatched |
|---|---|---|---|---|---|---|
| **1. Phone App -> Cloud API** | `cloud_api/static/index.html` -> `cloud_api/app.py` (or `api/server.js`) | `POST /login`, `POST /logout`, `GET /vehicle/<vid>/status`, `POST /vehicle/<vid>/command` | `{username, password}` -> `{token, expires_at}`; `{action}` + `Bearer <token>` | Partially wired to Flask (`cloud_api/app.py`); completely disconnected from Express (`api/server.js` uses `/api/login`, `/api/vehicles/:id/status`) | `api/routes/vehicleRoutes.js` mocks door state in `api/data/vehicles.js` | **Broken:** `flask` missing; `index.html` hardcodes `VEHICLE = 'veh01'` (cannot operate `veh02`); `api/` has no `/logout` or `cloud_api` compatibility. |
| **2. Cloud API -> TCU** | `cloud_api/app.py::command` -> `tcu_gateway.Gateway.handle` (or `gateway_stub.Gateway`) | `gw.handle(make_command(vid, key, ts, action=action))` | `{version, vehicle_id, command_id, action, timestamp, source, key_id, hmac}` | Fallback-wired (`try/except ImportError`) | `cloud_api/gateway_stub.py` used whenever `PYTHONPATH` omits `tcu-gateway` | **Broken:** `cloud_api/app.py:40` hardcodes `secure=True`; `gateway_stub.py` omits `b'TCU-COMMAND-V1\n'` HMAC prefix, timestamp check, and `source_mismatch`; `api/routes/vehicleRoutes.js:19` does nothing (`// TCU NEEDED`). |
| **3. SMS Emulator -> TCU** | `tcu_gateway.sms.SMSEmulator` -> `SMSAdapter.receive` -> `Gateway.handle_wire` / `handle` | `sms.send(sender, text)` -> `gw.handle_wire(raw, ingress='sms')` | Secured: JSON string `{version, vehicle_id, command_id, action, timestamp, source='sms', key_id, hmac}`; Vulnerable: `UNLOCK veh01` + `sender` | Wired inside `tcu-gateway/` standalone tests only | Uses `SimulatedECU` in `tcu_gateway/tests/test_sms.py` and `sms_demo.py` | **Broken end-to-end:** Not wired to live `VehicleNetwork`, `cloud_api`, shared `Store`, or 7-field `EventJournal`. |
| **4. TCU -> `VehicleNetwork.tcu_send`** | `tcu_gateway.Gateway.handle` -> `self.sink(frame)` -> `monitoring.vehicle_bridge.VehicleTelemetryBridge.__call__` -> `VehicleNetwork.tcu_send` | `self.sink(frame)` -> `network.tcu_send(door_command(...))` | M3 emits dict `{vehicle_id, command_id, action, counter, can_id: 0x101, data_hex}`; M5 expects `CanFrame(0x2A0, [action, 0x00, origin], trace=...)` | Indirectly bridged only inside `cloud_api` via M6's `VehicleTelemetryBridge` | `tcu_gateway.SimulatedECU` in M3/M4 tests; `FakeTcu`/`RecordingBus` in M5 tests | **Mismatch:** M3 still outputs `can_id=0x101` dict (`tcu_gateway/gateway.py:124`) and never imports `shared/can_frame.py` or calls `VehicleNetwork.tcu_send` directly. |
| **5. ECU & Gateway -> Telemetry & Dashboard** | `DoorLockECU` / `CentralGateway` -> `_CanStatusReceiver` -> `TelemetryPublisher` -> `TelemetryTestAdapter` -> `TelemetryValidator` -> `EventJournal` | `CanSegment` (`0x2A1`) -> `_CanStatusReceiver.on_frame` -> `TelemetryValidator.receive` & `EventJournal.emit` | Telemetry: `{vehicle_id, sequence, timestamp, door, battery, speed_kph, hmac}`; Event: `SecurityEvent(time, component, test_id, vehicle_id, action, outcome, reason)` | Wired in `monitoring/vehicle_bridge.py` (`PYTHONPATH=".;tcu-gateway"` probe verified) | `battery=85` simulated constant; `speed_kph=0` hardcoded before `tcu_send` | **Issues:** `_LiveClock` mixes `time.time()` with `SimClock`; nested event ordering (`gateway(route_0x2a1)` emits before `gateway(route_0x2a0)`); `speed` fixed at `0` in live bridge; `cloud_api` ignores ECU interlock rejection when returning HTTP `200`. |
| **6. Member Runners -> Results Table** | `run_member*.py` -> `results/member*.csv` -> `monitoring.results_table.collect_results` -> `monitoring/static/dashboard.html` | `python -m monitoring.results_table` / `GET /monitor/results` | 7 CSV columns: `test_id, attack, owner, mode, input, observed_outcome, pass_fail` | Only `results/member5.csv` is present & compatible | `tcu-gateway/evidence/*.csv` use incompatible 6-column schema | **Missing:** `results/member1.csv`–`member4.csv` and `member6.csv` do not exist. |

### Interface Mismatch Summary (`[Read from code]`)

- **Account & Vehicle IDs:** `cloud_api` & `tcu_gateway` & `monitoring` use `alaina`/`chris` and `veh01`/`veh02`; `api/` uses `user1`/`user2` and numeric `101`/`102`; Member 5 scenarios use `V001`.
- **Canonical HMAC Formats:** `tcu_gateway/protocol.py:38` uses `b'TCU-COMMAND-V1\n' + sorted compact JSON`; `cloud_api/gateway_stub.py:32` omits prefix and compact separators; `monitoring/telemetry_validator.py:25-29` signs `{vehicle_id, sequence, timestamp, door, battery, speed_kph}` with compact sorted ASCII JSON and no prefix.
- **CAN Frame Format:** `tcu_gateway/gateway.py:124` emits `can_id=0x101, data_hex='01'/'00'`; `shared/can_frame.py` uses `0x2A0` (3 bytes: `[action, 0x00, origin]`), `0x2A1` (1 byte), `0x1F0` (1 byte), and **no** auth bytes on CAN.
- **Timestamps:** M3 (`max_age=30, future_skew=5`) and M6 (`max_age_s=120, future_skew_s=5`) require integer Unix seconds; M5 uses float `SimClock` seconds (`SPEED_MAX_AGE_S = 1.0`).
- **Event Fields & Reason Strings:** `shared/security_events.py` specifies 7 fields `(time, component, test_id, vehicle_id, action, outcome, reason)`. M3 omits `test_id` and adds `command_id, source`; M4 omits `test_id, vehicle_id, action` and adds `sender`. Accepted reasons vary: `"allowed"` (M5 GW), `"accepted"` (M5 ECU), `"forwarded"` (M3 TCU), `"verified"` (M6 validator), `"login"`/`"logout"`/`"unlock"` (M1/M2 Cloud API).
- **Rate Limit & Status Fields:** `api/middleware/rateLimiter.js` enforces 30/min per IP globally; `docs/final_project_definition.md` requires 10/min per authenticated user (`429`); `cloud_api` has no limiter. `api/` returns `doorLocked: bool`; `cloud_api` returns `door: "locked"|"unlocked"`.

---

## 3. Problem List

| ID | Severity | Owner | File & Line | Evidence | Proposed Fix |
|---|---|---|---|---|---|
| **P1** | `blocks everything` | M1 / All | `requirements.txt:1-2`, `cloud_api/app.py:6`, `tests/test_sessions.py:5` | `[Observed]` `results/integration_baseline_pytest.txt` & `results/integration_baseline_run_server.txt`: `ModuleNotFoundError: No module named 'flask'`. | Install `requirements.txt` (including `flask` and `pytest>=9.0.0`, plus `requests` for HTTP integration tests) in the project `.venv` / Python interpreter and verify `pytest tests/ -v` collects all files. |
| **P2** | `blocks everything` | M2 | `api/server.js`, `api/routes/vehicleRoutes.js:19`, `cloud_api/app.py:84-115` | `[Observed]` `results/integration_baseline_member2_e2e.txt`: Express API returns `"Command forwarded"` (`// TCU NEEDED`) while `doorLocked` stays `true`, lacks `/logout` and vulnerable mode, and crashes without `JWT_SECRET`. | Consolidate on Python/Flask (`cloud_api/app.py`) as the single Cloud API. Port M2's authorization tests (`veh01`/`veh02`, `alaina`/`chris`) and rate limiter into Python; move/deprecate `api/` (without `node_modules`) so no two conflicting APIs exist in the runtime path. |
| **P3** | `blocks everything` | M3 / M1 | `cloud_api/app.py:8-11`, `cloud_api/gateway_stub.py`, `tcu-gateway/tcu_gateway/` | `[Read from code]` `cloud_api/app.py:8-11` falls back to `gateway_stub.py` unless `PYTHONPATH` manually includes `tcu-gateway`. `gateway_stub.py` omits timestamp & `source_mismatch` validation and uses wrong HMAC format. | Add a root `pyproject.toml` (editable install) or root package shim / `sys.path` registration in `run_server.py` & `tests/conftest.py` so `tcu_gateway` imports cleanly everywhere, then delete `cloud_api/gateway_stub.py`. |
| **P4** | `blocks everything` | M3 | `tcu-gateway/tcu_gateway/gateway.py:25-32` | `[Observed]` `results/integration_baseline_member3_4_tests.txt` (`FAILED (errors=29)`) & `results/integration_baseline_member3_demo.txt`: Windows `PermissionError: [WinError 32]` because `with self.connect() as db:` does not close SQLite connections. | Wrap `self.connect()` in `contextlib.closing(self.connect())` inside `Store.__init__` so the connection closes immediately after schema creation; add `ignore_cleanup_errors=True` in `demo.py` / tests if needed. |
| **P5** | `blocks everything` | M3 / M5 | `tcu-gateway/tcu_gateway/gateway.py:122-126`, `tcu-gateway/docs/INTEGRATION.md:63-72`, `monitoring/vehicle_bridge.py:67-75` | `[Observed]` `results/integration_baseline_tcu_bridge_probe.txt`: M3 produces `can_id: 257 (0x101)` dict and does not call `VehicleNetwork.tcu_send`; M6 bridge currently ignores M3's `can_id`/`data_hex` and rebuilds `door_command`. | Add a Member 3-to-Member 5 `VehicleNetwork` sink adapter inside `tcu_gateway` (or update `Gateway` sink invocation) to construct `shared.can_frame.door_command(LOCK|UNLOCK, ORIGIN_CLOUD|ORIGIN_SMS, trace={"command_id": ..., "test_id": ...})` (no HMAC/counter on CAN) and call `net.tcu_send(frame)`. Update `tcu-gateway/docs/INTEGRATION.md` to match Member 5's finalized design (`0x2A0`, no CAN MAC). |
| **P6** | `blocks everything` | M1 / M2 / M3 | `cloud_api/app.py:39-40, 112` | `[Read from code]` `cloud_api/app.py:40` hardcodes `Gateway(..., secure=True)` even when `create_app(secure=False)` is called, and line 112 signs a brand-new `command_id` inside the POST handler. | Pass `secure=secure` (or `config.gateway_secure`) to `Gateway`, and add an explicit command-capture / replay boundary or optional signed-envelope intake so cloud command replay (Test 3.2) can be demonstrated in both modes through the real `Gateway` -> `VehicleNetwork`. |
| **P7** | `blocks one attack test` | M2 | `cloud_api/app.py`, `api/middleware/rateLimiter.js:2-4` | `[Read from code]` `cloud_api/app.py` has **zero** rate limiting; `api/` limits at 30/min per IP with no vulnerable toggle. No API-abuse test exists. | Implement a per-authenticated-user rate limiter (default 10 requests/60s, configurable, active only when `secure=True`, using injected `clock`) in `cloud_api`, returning HTTP `429` (`rate_limited`) and emitting a `SecurityEvent`. Add IDOR (`2.2`, `2.4`) and API-abuse (`2.5`) tests. |
| **P8** | `blocks one attack test` | M4 | `tcu-gateway/tcu_gateway/sms.py`, `cloud_api/app.py` | `[Read from code]` `SMSEmulator` and `SMSAdapter` only run standalone in `tcu-gateway/` against `SimulatedECU`; no path sends SMS commands into live `VehicleNetwork` or `EventJournal`. | Instantiate `SMSAdapter` and `SMSEmulator` inside `create_app` sharing the **same** `Gateway`, `Store`, per-vehicle `sms` keys, `clock`, and `EventJournal` as the cloud path; add local lab endpoint `POST /sms/send` (or integrated runner call) so valid and spoofed SMS hit the live ECU. |
| **P9** | `blocks one attack test` | M6 / M5 | `monitoring/vehicle_bridge.py:39, 73`, `cloud_api/app.py:114`, missing `run_member6_suite.py` | `[Read from code]` `run_member6_suite.py` and `tests/test_member6_*.py` are missing; `vehicle_bridge.py:73` resets/broadcasts `speed=0` unconditionally; `cloud_api/app.py:114` returns HTTP `200` even if `DoorLockECU` interlock rejected unlock. | Create `run_member6_suite.py` and `tests/test_member6_*.py`; allow tests/bridge to set vehicle speed (`set_speed` / `/vehicle/<vid>/speed` in lab harness) without overwriting non-zero speed with `0` unless explicit; report actual ECU `door_state` and `execution_count` (or interlock rejection) cleanly. |
| **P10** | `blocks one attack test` | M1 | `cloud_api/static/index.html:24, 38`, `cloud_api/app.py:125` | `[Read from code]` Driver app UI hardcodes `const VEHICLE = 'veh01'`; logging in as `chris` (`veh02`) shows `veh01` and fails with `403`. | Add `GET /vehicles` returning vehicles owned by the authenticated user and replace hardcoded `veh01` in `index.html` with a vehicle selector (plus an optional custom vehicle ID field for manual IDOR demonstration). |
| **P11** | `blocks one attack test` | M3 / M5 | `tcu-gateway/tcu_gateway/gateway.py:68, 122-129`, `monitoring/vehicle_bridge.py:67-83` | `[Read from code]` M3 replay claim requires proof via M5 `ecu.execution_count == 1` (secured) vs `2` (vulnerable). Currently `tcu_gateway/tests/test_gateway.py` checks `SimulatedECU`, not M5's `DoorLockECU.execution_count`. | Wire M3 `Gateway` directly to M5's `VehicleNetwork.tcu_send` via `VehicleNetworkBridge` / `VehicleTelemetryBridge` in integration tests and verify per-vehicle `net.ecu.execution_count` (`1` vs `2`) after original + replay. |
| **P12** | `blocks one attack test` | M2 / M3 / M6 | `cloud_api/app.py:24`, `tcu-gateway/tcu_gateway/gateway.py:68`, `monitoring/vehicle_bridge.py:82-83` | `[Read from code]` `cloud_api/app.py` defaults to persistent `state.sqlite` in CWD (risking cross-run contamination); M3 `_vulnerable_counter` is a global counter across all vehicles; `VehicleTelemetryBridge.execution_count` sums `veh01` + `veh02`. | Isolate SQLite paths per run (temp/mode-specific DBs reset between runs); track per-vehicle `net.ecu.execution_count` directly (never summed across vehicles); verify in multi-vehicle test that commanding `veh01` leaves `veh02` locked with `execution_count == 0` and separate secrets. |
| **P13** | `blocks one attack test` | M6 / M3 / M4 / M5 | `monitoring/dashboard.py:16-33`, `tcu-gateway/tcu_gateway/gateway.py:72-74`, `tcu-gateway/tcu_gateway/sms.py:44-47`, `vehicle_net/gateway.py` | `[Observed]` `results/integration_baseline_tcu_bridge_probe.txt`: nested event order (`door_ecu` -> `telemetry_validator` -> `gateway(0x2a1)` -> `gateway(0x2a0)` -> `tcu`). M3 omits `test_id` and adds extra fields; M4 omits `test_id, vehicle_id, action`. M5 stats use decimal IDs (`496`, `672`, `673`) while events use hex (`route_0x2a0`). | Normalize all event emitters (`tcu_gateway`, `sms`, `cloud_api`) to populate all 7 `SecurityEvent` fields (`time, component, test_id, vehicle_id, action, outcome, reason`), standardize reason-string vocabulary table, document decimal stats vs hex event actions, and filter events by attributes instead of index/order in all tests and dashboard consumers. |
| **P14** | `cosmetic` (security hygiene) | All | `cloud_api/app.py:20, 26, 29`, `api/data/user.js:4-10` | `[Read from code]` Demo passwords hardcoded in source; `api/` fails without `JWT_SECRET`; ephemeral keys in `cloud_api/app.py` aren't shared with external SMS scripts. | Centralize test account fixtures and runtime per-vehicle/per-purpose key generation (`cloud`, `sms`, `telemetry`) inside a local testbed config module / env loader; never log or serialize keys in payloads/events; document clearly as lab-only fixtures. |
| **P15** | `blocks one attack test` | M5 / M3 / M6 | `monitoring/vehicle_bridge.py:17-22`, `vehicle_net/sim_clock.py`, `cloud_api/app.py:24` | `[Read from code]` M5 uses float `SimClock` (`1.0s` speed staleness); M3 (`30s`) & M6 (`120s`) & M1 (`ttl`) use integer/float `time.time()`. Interactive server uses `_LiveClock(time.time)`, meaning stale-speed or expiry tests cannot run deterministically against live server without clock injection. | Inject a controllable `clock` / `SimClock` adapter across all components in tests (`TestClock` implementing `now()`, `advance()`, `int(now())` for M3/M6 and float `now()` for M5); keep `time.time` for live interactive `run_server.py`. Broadcast fresh speed on demand before normal parked UI commands, and allow advancing test clock for staleness (`>1.0s`) and expiry (`>ttl` / `>30s`). |
| **P16** | `blocks everything` | All | `run_server.py`, `cloud_api/app.py:40`, `run_member5_suite.py` | `[Read from code]` No single config or unified runner sets vulnerable vs secured mode across all 6 components. `cloud_api` leaves `Gateway.secure=True` in vulnerable mode; M2 `api/` has no vulnerable mode. | Introduce single `TestbedConfig(mode=SecurityMode, ...)` driving M1 (`SessionStore.secure`), M2 (`ownership` & `rate_limiter` active), M3/M4 (`Gateway.secure`), M5 (`VehicleNetwork` mode), and M6 (`TelemetryValidator.secure`), controlled by `--mode vulnerable|secured` in both `run_server.py` and `run_all.py`. |
| **P17** | `blocks consolidated results` | M6 / M1–M4 | `monitoring/results_table.py:11-22`, `tcu-gateway/evidence/*.csv`, `results/` | `[Observed]` `results/integration_baseline_member6_results_table.txt`: only M5's 8 rows are aggregated into `consolidated.csv`; M1–M4 and M6 have no compatible `results/member*.csv`. | Standardize runners / test exporters for M1, M2, M3, M4, M5, and M6 so every member outputs 7-column `results/member<N>.csv`, aggregated automatically by `monitoring.results_table` and `run_all.py`. |
| **P18** | `cosmetic` (repo hygiene) | All | `api/node_modules/`, `results/.gitignore`, `cloud_api/app.py:24` | `[Observed]` 758 files tracked under `api/node_modules/`; `state.sqlite` defaults to repo root; `results/.gitignore` blocks tracking evidence logs without `-f`. | Untrack `api/node_modules/` (`git rm -r --cached api/node_modules`), ignore `node_modules/` and `*.sqlite` in root `.gitignore`, and keep runtime artifacts isolated under `results/` or temp dirs. |

---

## 4. Target Behaviour

### Normal Operation Path (Secured Mode)

1. **Login (`1.1`, `2.1`):** User (`alaina` / `alaina-pass`) logs in via `POST /login` (from `cloud_api/static/index.html` or test client) -> HTTP `200 {token, expires_at}`. Calling `GET /vehicles` returns `["veh01"]`.
2. **Initial Status (`1.5`, `6.1`):** Calling `GET /vehicle/veh01/status` with `Bearer <token>` verifies token (active, non-revoked), ownership (`alaina` owns `veh01`), and rate limit -> returns HTTP `200 {vehicle_id: "veh01", sequence: 1, timestamp, door: "locked", battery: 85, speed_kph: 0}`.
3. **Cloud Unlock (`1.2`, `2.3`, `3.1`, `5.3`):** `POST /vehicle/veh01/command {action: "unlock"}` passes token, ownership, and rate limit -> Cloud builds signed command using `('veh01', 'cloud', 'v1')` key -> `tcu_gateway.Gateway` checks HMAC (`TCU-COMMAND-V1\n...`), freshness (`-5 <= age <= 30`), ingress `== 'cloud'`, reserves `command_id` atomically in SQLite -> translates to `CanFrame(0x2A0, [0x02, 0x00, 0x01])` -> calls `VehicleNetwork.tcu_send` -> `CentralGateway` routes `telematics -> body` -> `DoorLockECU` sees speed `0` (fresh `<= 1.0s`), transitions to `DoorState.UNLOCKED`, sets `execution_count = 1`, broadcasts `0x2A1 ([0x02])` -> `CentralGateway` routes `body -> telematics` -> `_CanStatusReceiver` publishes signed telemetry (`sequence: 2`, `door: "unlocked"`) -> `TelemetryValidator` verifies HMAC & sequence `2 > 1` -> returns HTTP `200 {accepted: true, reason: "forwarded", door: "unlocked", execution_count: 1}`; `GET /vehicle/veh01/status` returns `door: "unlocked", sequence: 2`.
4. **Cloud Lock (`1.2` / `3.5`):** `POST /vehicle/veh01/command {action: "lock"}` with a new `command_id` -> `DoorState.LOCKED`, `execution_count = 2`, telemetry `sequence = 3`, `door: "locked"`.
5. **SMS Unlock (`4.1`):** `SMSEmulator` submits valid JSON command signed with `('veh01', 'sms', 'v1')` to `SMSAdapter` -> calls shared `Gateway.handle_wire(..., ingress='sms')` -> passes HMAC, timestamp, ingress `== 'sms'`, SQLite reservation -> builds `CanFrame(0x2A0, [0x02, 0x00, 0x02])` -> calls `VehicleNetwork.tcu_send` -> `DoorLockECU` unlocks (`DoorState.UNLOCKED`, `execution_count = 3`) -> telemetry updates to `sequence = 4`, `door = "unlocked"`.
6. **Legitimate Requests After Defences (`4.4`, `6.4`, `5.3`):** After rejecting an expired token, IDOR request, replay, forged SMS, CAN injection, tampered telemetry, or rate burst, a subsequent valid request by `alaina` on `veh01` (or `chris` on `veh02`) still succeeds cleanly and updates ECU & telemetry.

### All Seven Attack & Countermeasure Specifications

| Test ID & Attack | Owner | Input & Starting State | Vulnerable-Mode Result | Secured-Mode Result | Stopping Layer & Observable Evidence |
|---|---|---|---|---|---|
| **1.3 / 1.4 — Expired or Revoked Token** | M1 | Login `alaina`, capture `token`. Either advance clock `ttl + 1s` (`1.3`) or `POST /logout` (`1.4`). Door `locked`, `execution_count = 0`. Resubmit `POST /vehicle/veh01/command {action: "unlock"}` with stale token. | Token accepted (`SessionStore.validate` skips expiry/revocation). Command executes: HTTP `200`, `ecu.state == "unlocked"`, `ecu.execution_count == 1`. | API rejects before TCU: HTTP `401 {error: "token_expired"}` or `{"token_revoked"}`. `ecu.state == "locked"`, `ecu.execution_count == 0`, gateway forwarded count unchanged. | **Layer:** M1/M2 `SessionStore.validate` (`cloud_api/app.py::auth`). Verified by HTTP `401` + unchanged `ecu.execution_count` + `cloud_api` rejected event. |
| **2.2 / 2.4 — Unauthorized Vehicle Access (IDOR)** | M2 | Login `alaina` (owns `veh01`). `veh02` (owned by `chris`) starts `locked`, `execution_count = 0`. Send `GET /vehicle/veh02/status` (`2.2`) and `POST /vehicle/veh02/command {action: "unlock"}` (`2.4`). | Ownership check bypassed (`secure=False`). `2.2` returns HTTP `200` with `veh02` telemetry; `2.4` unlocks `veh02` (`ecu.execution_count == 1`). | Ownership middleware rejects: HTTP `403 {error: "forbidden"}` on both. No `veh02` data returned; `veh02` `ecu.state == "locked"`, `ecu.execution_count == 0`. | **Layer:** M2 Ownership check (`cloud_api/app.py::owned`). Verified by HTTP `403` + unchanged `veh02` ECU count + `cloud_api` `not_owner` event. |
| **3.2 — Cloud Command Replay** | M3 | Capture valid signed cloud `unlock` command `C1` (`command_id="cmd-1"`, valid `('veh01','cloud','v1')` HMAC, fresh timestamp). Start `veh01` `locked`, `execution_count = 0`. Submit `C1` twice (or concurrently). | First `C1` unlocks (`execution_count = 1`); second `C1` bypasses HMAC/freshness/SQLite reservation (`Gateway.secure=False`) and forwards again -> `execution_count == 2`. | First `C1` accepted (`execution_count = 1`). Second `C1` fails SQLite `Store.reserve` (`duplicate_command`), HTTP `409` / `Result(False, "duplicate_command")`. `ecu.execution_count` remains `1`. | **Layer:** M3 `tcu_gateway.Gateway` (`Store.reserve`). Verified by `Result.reason == "duplicate_command"` AND M5 `ecu.execution_count == 1` (proving no second CAN frame sent). |
| **4.2 / 4.3 — SMS Sender Spoofing** | M4 | Start `veh01` `locked`, `execution_count = 0`. Attacker sends `SMS(sender=OWNER_NUMBER, text="UNLOCK veh01")` (no HMAC, `4.2`) or signed with attacker key (`4.3`) via `SMSEmulator`. | `SMSAdapter._legacy` trusts `sender` against `trusted_numbers` and passes `hmac='0'*64` to `Gateway(secure=False)`. Door unlocks (`execution_count = 1`). | `SMSAdapter.receive` parses wire JSON and delegates to `Gateway.handle_wire(..., ingress='sms')`: rejects `invalid_json` (`4.2`) or `bad_hmac` (`4.3`). Door stays `locked`, `execution_count == 0`. | **Layer:** M3/M4 shared validator (`Gateway.handle_wire`). Verified by `Result.accepted == False`, `ecu.state == "locked"`, `ecu.execution_count == 0`. |
| **5.1 / 5.2 / 5.4 — CAN Injection & Speed Interlock** | M5 | Start `veh01` `locked`, `execution_count = 0`. **5.1/5.2:** `RogueNode` on `diagnostic` injects `CanFrame(0x2A0, UNLOCK)` at speed `0` / `60`. **5.4:** Legitimate `tcu_send(0x2A0, UNLOCK)` at speed `60`. | Flat bus (no gateway, interlock disabled): `5.1`, `5.2`, `5.4` all deliver directly to ECU -> `DoorState.UNLOCKED`, `execution_count == 1`. | **5.1/5.2:** `CentralGateway` drops `(diagnostic, 0x2A0)` (`stats[("diagnostic", 0x2A0, "dropped")] == 1`, `no_route`), 0 `0x2A0` frames on `body`, `DoorState.LOCKED`, `execution_count == 0`. **5.4:** Gateway forwards `(telematics, 0x2A0)`, ECU interlock rejects (`speed_nonzero`), `DoorState.LOCKED`, `execution_count == 0`. | **Layers:** `5.1/5.2` stopped by M5 `CentralGateway`; `5.4` stopped by M5 `DoorLockECU` interlock. Verified via `gateway.stats()`, `body.history()`, `ecu.state`, `ecu.execution_count`, and event reasons. |
| **6.2 / 6.3 — Telemetry Tampering & Replay** | M6 | `veh01` `locked`, `TelemetryValidator` has verified `sequence=1`, `door="locked"`. **6.2:** `TelemetryTestAdapter.alter_next(door="unlocked")` intercepts next record without re-signing. **6.3:** `replay_next(old_record)` replays `sequence=1` after `sequence=2` was accepted. | `TelemetryValidator(secure=False)` skips HMAC/freshness/sequence checks -> accepts tampered/old record (`unchecked_baseline`). `GET /vehicle/veh01/status` returns `"unlocked"` while `ecu.state == "locked"`. | `TelemetryValidator(secure=True)` rejects `bad_hmac` (`6.2`) or `stale_sequence` (`6.3`). `last_verified("veh01")` and `GET /vehicle/veh01/status` retain prior verified state (`door == "locked"`, `sequence == 1` or `2`). | **Layer:** M6 `TelemetryValidator.receive`. Verified by `ValidationResult.reason`, `GET /vehicle/veh01/status` response, and `ecu.state != tampered`. |
| **2.5 — API Abuse (Rate Limit)** | M2 | Login `alaina`, `veh01` `locked`. Send 50 rapid authenticated `GET /vehicle/veh01/status` (or `POST /command`) requests within 60s (`clock` fixed). Policy configured at `10 req / 60s` per user. | Rate limiter disabled (`secure=False`). All 50 requests succeed (`200`), 0 `429` responses. | Requests `1..10` succeed (`200`); requests `11..50` rejected with HTTP `429 {error: "rate_limited"}` and `cloud_api` rejected event. | **Layer:** M2 Rate Limiter middleware/hook (`cloud_api`). Verified by HTTP status count (`10x 200`, `40x 429`) and no ECU executions on `429` commands. |

---

## 5. Single Configuration and One-Command Run

### Configuration Design

Create `config.py` (at repo root) defining a `TestbedConfig` dataclass:
- `mode: SecurityMode` (`SecurityMode.VULNERABLE` or `SecurityMode.SECURED`)
- `host: str = "127.0.0.1"`, `port: int = 5001`
- `token_ttl_s: int = 900`
- `rate_limit_max: int = 10`, `rate_limit_window_s: int = 60`
- `tcu_max_age_s: int = 30`, `tcu_future_skew_s: int = 5`
- `telemetry_max_age_s: int = 120`, `telemetry_future_skew_s: int = 5`
- `speed_staleness_s: float = 1.0`
- `db_path: Path` (auto-created inside a fresh `tempfile.TemporaryDirectory` per test/suite run, or explicit `--db` path for interactive server)
- Seeded demo accounts & vehicles (`USERS`: `alaina`/`alaina-pass`, `chris`/`chris-pass`; `OWNERS`: `veh01 -> alaina`, `veh02 -> chris`; `TRUSTED_SMS`: `{"veh01": "+15550001111", "veh02": "+15550002222"}`)
- Ephemeral runtime key provisioning helper `generate_vehicle_keys(owners)` generating distinct 32-byte keys per `(vehicle_id, purpose)` (`cloud`, `sms`, `telemetry`) via `secrets.token_bytes(32)` — never committed to Git and never sent in payloads or logs.

### One-Command Start / Stop / Run

1. **Interactive Server (`run_server.py`):**
   - Start secured: `python run_server.py --mode secured` (or `--mode vulnerable --ttl 10 --port 5001`)
   - Serves everything from `http://127.0.0.1:5001`:
     - Driver phone UI: `GET /` (`cloud_api/static/index.html`)
     - Security monitor UI: `GET /monitor` (`monitoring/static/dashboard.html`)
     - Auth & Vehicle API: `/login`, `/logout`, `/vehicles`, `/vehicle/<vid>/status`, `/vehicle/<vid>/command`
     - Local SMS emulator route (lab/demo): `POST /sms/send` -> feeds shared `SMSEmulator` -> `SMSAdapter` -> `Gateway` -> `VehicleNetwork`
     - Monitor API (admin `alaina`): `/monitor/events`, `/monitor/status`, `/monitor/results`
   - Stop: `Ctrl+C` (clean shutdown removes temp run DB unless `--db` was specified).
2. **Full Automated Verification (`run_all.py`):**
   - Command: `python run_all.py` (supports `--mode compare|vulnerable|secured`)
   - Resets state completely between modes using isolated temporary directories (`TemporaryDirectory` + fresh `VehicleNetwork`, `Store`, `SessionStore`, `TelemetryValidator`, `EventJournal`, `SimClock`/`TestClock`).
   - Runs every member suite (`member1`..`member6`), collects `results/member1.csv` .. `results/member6.csv`, invokes `monitoring.results_table.write_consolidated()`, prints the unified before-and-after table, and exits nonzero if any secured test fails or any vulnerable baseline fails to demonstrate its target vulnerability.

### Files to Create or Change for Config & Runner
- Create: `config.py`, `run_all.py`, `run_member6_suite.py`, `pyproject.toml`
- Edit: `run_server.py`, `cloud_api/app.py`, `monitoring/vehicle_bridge.py`

---

## 6. Fix and Build Order

Each step must be executed in order, with tests written first (confirmed failing for the expected reason), implemented minimally, and verified before moving on.

### Step 1 — Repository Hygiene, Dependencies, and Package Importability
- **Goal:** Install dependencies, make all Python packages importable without `PYTHONPATH` hacks, and remove committed `node_modules`.
- **Files created/edited:** Create `pyproject.toml` (configuring editable/package discovery for `shared`, `vehicle_net`, `attacks`, `testing`, `cloud_api`, `monitoring`, and `tcu-gateway/tcu_gateway`), edit `requirements.txt` (add `requests`), edit `.gitignore` (add `node_modules/`, `*.sqlite`, keep `docs/` and `local_instructions/` tracked), untrack `api/node_modules/` via `git rm -r --cached api/node_modules`.
- **Owner:** All (Integration Lead).
- **Behaviour:** `pip install -r requirements.txt` and `pip install -e .` allow importing `flask`, `pytest`, `tcu_gateway`, `vehicle_net`, `shared`, `cloud_api`, and `monitoring` from repo root without custom environment variables.
- **Tests to write first:** `tests/test_repo_imports.py::test_all_packages_importable` (imports `flask`, `tcu_gateway`, `vehicle_net`, `shared`, `cloud_api`, `monitoring`).
- **Acceptance criteria:** `python -m pytest tests/test_sessions.py -v` runs without `ModuleNotFoundError`; `git ls-files api/node_modules` returns 0 lines.
- **Verify command:** `python -m pytest tests/test_repo_imports.py tests/test_sessions.py -v`
- **Commit message:** `chore: configure packaging, requirements, and untrack node_modules`

### Step 2 — Fix Windows SQLite Connection Leak & Delete Temporary Stub
- **Goal:** Fix Member 3's SQLite file-lock error on Windows and eliminate `cloud_api/gateway_stub.py`.
- **Files created/edited:** Edit `tcu-gateway/tcu_gateway/gateway.py` (`Store.__init__` uses `contextlib.closing(self.connect())`), `tcu-gateway/tcu_gateway/demo.py` (`ignore_cleanup_errors=True`), `cloud_api/app.py` (remove `try/except ImportError` stub fallback, require real `tcu_gateway`); delete `cloud_api/gateway_stub.py`.
- **Owner:** Member 3 / Member 1.
- **Behaviour:** `tcu_gateway.Store` closes its initialization connection cleanly so Windows tests and demos delete temp directories cleanly. `cloud_api/app.py` always imports real `tcu_gateway`.
- **Tests to write first:** `tests/test_tcu_store_windows.py::test_store_tempdir_cleanup_closes_handle` (instantiate `Store` inside `tempfile.TemporaryDirectory()` without `ignore_cleanup_errors` and assert exit succeeds cleanly on Windows).
- **Acceptance criteria:** `python -m unittest discover -s tcu-gateway/tests -v` passes all 45 tests with 0 errors; `cloud_api/gateway_stub.py` no longer exists.
- **Verify command:** `python -m unittest discover -s tcu-gateway/tests -v; python -m pytest tests/ -v`
- **Commit message:** `fix(tcu): close SQLite connection in Store.__init__ and remove gateway_stub`

### Step 3 — Standardize Shared Event Schema, Reason Vocabulary, and Clock Abstraction
- **Goal:** Ensure all components emit valid 7-field `SecurityEvent` records and accept an injectable deterministic clock.
- **Files created/edited:** Edit `tcu-gateway/tcu_gateway/gateway.py` (`_result` supports optional `test_id` and emits 7-field shape compatible with `SecurityEvent` without leaking `hmac`/keys), edit `tcu-gateway/tcu_gateway/sms.py` (`_done` adds `test_id`, `vehicle_id`, `action` while keeping masked `sender` out of secret fields), edit `monitoring/vehicle_bridge.py` (expose shared `TestClock` / `_LiveClock` cleanly and preserve `test_id` propagation from gateway/TCU).
- **Owner:** Member 6 / Member 3 / Member 4.
- **Behaviour:** Every component (`cloud_api`, `tcu`, `sms`, `gateway`, `door_ecu`, `telemetry_validator`) emits `(time, component, test_id, vehicle_id, action, outcome, reason)`. All tests filter events by attributes instead of relying on emission order.
- **Tests to write first:** `tests/test_event_vocabulary.py::test_all_components_emit_7_standard_fields` and `test_no_secrets_or_tokens_in_events`.
- **Acceptance criteria:** Every emitted event passed to `EventJournal.emit` has non-empty `component`, `action`, `outcome`, `reason` and zero secret/token substrings.
- **Verify command:** `python -m pytest tests/test_event_vocabulary.py -v`
- **Commit message:** `feat(events): standardize 7-field SecurityEvent emission across TCU, SMS, and API`

### Step 4 — Wire Real Member 3 TCU Directly to Member 5 `VehicleNetwork.tcu_send`
- **Goal:** Bridge Member 3's `Gateway` CAN output directly to Member 5's `CanFrame(0x2A0)` and `VehicleNetwork.tcu_send`, matching the finalized project plan (no auth bytes on CAN).
- **Files created/edited:** Create/edit `tcu-gateway/tcu_gateway/can_adapter.py` (or `VehicleNetworkSink` class taking `networks: dict[str, VehicleNetwork]` or `RecordingBus`, converting accepted `tcu` command `(action, source, command_id, test_id)` into `shared.can_frame.door_command(LOCK|UNLOCK, ORIGIN_CLOUD|ORIGIN_SMS, trace={"command_id": ..., "test_id": ...})` and calling `network.tcu_send(frame)`), update `tcu-gateway/docs/INTEGRATION.md` (document finalized `0x2A0` handoff instead of `0x101` MAC proposal), update `monitoring/vehicle_bridge.py` (`__call__` accepts either a `CanFrame` or command dict and tracks per-vehicle ECU state/speed cleanly). Keep `tcu_gateway.Gateway`'s existing `can_id`/`data_hex` keys intact if existing unit tests inspect them, or adapt cleanly at `VehicleNetworkSink`.
- **Owner:** Member 3 & Member 5.
- **Behaviour:** After HMAC + timestamp + SQLite replay checks pass, Member 3's TCU delivers a plain classical `CanFrame(0x2A0)` through `VehicleNetwork.tcu_send(frame)`. Speed `> 0` causes Member 5's ECU to reject unlock even when TCU accepted the command; speed `0` executes once and increments `ecu.execution_count` by 1.
- **Tests to write first:** `tests/test_tcu_to_can_wiring.py::test_real_tcu_calls_recording_bus_tcu_send`, `test_real_tcu_with_real_vehicle_network_executes_once_on_replay`, `test_real_tcu_unlock_blocked_by_ecu_interlock_when_moving`.
- **Acceptance criteria:** Replay test shows `ecu.execution_count == 1` in secured mode and `2` in vulnerable mode; moving TCU unlock leaves `ecu.state == DoorState.LOCKED` with `ecu.execution_count == 0` and ECU event `reason == "speed_nonzero"`.
- **Verify command:** `python -m pytest tests/test_tcu_to_can_wiring.py -v; python -m unittest discover -s tcu-gateway/tests -v`
- **Commit message:** `feat(tcu): connect real TCU gateway to VehicleNetwork.tcu_send with 0x2A0 frames`

### Step 5 — Unify Cloud API Authorization, Rate Limiting, and Multi-Vehicle UI (Members 1 & 2)
- **Goal:** Complete Member 2's ownership tests, per-user rate limiter, and Member 1's multi-vehicle UI inside `cloud_api/app.py` and `cloud_api/static/index.html`, then deprecate the disconnected Node `api/` server.
- **Files created/edited:** Create `cloud_api/rate_limiter.py` (per-user window limiter, default 10 req/60s, bypassed when `secure=False`), edit `cloud_api/app.py` (add rate limiter check to `/vehicle/*` endpoints, add `GET /vehicles`, add `/vehicle/<vid>/speed` local test-control route or keep lab-gated, return `door` & `execution_count` from vehicle ECU/telemetry after command), edit `cloud_api/static/index.html` (populate vehicle dropdown from `/vehicles` + allow manual target vehicle ID input for IDOR demo + show battery/speed/door), add `api/DEPRECATED.md` noting Node draft was consolidated into `cloud_api/`.
- **Owner:** Member 2 & Member 1.
- **Behaviour:** `alaina` sees `veh01`, `chris` sees `veh02`. In secured mode, `alaina` accessing `veh02` gets `403` (`not_owner`), and >10 rapid requests/min get `429` (`rate_limited`); in vulnerable mode both checks are bypassed (`200`).
- **Tests to write first:** `tests/test_cloud_authorization.py` (`test_idor_status_vulnerable_and_secured`, `test_idor_command_vulnerable_and_secured`, `test_rate_limit_10_per_min_api_abuse`, `test_chris_owns_and_controls_veh02_isolated_from_veh01`).
- **Acceptance criteria:** 50 rapid requests yield 50x `200` in vulnerable mode, and 10x `200` + 40x `429` in secured mode; cross-owner command returns `403` and leaves `veh02` `ecu.execution_count == 0`.
- **Verify command:** `python -m pytest tests/test_sessions.py tests/test_cloud_authorization.py -v`
- **Commit message:** `feat(cloud): add per-user rate limiter, multi-vehicle UI, and IDOR/abuse tests`

### Step 6 — Wire Member 4 SMS Emulator into Live System & Shared Store
- **Goal:** Connect `SMSEmulator` and `SMSAdapter` to the shared `Gateway`, persistent `Store`, `VehicleNetwork` instances, and `EventJournal`.
- **Files created/edited:** Edit `cloud_api/app.py` (instantiate `SMSAdapter` and `SMSEmulator` using `gw`, `TRUSTED_SMS`, and `journal.append`, store in `app.config['SMS']`, expose `POST /sms/send` accepting `{sender, text}`), edit `tcu-gateway/tcu_gateway/sms.py` (ensure `SMSAdapter._legacy` constructs valid command dict passed through `Gateway.handle(..., ingress='sms')` into `VehicleNetwork`, and `SMSAdapter._done` records `vehicle_id` and `test_id`).
- **Owner:** Member 4.
- **Behaviour:** Submitting `POST /sms/send` (or calling `app.config['SMS'].send(...)`) with a spoofed owner number and plain text `"UNLOCK veh01"` unlocks `veh01` (`execution_count += 1`) in vulnerable mode, and is rejected (`invalid_json` or `bad_hmac`, `execution_count` unchanged) in secured mode. Valid signed SMS (`source='sms'`, SMS key) succeeds in secured mode and executes through the same gateway and ECU interlock.
- **Tests to write first:** `tests/test_sms_integration.py` (`test_sms_spoof_vulnerable_vs_secured_real_ecu`, `test_valid_signed_sms_unlocks_real_ecu`, `test_sms_cannot_replay_cloud_command_id`).
- **Acceptance criteria:** Replay of a cloud `command_id` over SMS is rejected with `duplicate_command`; forged SMS leaves `ecu.state == LOCKED` and `ecu.execution_count == 0` in secured mode.
- **Verify command:** `python -m pytest tests/test_sms_integration.py -v`
- **Commit message:** `feat(sms): integrate SMSAdapter and SMSEmulator with shared Gateway and VehicleNetwork`

### Step 7 — Single System Configuration & Unified Mode Propagation
- **Goal:** Create `config.py` and fix `cloud_api/app.py:40` so one `--mode` flag switches all six members' defences together cleanly.
- **Files created/edited:** Create `config.py`, edit `cloud_api/app.py` (`create_app(config=None, ...)` propagates `secure` to `SessionStore`, ownership, rate limiter, `tcu_gateway.Gateway`, `VehicleTelemetryBridge`/`VehicleNetwork`, and `TelemetryValidator`; add boundary capture/replay helper for cloud command replay test `3.2` without compromising real requests), edit `run_server.py` (uses `TestbedConfig`), edit `monitoring/vehicle_bridge.py` (`__call__` uses existing `speed_sender.speed_kph` and only updates speed via explicit method so moving interlock can be exercised live).
- **Owner:** Integration Lead / M3 / M6.
- **Behaviour:** Running with `SecurityMode.VULNERABLE` disables countermeasures at all 6 layers (while keeping `tcu_gateway` schema validation intact so requests are still well-formed); running with `SecurityMode.SECURED` enables all countermeasures simultaneously.
- **Tests to write first:** `tests/test_mode_switch.py` (`test_vulnerable_mode_disables_all_6_defences`, `test_secured_mode_enables_all_6_defences`).
- **Acceptance criteria:** In vulnerable mode, `gw.secure is False`, `sessions.secure is False`, `validator.secure is False`, `ecu._mode == VULNERABLE`, and rate limiting is disabled; in secured mode all 6 are enabled.
- **Verify command:** `python -m pytest tests/test_mode_switch.py -v`
- **Commit message:** `feat(config): add centralized TestbedConfig and unify vulnerable/secured mode switch`

### Step 8 — Create Member 1–4 and Member 6 Suite Runners & Missing Member 6 Tests
- **Goal:** Provide repeatable CSV-emitting runners and tests for every member (restoring missing Member 6 tests/runner and standardizing Member 1–4 evidence).
- **Files created/edited:** Create `run_member6_suite.py` (tests `6.1`–`6.4` in both modes, writes `results/member6.csv` and `results/member6_events.jsonl`), `tests/test_member6_telemetry.py`, `tests/test_member6_api.py`, and suite runner modules `testing/member1_4_suites.py` (or individual `run_member1_suite.py`..`run_member4_suite.py`) writing 7-column CSVs `results/member1.csv`..`results/member4.csv`.
- **Owner:** Member 6 + Members 1–4.
- **Behaviour:** Each member's suite creates fresh isolated networks/stores per mode, runs legitimate + attack inputs identically in both modes, asserts on actual ECU state / `execution_count` / HTTP status / telemetry state (never log text alone), and writes 7-column CSV rows.
- **Tests to write first:** `tests/test_member6_telemetry.py` (`test_tamper_rejected_retains_state`, `test_replay_sequence_rejected`, `test_valid_after_reject_accepted`), `tests/test_member6_api.py` (`test_monitor_requires_alaina_token`, `test_status_returns_verified_telemetry_only`).
- **Acceptance criteria:** `python run_member6_suite.py` exits `0` and produces 8 rows in `results/member6.csv`; `pytest tests/test_member6_*.py` passes 100%.
- **Verify command:** `python -m pytest tests/test_member6_telemetry.py tests/test_member6_api.py -v; python run_member6_suite.py`
- **Commit message:** `test(member6): add telemetry/monitoring tests and member suite CSV runners`

### Step 9 — Cross-Member End-to-End Integration & Mutation Tests
- **Goal:** Verify the entire chain end-to-end across all 7 attacks, 2 vehicles, and prove each defence stops its attack for the intended reason via mutation tests.
- **Files created/edited:** Create `tests/test_e2e_integration.py` (runs normal lock/unlock/SMS/status path across `veh01`/`veh02`, all 7 attacks in vulnerable vs secured mode, plus 6 mutation tests disabling one defence at a time and confirming the suite row fails).
- **Owner:** Integration Lead & All Members.
- **Behaviour:** Tests check: (a) expired/revoked token never reaches TCU; (b) IDOR never touches `veh02` ECU; (c) cloud replay stops at M3 SQLite `Store` (`ecu.execution_count == 1`); (d) spoofed SMS stops at M3/M4 validator; (e) diagnostic CAN injection stops at M5 `CentralGateway` (`no_route`, 0 frames on body), moving TCU unlock stops at M5 ECU interlock (`speed_nonzero`); (f) tampered telemetry never overwrites `TelemetryValidator` verified state; (g) 50-request burst triggers `429` at M2 rate limiter.
- **Tests to write first:** All tests in `tests/test_e2e_integration.py` (including `test_mutation_gateway_broken_fails`, `test_mutation_interlock_broken_fails`, `test_mutation_hmac_disabled_fails`, `test_mutation_ownership_disabled_fails`, `test_mutation_replay_disabled_fails`, `test_mutation_telemetry_check_disabled_fails`).
- **Acceptance criteria:** Every E2E test and mutation test passes; every assertion checks actual ECU state, execution counts, HTTP codes, or gateway/validator outcomes.
- **Verify command:** `python -m pytest tests/test_e2e_integration.py -v`
- **Commit message:** `test(integration): add cross-member end-to-end and layer-mutation tests`

### Step 10 — Consolidated Runner (`run_all.py`), Evidence Capture, & Final Regression
- **Goal:** Wire one-command consolidated execution (`run_all.py`), generate all CSV/log evidence under `results/`, verify dashboard renders real rows, update `README.md`, and run complete regression.
- **Files created/edited:** Create `run_all.py`, update `README.md` (single unified setup, server start, `run_all.py`, demo walkthrough, and known limitations), update `docs/integration_plan.md` checklist if needed; regenerate `results/member*.csv`, `results/consolidated.csv`, `results/pytest_full.txt`.
- **Owner:** All (Member 6 aggregates `consolidated.csv`).
- **Behaviour:** `python run_all.py` executes pytest + all 6 member suites in fresh isolated runs for vulnerable and secured modes, aggregates `results/consolidated.csv`, prints the unified before-and-after table, and exits `0` iff all expectations pass.
- **Tests to write first:** `tests/test_run_all.py::test_consolidated_results_covers_all_6_members_and_7_attacks` and `test_run_all_exits_nonzero_on_mismatch`.
- **Acceptance criteria:** `python run_all.py` exits `0`; `results/consolidated.csv` has rows for Owners `M1`, `M2`, `M3`, `M4`, `M5`, `M6`; `python -m pytest tests/ -v` and `unittest discover -s tcu-gateway/tests -v` pass with 0 failures and 0 errors.
- **Verify command:** `python run_all.py; python -m pytest tests/ -v | Out-File -FilePath results\pytest_full.txt -Encoding utf8`
- **Commit message:** `feat(suite): add unified run_all.py runner, consolidated CSV evidence, and README`

---

## 7. Integration Test Suite

### End-to-End Integration Test Matrix

| Test ID | Attack / Flow | Mode | Input | Starting State | Expected Result (Observable) | Stopping Layer | Test File |
|---|---|---|---|---|---|---|---|
| **E2E-1.1 / 1.2** | Normal login & unlock | Secured | Valid login `alaina`; valid `POST /vehicle/veh01/command {unlock}` | Logged out; `veh01` `locked`, count `0`, speed `0` | `200`, `ecu.state=="unlocked"`, `execution_count==1`, telemetry `seq==2` `"unlocked"` | N/A (Allowed) | `tests/test_e2e_integration.py` |
| **E2E-1.3** | Expired token | Vulnerable / Secured | Unlock with token expired (`clock += ttl + 1`) | Logged in; `veh01` `locked`, count `0` | Vuln: `200`, `unlocked`, count `1`. Sec: `401` (`token_expired`), `locked`, count `0` | M1/M2 `SessionStore` | `tests/test_sessions.py`, `tests/test_e2e_integration.py` |
| **E2E-1.4** | Revoked token | Vulnerable / Secured | `POST /logout`, then resubmit same token to unlock | Logged in; `veh01` `locked`, count `0` | Vuln: `200`, `unlocked`, count `1`. Sec: `401` (`token_revoked`), `locked`, count `0` | M1/M2 `SessionStore` | `tests/test_sessions.py`, `tests/test_e2e_integration.py` |
| **E2E-2.2 / 2.4** | IDOR cross-owner read/unlock | Vulnerable / Secured | `alaina` requests `GET /vehicle/veh02/status` & `POST /vehicle/veh02/command` | `alaina` logged in; `veh02` `locked`, count `0` | Vuln: `200`, leaks status / unlocks `veh02` (count `1`). Sec: `403`, `veh02` `locked`, count `0` | M2 Ownership check | `tests/test_cloud_authorization.py`, `tests/test_e2e_integration.py` |
| **E2E-2.5** | API abuse burst | Vulnerable / Secured | 50 rapid status/command requests from `alaina` within 60s | Limit `10/min`; `veh01` `locked` | Vuln: 50x `200`. Sec: 10x `200`, 40x `429` (`rate_limited`) | M2 Rate Limiter | `tests/test_cloud_authorization.py`, `tests/test_e2e_integration.py` |
| **E2E-3.2** | Cloud command replay | Vulnerable / Secured | Capture valid cloud command `C1` (`cmd_id="c1"`), submit twice | `veh01` `locked`, count `0` | Vuln: both forward, `execution_count==2`. Sec: 2nd rejected (`duplicate_command`), `execution_count==1` | M3 `tcu_gateway.Store` | `tests/test_tcu_to_can_wiring.py`, `tests/test_e2e_integration.py` |
| **E2E-4.2 / 4.3** | SMS sender spoofing | Vulnerable / Secured | Spoofed owner number `"UNLOCK veh01"` (`4.2`) or wrong HMAC (`4.3`) | `veh01` `locked`, count `0` | Vuln (`4.2`): unlocks, count `1`. Sec: rejected (`invalid_json`/`bad_hmac`), `locked`, count `0` | M3/M4 `Gateway.handle_wire` | `tests/test_sms_integration.py`, `tests/test_e2e_integration.py` |
| **E2E-5.1 / 5.2** | CAN injection (parked/moving) | Vulnerable / Secured | `RogueNode` on `diagnostic` sends `0x2A0` unlock (speed `0` or `60`) | `veh01` `locked`, count `0` | Vuln: unlocks, count `1`. Sec: `Gateway DROP (no_route)`, 0 `0x2A0` frames on `body`, `locked`, count `0` | M5 `CentralGateway` | `run_member5_suite.py`, `tests/test_injection.py` |
| **E2E-5.4** | Moving interlock | Vulnerable / Secured | Legitimate `tcu_send(0x2A0, unlock)` at speed `60` | `veh01` `locked`, speed `60`, count `0` | Vuln: unlocks, count `1`. Sec: gateway forwards, ECU `Interlock reject (speed_nonzero)`, `locked`, count `0` | M5 `DoorLockECU` interlock | `run_member5_suite.py`, `tests/test_e2e_integration.py` |
| **E2E-6.2 / 6.3** | Telemetry tamper & replay | Vulnerable / Secured | `alter_next(door="unlocked")` (`6.2`); `replay_next(seq=1)` (`6.3`) | `veh01` `locked`, verified cloud `"locked"` | Vuln: cloud view flips to `"unlocked"` while `ecu=="locked"`. Sec: `bad_hmac` / `stale_sequence`, cloud retains `"locked"` | M6 `TelemetryValidator` | `run_member6_suite.py`, `tests/test_member6_telemetry.py` |
| **E2E-L1** | Multi-vehicle isolation & post-attack legitimate flow | Secured | `chris` unlocks `veh02` after all attacks against `veh01` | `veh01` & `veh02` distinct networks/keys | `veh02` unlocks (`count==1`), `veh01` unaffected, valid `alaina` lock/unlock still works | Full secured pipeline | `tests/test_e2e_integration.py` |

### Layer-Attribution Mutation Tests (Must Fail Suite Row When Intended Layer Removed)

1. **Gateway broken (`rogue_moving`):** Routing policy mutated to forward `diagnostic -> body` for `0x2A0`. ECU interlock still keeps door `locked` (`count=0`), **but** suite row must report `FAIL` because stopping layer was `"Interlock reject"` instead of `"Gateway DROP"` (already implemented in `tests/test_suite_runner.py`).
2. **Interlock broken (`tcu_moving`):** ECU `_mode` mutated to `VULNERABLE` while gateway is healthy -> suite row must report `FAIL` (`"expected Interlock reject, observed Executed"`, already in `tests/test_suite_runner.py`).
3. **M3 HMAC check disabled (`4.3` / forged command):** Gateway `secure=False` while downstream CAN gateway is healthy -> forged SMS/cloud command unlocks door -> suite row reports `FAIL`.
4. **M3 Replay check disabled (`3.2`):** Replay `Store.reserve` bypassed while gateway/ECU intact -> second identical command increments `ecu.execution_count` to `2` -> suite row reports `FAIL`.
5. **M2 Ownership check disabled (`2.4`):** Ownership check bypassed while token auth & ECU intact -> `alaina` unlocks `veh02` (`200`, `veh02` count `1`) -> suite row reports `FAIL`.
6. **M2 Rate limiter disabled (`2.5`):** Limiter threshold bypassed -> 50 rapid requests return 50x `200` (0x `429`) -> suite row reports `FAIL`.
7. **M6 Telemetry validation disabled (`6.2`):** `TelemetryValidator.secure=False` -> tampered telemetry updates cloud view to `"unlocked"` -> suite row reports `FAIL`.

---

## 8. Consolidated Results Table and Evidence

### Consolidated CSV Schema & Generation

- **Output file:** `results/consolidated.csv` (plus per-member `results/member1.csv` .. `results/member6.csv` and `results/pytest_full.txt`).
- **Exact columns (7, matching `monitoring/results_table.py:8` and `results/member5.csv`):**
  `test_id,attack,owner,mode,input,observed_outcome,pass_fail`
- **Generation workflow:**
  1. `python run_all.py` executes each member's test runner in fresh isolated state for `Vulnerable` and `Secured` modes.
  2. Each runner inspects observed outcomes (HTTP status codes, `ecu.state`, per-vehicle `ecu.execution_count`, `gateway.stats()`, `ValidationResult.reason`, and event sink records) — never hardcoded labels — and writes `results/member<N>.csv`.
  3. `monitoring.results_table.write_consolidated("results")` reads all `results/member*.csv` files, sorts by `(owner, test_id, mode)`, and writes `results/consolidated.csv`.
  4. `GET /monitor/results` serves those exact observed rows to `monitoring/static/dashboard.html`.

### Report & Presentation Artifacts Required

| Artifact | How Generated | Stored Path | Manual Action? |
|---|---|---|---|
| Architecture diagram (normal, cloud, SMS, segmented CAN, telemetry return) | Exported figure from diagram source (`docs/`) | `docs/architecture.png` | Yes (render/verify readability) |
| Consolidated before/after results CSV | Automated via `python run_all.py` | `results/consolidated.csv` | No |
| Automated unit + integration test logs | Automated via `pytest` & `unittest` | `results/pytest_full.txt`, `results/member*_events.jsonl` | No |
| Driver phone UI screenshots (login, unlock, status, logout, 401/403/429 banner) | Interactive browser at `http://127.0.0.1:5001/` | `docs/screenshots/ui_*.png` | **Yes — manual screenshot** |
| Monitoring dashboard screenshots (verified status table, accepted/rejected events, consolidated evidence table) | Interactive browser at `http://127.0.0.1:5001/monitor` | `docs/screenshots/monitor_*.png` | **Yes — manual screenshot** |

---

## 9. Team Coordination

### Per-Member Responsibilities & File Ownership

| Member | What to Change | What NOT to Touch | What They Provide & Stage |
|---|---|---|---|
| **M1 (Driver App & Sessions)** | `cloud_api/static/index.html` (multi-vehicle selector), `cloud_api/sessions.py`, `tests/test_sessions.py`, `run_member1_suite.py` -> `results/member1.csv` | `vehicle_net/`, `shared/`, `tcu-gateway/` crypto logic, `monitoring/telemetry_validator.py` | Working browser UI + session rejection tests + screenshots (Stage 2–5). |
| **M2 (Cloud API & Authorization)** | Port ownership tests & per-user rate limiter (`10/min`) into `cloud_api/app.py` / `cloud_api/rate_limiter.py`, add `GET /vehicles`, `tests/test_cloud_authorization.py`, `run_member2_suite.py`, deprecate `api/` | `vehicle_net/`, `shared/can_frame.py`, `tcu_gateway/protocol.py` HMAC logic | Unified Flask auth/ownership/rate-limit middleware + IDOR & API-abuse evidence (Stage 2–5). |
| **M3 (TCU Gateway & Replay)** | Close SQLite handles in `Store.__init__`, add `VehicleNetwork` `tcu_send` adapter (`0x2A0`, no CAN MAC), emit 7-field events, update `tcu-gateway/docs/INTEGRATION.md`, `run_member3_suite.py` | `vehicle_net/routing_policy.json`, `vehicle_net/door_ecu.py`, `shared/can_frame.py` wire format | Real TCU validator + replay store + `tcu_send` bridge + M3 CSV (Stage 2–5). |
| **M4 (SMS Path & Spoofing)** | Expose `SMSEmulator`/`SMSAdapter` in `cloud_api/app.py` (`/sms/send`), emit 7-field events with `vehicle_id`/`test_id`, `tests/test_sms_integration.py`, `run_member4_suite.py` | `vehicle_net/`, M3's `Gateway.handle` validation logic (reuse it, do not fork) | Live SMS-to-TCU-to-ECU bridge + spoofing evidence CSV (Stage 2–5). |
| **M5 (CAN & Door ECU)** | Keep `shared/`, `vehicle_net/`, `attacks/rogue_node.py`, `run_member5_suite.py` frozen; support moving/stale clock testing hooks via `VehicleTelemetryBridge` if needed | `cloud_api/sessions.py`, `tcu_gateway/protocol.py`, `monitoring/telemetry_validator.py` | Stable `VehicleNetwork.tcu_send`, ECU `execution_count`, gateway stats, M5 CSV (Complete; Stage 5 support). |
| **M6 (Telemetry & Monitoring)** | Add missing `run_member6_suite.py`, `tests/test_member6_*.py`, update `vehicle_bridge.py` clock/speed hooks, maintain `results_table.py` & `dashboard.html` | M5 routing/frame constants (`0x2A0`, `0x2A1`, `0x1F0`), M3 replay SQLite semantics | Missing M6 tests & suite + `results/consolidated.csv` + dashboard screenshots (Stage 4–5). |

### Merge & Branch Policy

1. **Single Integration Branch:** All integration PRs target `integration`; feature branches merge only via PR after passing checks.
2. **File Ownership Gate:** PRs modifying files outside a member's owned directories (especially `shared/`, `vehicle_net/`, `cloud_api/app.py`) require review by the owning member plus Integration Lead.
3. **Mandatory Pre-Merge Commands:** Before merging any branch into `integration`, both `python -m pytest tests/ -v` and `python -m unittest discover -s tcu-gateway/tests -v` (and `python run_all.py` once Step 10 lands) must exit `0` with zero skipped or relaxed assertions.
4. **No Tracked Build Artifacts:** Never commit `node_modules/`, `__pycache__/`, or `.sqlite` runtime databases.

---

## 10. Risks, Assumptions, and Open Items

### Key Risks & Mitigations

- **Windows SQLite & File Locks:** Mitigated in Step 2 by fixing `Store.__init__` handle closing and isolating temporary DB directories per suite run.
- **Hidden False-Pass via Layer Masking:** E.g., M5 ECU interlock hiding a broken gateway, or M3 replay hiding a broken M1 revocation check. Mitigated by mandatory layer-attribution assertions and the 7 mutation tests in Step 9.
- **Clock Drift / Staleness Flakiness:** M5's 1.0s speed staleness window would cause random false rejections during manual browser demos if wall-clock time elapses between speed broadcast and command. Mitigated in Step 7 by injecting deterministic `SimClock` in automated tests and broadcasting fresh speed in the live demo bridge while preserving explicit speed-setter hooks for moving/stale tests.
- **Dual-API Confusion (`api/` vs `cloud_api/`):** Leaving both active risks testing the wrong server. Mitigated in Step 5 by consolidating on `cloud_api/` and marking `api/` deprecated.

### Assumptions (`[Assumed]`)

1. The team standardizes on Python 3.10+ (`3.11+` per M3, `3.14` observed in current environment) and Flask for the unified server rather than running a Node.js + Python polyglot bridge.
2. The driver application runs as a local browser web page (`cloud_api/static/index.html`) served by Flask on `http://127.0.0.1:5001/`.
3. No real cellular carrier, physical CAN hardware, or OS-level TLS certificates are required; all components communicate in-process or over localhost HTTP.
4. Simulated `battery=85` in `monitoring/vehicle_bridge.py:39` satisfies the "optional battery level" field in the project plan when explicitly labelled as simulated.
5. Course deliverable dates remain unset until the team checks the course schedule (per project plan).

### Team Decisions Needed (With Proposed Defaults)

| Open Item | Proposed Default | Needs Sign-off From |
|---|---|---|
| **Common language & framework** | Python 3.10+ with Flask (`cloud_api/`) + `pytest`; deprecate Node `api/` after porting M2's rate limiter & IDOR tests. | M2, M1, All |
| **How the phone app runs** | Browser page at `http://127.0.0.1:5001/` (`cloud_api/static/index.html`) with multi-vehicle dropdown. | M1, M2 |
| **How secrets are loaded** | Ephemeral 32-byte per-vehicle/per-purpose keys generated at runtime in `config.py` (optionally overridable by env vars for external tools), never committed to Git or logged. | M2, M3, M4, M6 |
| **How time works across components** | Shared injectable clock callable: `SimClock` / `TestClock` in all automated suites (`run_all.py`, `pytest`), `time.time` in interactive `run_server.py`. | M3, M5, M6 |
| **Speed arbitration ID & staleness** | Keep Member 5's implemented `0x1F0` (`SPEED_ID`) and `1.0s` (`SPEED_MAX_AGE_S`). | M5, M6 |
| **M6 overlap with M3** | Keep both HMAC defences (recommendation only, no role change); M6 emphasizes state retention, sequence monotonicity, and staleness detection. | M6, M3, Dr. Saed |
| **Member 3 `INTEGRATION.md` drift** | Update `tcu-gateway/docs/INTEGRATION.md` to reflect `0x2A0` (no MAC on CAN) matching the finalized Member 5 role. | M3, M5 |

---

## 11. Definition of Done

Mapped 1-to-1 to the Completion Criteria in `local_instructions/Connected_Vehicle_Group_Project_Plan.md`:

- [ ] **Normal command path works end-to-end:** Login (`alaina`/`chris`) -> Cloud API -> TCU -> Gateway (`0x2A0`) -> Door Lock ECU unlocks & locks; execution count increments by 1 per accepted command.
- [ ] **Normal telemetry return path works end-to-end:** ECU `0x2A1` -> Gateway -> `TelemetryPublisher` -> `TelemetryValidator` -> `GET /vehicle/<vid>/status` and `/monitor/status` display real ECU state.
- [ ] **SMS entry path works end-to-end:** Authenticated SMS flows through `SMSAdapter` -> common `tcu_gateway.Gateway` -> `VehicleNetwork.tcu_send` -> ECU; cannot bypass security checks.
- [ ] **Two accounts & two vehicles isolated:** `alaina`/`veh01` and `chris`/`veh02` each have independent keys, `VehicleNetwork` instances, replay histories, and telemetry state.
- [ ] **Attack 1 (M1 — Expired & Revoked Token):** Succeeds in vulnerable mode (HTTP `200`, ECU unlocks); rejected in secured mode (HTTP `401`, ECU count unchanged).
- [ ] **Attack 2 (M2 — IDOR):** Succeeds in vulnerable mode (`200` cross-owner read/unlock); rejected in secured mode (HTTP `403`, cross-owner ECU count unchanged).
- [ ] **Attack 3 (M3 — Cloud Replay):** Resubmitted valid command executes twice in vulnerable mode (`execution_count == 2`); rejected in secured mode (`duplicate_command`, `execution_count == 1` on real M5 ECU).
- [ ] **Attack 4 (M4 — SMS Spoofing):** Forged owner phone number unlocks door in vulnerable mode; rejected in secured mode (`invalid_json` / `bad_hmac`, ECU locked, count `0`).
- [ ] **Attack 5 (M5 — CAN Injection & Speed Interlock):** Rogue `0x2A0` from `diagnostic` unlocks flat bus in vulnerable mode; in secured mode `CentralGateway` drops `diagnostic -> body` (`no_route`, 0 frames on `body`); moving TCU unlock (`speed > 0`) rejected by ECU interlock (`speed_nonzero`); parked TCU unlock succeeds (`count == 1`).
- [ ] **Attack 6 (M6 — Telemetry Tampering & Replay):** Altered/replayed telemetry corrupts cloud view in vulnerable mode; rejected in secured mode (`bad_hmac` / `stale_sequence`), cloud view retains last verified state.
- [ ] **Supporting Test (M2 — API Abuse):** 50 rapid requests all succeed (`200`) in vulnerable mode; 10 succeed (`200`) and 40 return HTTP `429` in secured mode.
- [ ] **Legitimate requests still work in secured mode:** After every attack test above, fresh valid login, cloud lock/unlock, status read, SMS unlock, parked TCU unlock, and valid telemetry update all succeed.
- [ ] **Layer-attribution mutation checks pass:** All 7 defence-removal mutation tests fail their corresponding suite rows as expected.
- [ ] **Deliverables complete & tracked in Git:** Runnable repository (`run_all.py`, `run_server.py`), setup instructions (`README.md`), architecture figure (`docs/architecture.png`), repeatable attack suites, consolidated CSV (`results/consolidated.csv`), saved test logs (`results/pytest_full.txt`), UI & dashboard screenshots, and final report material.
