# Member Task Guide

This document gives each team member a self-contained description of their role, deliverables, test cases, interfaces, and stage-by-stage work. All six sections follow the same structure so they can be compared side by side.

> [!IMPORTANT]
> Member 5's section is the most detailed because it reflects the redesigned role finalized after the original plan was written.

---

## Member 1 — Driver Application and Sessions

### Purpose

Member 1 builds the user-facing application that drivers use to authenticate, send lock/unlock commands, and view vehicle status. This is the entry point to the entire system.

### What to build

- Phone-style interface (web or desktop GUI) with login, logout, lock, unlock, and status views.
- Session management on the client side: store the token returned by Member 2's login endpoint, attach it to every request, and clear it on logout.
- Status display that shows the current door state and any error/rejection messages.
- Files/endpoints: `cloud_api/static/index.html` (phone UI with `/vehicles` selector and IDOR target override), `cloud_api/sessions.py` (`SessionStore`), `run_member1_suite.py`, `attacks/expired_token.py`, `tests/test_sessions.py`, `tests/test_cloud_ui.py`; calls `/login`, `/logout`, `/vehicles`, `/vehicle/<vid>/status`, and `/vehicle/<vid>/command`.

### Attack: expired or revoked token reuse

- Capture a valid session token.
- Log out (or wait for expiration).
- Resubmit a lock/unlock command using the stale token.
- **Observable result (vulnerable mode):** The command is forwarded and the ECU acts on it.
- **Observable result (secured mode):** The API returns an HTTP 401/403 and no command is forwarded; ECU execution count does not change.

### Countermeasure

Server-side token expiration and logout revocation, implemented jointly with Member 2. On every protected request the server checks whether the token is expired and whether it has been revoked (logout adds the token to a revocation list or deletes the server-side session).

### Required secured-mode result

The API rejects the request (HTTP 401 or 403). No command reaches the TCU or ECU. ECU execution count remains unchanged from before the attack request.

### Test cases

| # | Input | Starting state | Vulnerable outcome | Secured outcome |
|---|-------|---------------|-------------------|----------------|
| 1.1 | Login with valid credentials | No active session | Login succeeds; token returned | Login succeeds; token returned |
| 1.2 | Send unlock with valid, active token | Logged in; door locked | Door unlocks; execution count +1 | Door unlocks; execution count +1 |
| 1.3 | Send unlock with expired token | Token has passed its TTL; door locked | Door unlocks (token not checked) | API returns 401; execution count unchanged |
| 1.4 | Send unlock after logout (revoked token) | User logged out; door locked | Door unlocks (revocation not checked) | API returns 401; execution count unchanged |
| 1.5 | View status with valid token | Logged in; door locked | Status shows "locked" | Status shows "locked" |

Test 1.2 and 1.5 confirm legitimate use still works in secured mode.

### Interfaces

| Direction | What | With whom |
|-----------|------|-----------|
| Consumes | Login endpoint, token format, status and command API | Member 2 |
| Provides | Authenticated HTTP requests (token in header) | Member 2 |

### Evidence to deliver

- Screenshots of the UI showing login, unlock, status, and logout flows.
- Test output showing HTTP response codes for valid, expired, and revoked tokens.
- ECU execution counts (from Member 5's counter, via the results table) confirming no execution on rejected tokens.

### Known limitations

- The test uses expired or explicitly revoked tokens. Detecting a stolen token that is still within its validity window is outside core scope.
- The application does not implement real TLS; the token travels in the clear within the testbed.

### Work by stage

| Stage | Work |
|-------|------|
| 1 | Agree on token format and API endpoints with Member 2. Create sample valid and expired tokens. |
| 2 | Build the UI, login/logout flow, and lock/unlock buttons. Connect to Member 2's API. Verify normal operation end to end. |
| 3 | Write the attack script: capture a token, expire/revoke it, resubmit. Record vulnerable-mode results. |
| 4 | Enable server-side checks (with Member 2). Rerun attack; record secured-mode results. |
| 5 | Integration testing, screenshots, evidence collection, report section. |

---

## Member 2 — Cloud API and Authorization

### Purpose

Member 2 builds the cloud-side API that authenticates users, enforces vehicle ownership, routes commands to the TCU, and applies rate limiting. This is the authorization boundary between the internet and the vehicle.

### What to build

- REST API with endpoints: `/login`, `/logout`, `/vehicles`, `/vehicle/<vid>/status`, `/vehicle/<vid>/command`, `/vehicle/<vid>/speed` (`api/` Node prototype deprecated per `D-INT-1`; see `api/DEPRECATED.md`).
- Two user accounts and two vehicle records with distinct ownership (`testing/lab_fixtures.py`: `alaina`/`veh01`, `chris`/`veh02`).
- Server-side session/token store with expiration and revocation support (`cloud_api/sessions.py`, shared with Member 1).
- Ownership check (`OWNER_CHECK`): on every `/vehicle/<vid>/*` request, verify the authenticated user owns the requested vehicle.
- Rate limiter (`cloud_api/rate_limiter.py`): per-user request cap (`10 req/60s` on `/vehicle/*`, `/login` excluded).
- Files: `cloud_api/app.py`, `cloud_api/rate_limiter.py`, `run_member2_suite.py`, `attacks/idor.py`, `attacks/api_abuse.py`, `tests/test_cloud_authorization.py`.

### Attack: unauthorized vehicle access (IDOR)

- Log in as User A.
- Change the vehicle ID in a `/status` or `/command` request to User B's vehicle.
- **Observable result (vulnerable mode):** The request succeeds; User A reads or commands User B's vehicle.
- **Observable result (secured mode):** The API returns HTTP 403; no command reaches the TCU; ECU execution count unchanged.

### Countermeasure

Server-side ownership verification on every status and command endpoint. The server derives the user identity from the token and checks the ownership table before processing the request.

### Required secured-mode result

Cross-owner reads return HTTP 403 with no vehicle data. Cross-owner commands return HTTP 403 and no command is forwarded to the TCU. ECU execution count unchanged.

### Test cases

| # | Input | Starting state | Vulnerable outcome | Secured outcome |
|---|-------|---------------|-------------------|----------------|
| 2.1 | User A requests status for own vehicle | Logged in; vehicle exists | 200 with status data | 200 with status data |
| 2.2 | User A requests status for User B's vehicle | Logged in; vehicle belongs to B | 200 with B's status (no check) | 403; no data returned |
| 2.3 | User A sends unlock to own vehicle | Logged in; door locked | Door unlocks; execution count +1 | Door unlocks; execution count +1 |
| 2.4 | User A sends unlock to User B's vehicle | Logged in; vehicle belongs to B; door locked | Door unlocks (no ownership check) | 403; execution count unchanged |
| 2.5 | 50 rapid requests from User A (rate limit test) | Logged in; rate limit set to 10/minute | All 50 succeed | First 10 succeed; remaining return 429 |
| 2.6 | User A sends unlock to own vehicle (legitimate use) | Logged in; door locked | Door unlocks; execution count +1 | Door unlocks; execution count +1 |

Test 2.1, 2.3, and 2.6 confirm legitimate use in secured mode.

### Interfaces

| Direction | What | With whom |
|-----------|------|-----------|
| Consumes | Authenticated HTTP requests with token | Member 1 |
| Provides | Validated command (vehicle ID, command ID, action, timestamp, source, HMAC) forwarded to TCU | Member 3 |
| Provides | Token validation, session revocation | Member 1 |
| Provides | Status data incorporating telemetry | Member 6 |

### Evidence to deliver

- API response logs showing 200, 403, and 429 codes for each test case.
- Before-and-after results table rows.
- Rate-limiter configuration and test output.

### Known limitations

- Rate limiting is per-authenticated-user; unauthenticated flood (DDoS) is outside scope.
- Ownership data is a static test fixture, not a production database.

### Work by stage

| Stage | Work |
|-------|------|
| 1 | Define API endpoints, token format, and command schema with Members 1 and 3. Create two users and two vehicles. |
| 2 | Build the API server with login, status, and command endpoints. Connect to Member 3's TCU intake. Verify normal lock/unlock round trip. |
| 3 | Write the IDOR attack script (change vehicle ID). Record vulnerable-mode results. |
| 4 | Add ownership checks and rate limiter. Rerun attacks; record secured-mode results. |
| 5 | Integration testing, evidence collection, API-abuse test, report section. |

---

## Member 3 — TCU Gateway and Command Replay

### Purpose

Member 3 builds the TCU gateway that receives validated commands from the cloud (and SMS path), authenticates them with HMAC, enforces one-time execution, and translates approved commands into CAN frames sent to Member 5's vehicle network.

### What to build

- TCU command intake endpoint (receives commands from Member 2's cloud API and Member 4's SMS path).
- HMAC verification using a per-vehicle shared secret.
- Timestamp window check (reject commands older than a configured window).
- Atomic "command ID not seen" check (processed-command set).
- CAN frame handoff: after all checks pass, emits command frame (`tcu_gateway/gateway.py`) through Member 6's `monitoring/vehicle_bridge.py::VehicleTelemetryBridge` (sole live handoff per `D-INT-2`) which builds plain `CanFrame` (`0x2A0` via `shared/can_frame.py`) and calls `VehicleNetwork.tcu_send`.
- No HMAC, command ID, or authentication data goes onto the CAN bus.
- Files: `tcu-gateway/tcu_gateway/gateway.py` (`Gateway`, `Store`, `_verify_hmac`), `tcu-gateway/tcu_gateway/protocol.py`, `tcu-gateway/tcu_gateway/demo.py`, `tcu-gateway/docs/INTEGRATION.md`, `tcu-gateway/tests/`, `run_member3_suite.py`, `attacks/replay.py`, `tests/test_command_tap_and_trace.py`.

### Attack: cloud command replay

- Capture a legitimately accepted command (with valid HMAC, command ID, timestamp).
- Resubmit the identical command.
- **Observable result (vulnerable mode):** The command is accepted again; ECU execution count increments a second time.
- **Observable result (secured mode):** The replayed command is rejected (duplicate command ID); ECU execution count remains at 1.

### Countermeasure

HMAC authentication over the canonical command representation, timestamp freshness window, and an atomic processed-command-ID check. All three must pass before the TCU sends a CAN frame.

### Required secured-mode result

A previously accepted command executes only once. The ECU execution count (from Member 5's ECU) is 1 after the original and the replay, not 2.

### Test cases

| # | Input | Starting state | Vulnerable outcome | Secured outcome |
|---|-------|---------------|-------------------|----------------|
| 3.1 | Valid command with correct HMAC and fresh timestamp | No prior commands | Command accepted; ECU execution count 1 | Command accepted; ECU execution count 1 |
| 3.2 | Replay of the command from 3.1 | Command 3.1 already processed | Command accepted again; ECU execution count 2 | Rejected (duplicate command ID); execution count still 1 |
| 3.3 | Command with invalid HMAC | No prior commands; door locked | Accepted (no HMAC check) | Rejected; execution count unchanged |
| 3.4 | Command with expired timestamp | No prior commands; door locked | Accepted (no freshness check) | Rejected; execution count unchanged |
| 3.5 | Valid new command (different command ID) | Prior commands processed; door locked | Accepted; execution count +1 | Accepted; execution count +1 |

Test 3.1 and 3.5 confirm legitimate use in secured mode.

### Interfaces

| Direction | What | With whom |
|-----------|------|-----------|
| Consumes | Validated command (vehicle ID, command ID, action, timestamp, source, HMAC) | Member 2 |
| Consumes | SMS-sourced command (same schema after Member 4's parsing) | Member 4 |
| Provides | Plain CAN frame via `VehicleNetwork.tcu_send` | Member 5 |
| Uses | `CanFrame` dataclass, `door_command` builder from `shared/can_frame.py` | Member 5 (shared code) |

### Evidence to deliver

- Gateway logs showing HMAC pass/fail, timestamp check, and command-ID deduplication.
- ECU execution counts (from Member 5) proving single execution.
- Before-and-after results table rows.

### Known limitations

- HMAC uses a shared symmetric secret; compromise of the secret is outside scope.
- The "executes only once" claim relies on Member 5's ECU execution counter as evidence, not the TCU's own log.
- After the TCU sends a frame, the CAN-level delivery is Member 5's responsibility.

### Work by stage

| Stage | Work |
|-------|------|
| 1 | Define command schema and HMAC format with Member 2. Agree on `CanFrame` format and `tcu_send` interface with Member 5. Agree on SMS command schema with Member 4. |
| 2 | Build TCU gateway: command intake, HMAC verify (disabled in vulnerable mode), frame builder, call `tcu_send`. Use `RecordingBus` stub if Member 5's network is not ready. |
| 3 | Write replay attack script. Record vulnerable-mode results. |
| 4 | Enable HMAC check, timestamp window, and command-ID dedup. Rerun replay; record secured-mode results. |
| 5 | Integration with Member 5's live network. Cross-path test with Member 4's SMS. Evidence collection, report section. |

---

## Member 4 — SMS Entry Path and Spoofing

### Purpose

Member 4 builds the alternate SMS entry path into the TCU and demonstrates that an unauthenticated SMS channel can be spoofed. The same TCU validator (Member 3) must protect both paths.

### What to build

- Local SMS emulator (`SMSEmulator`) & `SMSAdapter` in `tcu-gateway/tcu_gateway/sms.py`, wired into live Flask `POST /sms/send` (`cloud_api/app.py`).
- SMS-to-TCU bridge: forwards structured/legacy commands into shared `tcu_gateway.Gateway` (`Store` + `VehicleTelemetryBridge` -> `VehicleNetwork.tcu_send`).
- Spoofed-sender attack script: sends forged/unstructured and bad-HMAC SMS commands.
- Files: `tcu-gateway/tcu_gateway/sms.py`, `tcu-gateway/tests/test_sms.py`, `run_member4_suite.py`, `attacks/sms_spoof.py`, `tests/test_sms_integration.py`.

### Attack: SMS sender spoofing

- Send an SMS unlock command with a forged sender phone number (the authorized owner's number) while vulnerable mode trusts the phone number as authentication.
- **Observable result (vulnerable mode):** The command is accepted; door unlocks; ECU execution count +1.
- **Observable result (secured mode):** The command is rejected (invalid HMAC or missing authentication); door stays locked; ECU execution count unchanged.

### Countermeasure

Authenticated structured SMS commands using the same HMAC, command ID, and timestamp scheme as the cloud path, enforced by Member 3's common gateway validator. The phone number is metadata only; authentication comes from the HMAC.

### Required secured-mode result

A forged sender without the HMAC key cannot unlock the door. ECU execution count unchanged. The door stays locked.

### Test cases

| # | Input | Starting state | Vulnerable outcome | Secured outcome |
|---|-------|---------------|-------------------|----------------|
| 4.1 | Valid SMS from authorized number with correct HMAC | Door locked; no prior commands | Door unlocks; execution count +1 | Door unlocks; execution count +1 |
| 4.2 | SMS from spoofed number, no HMAC | Door locked | Door unlocks (number trusted) | Rejected (no HMAC); execution count unchanged |
| 4.3 | SMS from spoofed number with guessed/invalid HMAC | Door locked | Door unlocks (HMAC not checked) | Rejected (HMAC invalid); execution count unchanged |
| 4.4 | Valid SMS unlock (legitimate use after countermeasure) | Door locked | Door unlocks; execution count +1 | Door unlocks; execution count +1 |

Test 4.1 and 4.4 confirm legitimate use in secured mode.

### Interfaces

| Direction | What | With whom |
|-----------|------|-----------|
| Provides | Parsed SMS command (same schema: vehicle ID, command ID, action, timestamp, source, HMAC) | Member 3 (via TCU validator) |
| Consumes | TCU validation result (accept/reject) | Member 3 |

### Evidence to deliver

- SMS emulator output showing the forged message and the TCU's response.
- ECU execution counts confirming no execution on spoofed messages in secured mode.
- Before-and-after results table rows.
- Evidence that both entry paths (cloud and SMS) enforce the same security checks.

### Known limitations

- The SMS emulator is local; it does not simulate a real cellular network.
- SMS authentication relies on the same HMAC mechanism as the cloud path (Member 3), so the defence is not unique to SMS.

### Work by stage

| Stage | Work |
|-------|------|
| 1 | Agree on SMS text format and how the parsed command maps to the shared command schema with Member 3. |
| 2 | Build SMS emulator and parser. Connect to Member 3's TCU gateway. Verify a legitimate SMS unlock works end to end. |
| 3 | Write spoofing attack script (forged sender number). Record vulnerable-mode results. |
| 4 | Enable HMAC-based authentication on SMS path (via Member 3's shared validator). Rerun spoofing; record secured-mode results. |
| 5 | Cross-path test: show that cloud replay and SMS spoofing are both blocked by the same validator. Evidence collection, report section. |

---

## Member 5 — CAN Network Segmentation and Door Lock ECU

> [!IMPORTANT]
> This is the redesigned role. It replaces the original "CAN bus and door lock ECU" assignment that used HMAC and a monotonic counter at the ECU.

### Purpose

Member 5 builds the in-vehicle network layer: a segmented CAN bus with a central gateway and a door lock ECU with a speed-based safety interlock. This is the only component that covers the in-vehicle network itself; all other members operate above the TCU-to-CAN boundary.

### What to build

**Network infrastructure:**

- `shared/can_frame.py` — `CanFrame` frozen dataclass with fields: `arb_id` (int), `data` (bytes, up to 8), `sender` (str, set by `CanNode.send`), `trace` (dict, out-of-band metadata, not compared). DLC is implicit as `len(data)`. Source segment is not stored on the frame; the gateway determines it via its `GatewayPort` adapters (one per segment). Builder functions: `door_command(action, origin)` → arb ID `0x2A0`, DLC 3; `door_status(locked)` → arb ID `0x2A1`; `speed_frame(kph)` → arb ID `0x1F0`. Parsers that reject wrong DLC or unknown action codes. Constants for all arbitration IDs. Agreed with Member 3.
- `shared/security_events.py` — `SecurityEvent` dataclass, `EventSink` protocol, `ListSink` implementation. Events never contain tokens or secrets. Agreed with Member 6.
- `vehicle_net/sim_clock.py` — `SimClock` providing deterministic time (never the real clock).
- `vehicle_net/node.py` — `CanNode` base class (receives frames).
- `vehicle_net/segment.py` — `CanSegment` with synchronous broadcast to all attached nodes except the sender. Maintains a frame history list.
- `vehicle_net/network.py` — `VehicleNetwork` with:
  - `build(mode: SecurityMode)` — wires flat bus (vulnerable) or three segments with gateway (secured).
  - `tcu_send(frame: CanFrame)` — entry point called by Member 3's TCU.
  - Segment accessors.
- `vehicle_net/gateway.py` — `RoutingPolicy` (loads from `vehicle_net/routing_policy.json`), `Decision` enum (FORWARD / DROP), `CentralGateway`, and `GatewayPort` adapter (so the gateway knows which segment a frame arrived on).
- `vehicle_net/door_ecu.py` — `DoorState` enum, `DoorLockECU` with `interlock_allows(action, speed)`, `handle_command(frame)`, `execution_count` property, `audit_log` list.
- `vehicle_net/speed_sender.py` — Periodically broadcasts `0x1F0` frames on the body segment.
- `vehicle_net/modes.py` — `SecurityMode` enum (`VULNERABLE`, `SECURED`), passed via constructors, never global.

**Routing policy (`vehicle_net/routing_policy.json`):**

Default deny. Required rules:
- Telematics → body for `0x2A0` (door command).
- Body → telematics for `0x2A1` (door status).

Optional rule:
- Body → diagnostic for `0x1F0` (speed, read-only).
- If included, there must still be no diagnostic → body rule.
- A test must show a speed frame sent from diagnostic is dropped.

IDs stored as hex strings. The loader must fail on a rule referencing an undeclared segment.

**Attack code:**

- `attacks/rogue_node.py` — `RogueNode` with `inject_unlock()`, `replay(frame)`, optional `flood`.
- `attacks/can_injection.py` — standalone CLI wrapper over `testing/scenarios.py` and `run_member5_suite.py`.

**Testing infrastructure:**

- `testing/stubs.py` — `RecordingBus` (Member 3 can test TCU without the full network), `FakeTcu` (Member 5 can test without Member 3).
- `testing/scenarios.py` — `Scenario` dataclass, `Result` dataclass, `ALL_SCENARIOS` list, `run(scenario, mode)` function.
- `tests/test_segment.py` — segment broadcast and isolation tests.
- `tests/test_gateway.py` — gateway routing tests (see gateway test table below).
- `tests/test_door_ecu.py` — ECU state machine and interlock tests.
- `tests/test_injection.py` — rogue node injection in both modes.
- `tests/test_tcu_integration.py` — TCU-to-ECU path with `FakeTcu`.
- `run_member5_suite.py` — runs every scenario in both modes, writes before/after rows for Member 6's consolidated table, exits nonzero on mismatch.

**Frame format (classical CAN, fits in 8 bytes):**

| Frame | Arb ID | DLC | Byte 0 | Byte 1 | Byte 2 | Notes |
|-------|--------|-----|--------|--------|--------|-------|
| Door command | `0x2A0` | 3 | Action: `0x01` lock, `0x02` unlock | Target: `0x00` all doors | Origin: `0x01` cloud, `0x02` SMS (for logs only; ECU must not trust it) | |
| Door status | `0x2A1` | — | Door state | — | — | Sent by ECU on body segment |
| Speed | `0x1F0` | — | Speed in kph | — | — | Broadcast by speed sender on body segment |

A trace dict (command ID, test ID) travels as out-of-band metadata for security events only. The gateway and ECU must never use it to make decisions.

Vehicle ID is not in the frame; each simulated vehicle has its own network instance, and Member 3 checks the vehicle ID before sending.

### Attack: CAN injection from an untrusted segment

A rogue node on the diagnostic/infotainment segment injects a forged unlock frame using the real door-command arbitration ID (`0x2A0`).

- **Observable result (vulnerable mode):** The rogue frame reaches the ECU on the flat bus; door unlocks; ECU execution count increments.
- **Observable result (secured mode):** The gateway drops the frame (diagnostic → body for `0x2A0` is not in the allowlist); the frame never reaches the body segment; door stays locked; ECU execution count is 0.

### Countermeasures

1. **Gateway routing allowlist (default deny).** Only explicitly listed (source segment, arbitration ID) pairs are forwarded. The routing policy file is the single source of truth.
2. **ECU-side safety interlock.** The door lock ECU rejects unlock when vehicle speed > 0. Unknown or stale speed (no speed frame within the staleness window, proposed 1 second) is treated as moving (fail-safe).

### Required secured-mode results

- Diagnostic-segment frames never reach the body bus.
- No unlock happens while moving.
- Parked TCU unlock still works (execution count 1).

### Test cases

| # | Input | Starting state | Vulnerable outcome | Secured outcome |
|---|-------|---------------|-------------------|----------------|
| 5.1 | Rogue node injects `0x2A0` unlock on diagnostic segment; speed = 0 (parked) | Door locked; speed 0 | Door unlocks; execution count +1 | Gateway drops frame; door stays locked; execution count 0 |
| 5.2 | Rogue node injects `0x2A0` unlock on diagnostic segment; speed = 60 (moving) | Door locked; speed 60 | Door unlocks (flat bus, no interlock) | Gateway drops frame; door stays locked; execution count 0 |
| 5.3 | TCU sends `0x2A0` unlock via `tcu_send`; speed = 0 (parked) | Door locked; speed 0 | Door unlocks; execution count +1 | Door unlocks; execution count 1 (legitimate use) |
| 5.4 | TCU sends `0x2A0` unlock via `tcu_send`; speed = 60 (moving) | Door locked; speed 60 | Door unlocks (no interlock) | Interlock rejects; door stays locked; execution count 0 |

Test 5.3 is the critical "legitimate use still works" test.

**Gateway routing test table (one test each):**

| # | Frame | Source segment | Expected decision |
|---|-------|---------------|-------------------|
| G1 | `0x2A0` | Telematics | FORWARD to body |
| G2 | `0x2A0` | Diagnostic | DROP |
| G3 | `0x2A0` | Body | DROP (wrong direction) |
| G4 | `0x2A1` | Body | FORWARD to telematics |
| G5 | `0x2A1` | Diagnostic | DROP |
| G6 | Unknown ID | Any | DROP |

### Interfaces

| Direction | What | With whom |
|-----------|------|-----------|
| Consumes | `VehicleNetwork.tcu_send(frame)` calls from TCU | Member 3 |
| Provides | `CanFrame` dataclass, builders, constants (`shared/can_frame.py`) | Member 3 |
| Provides | `RecordingBus` stub for TCU testing | Member 3 |
| Provides | `SecurityEvent` sink, door state, speed telemetry | Member 6 |
| Provides | ECU execution count and door state for results table | All members |

### Evidence to deliver

- Gateway routing test results (all six cases).
- Injection test results showing ECU state and execution count in both modes.
- Interlock test showing rejection of unlock while moving.
- Before-and-after results table rows written by `run_member5_suite.py`.
- Segment frame histories showing that dropped frames never appear on the body segment.

### Known limitations

- **No per-frame authentication.** The CAN demonstration uses software bus segments and a gateway allowlist; it does not authenticate individual frames. Per-frame authentication (similar to AUTOSAR SecOC) is an optional extension, not core scope.
- **Compromised TCU.** A compromised TCU sending allowed IDs from the telematics segment is outside what segmentation can stop. The TCU path relies on Member 3's upstream command validation.
- **Physical body segment access.** A node physically on the body segment could inject frames that bypass the gateway. This is an inherent limitation of network segmentation without per-frame authentication.
- **Deterministic simulation.** Delivery is synchronous and in-memory; real CAN timing, arbitration, and error handling are not modelled.

### Work by stage

| Stage | Work |
|-------|------|
| 1 | Define `CanFrame` format and `tcu_send` interface with Member 3. Define `SecurityEvent` format with Member 6. Agree on routing policy structure. Create `shared/can_frame.py` and `shared/security_events.py`. Publish `RecordingBus` and `FakeTcu` stubs. |
| 2 | Build segments, gateway, door lock ECU, speed sender, and `VehicleNetwork.build` for both modes. Verify that a legitimate TCU unlock round trip works. Verify door status is broadcast back. |
| 3 | Build `RogueNode`. Run injection tests on the flat bus (vulnerable mode). Record baseline results with execution counts. |
| 4 | Enable segmented mode and interlock. Rerun the same injection tests. Run all gateway routing tests. Verify parked TCU unlock still works. Record secured-mode results. |
| 5 | Integration with Member 3's live TCU (replace `FakeTcu`). Run `run_member5_suite.py`. Provide execution counts and results rows to Member 6. Evidence collection, report section. |

---

## Member 6 — Telemetry Integrity and Monitoring

### Purpose

Member 6 builds the status return path (vehicle → cloud → application) and the shared event dashboard. This member ensures telemetry data is authentic and fresh before it updates what the user sees.

### What to build

- Telemetry validation module (`monitoring/telemetry_validator.py`): `TelemetryPublisher` & `TelemetryValidator` verifying HMAC-SHA256, monotonic sequence, and timestamps (`max_age_s=120`).
- Status & CAN bridge (`monitoring/vehicle_bridge.py`): connects `tcu_gateway.Gateway` to Member 5 `VehicleNetwork.tcu_send` and `0x2A1` door status back through `TelemetryTestAdapter`.
- Shared event dashboard (`monitoring/dashboard.py`, `monitoring/static/dashboard.html`): collects 7-field `SecurityEvent` records and serves `/monitor`.
- Consolidated before-and-after results table (`monitoring/results_table.py`, `run_all.py`).
- Telemetry test adapter (`monitoring/telemetry_adapter.py`): `alter_next` and `replay_next` controlled injection hooks.
- Files: `monitoring/*.py`, `config.py`, `run_all.py`, `run_member6_suite.py`, `attacks/telemetry_tamper.py`, `tests/test_member6_telemetry.py`, `tests/test_member6_api.py`, `tests/test_results_table.py`.

### Attack: telemetry tampering

- Intercept a door-state or battery-status telemetry record in the test adapter.
- Modify the state value (e.g., change "locked" to "unlocked" or alter battery level).
- Forward the modified record.
- **Observable result (vulnerable mode):** The cloud view updates to show the tampered value.
- **Observable result (secured mode):** The tampered record is rejected (HMAC mismatch); the cloud view retains the last verified state.

### Countermeasure

Authenticated telemetry with HMAC and a sequence counter. The validator checks the HMAC and sequence number before accepting the record. Stale or modified records are rejected, and the last verified state is retained.

### Required secured-mode result

Altered telemetry data is rejected (HMAC or sequence check fails). The cloud/dashboard view retains the last verified state, not the tampered value.

### Test cases

| # | Input | Starting state | Vulnerable outcome | Secured outcome |
|---|-------|---------------|-------------------|----------------|
| 6.1 | Valid telemetry record (correct HMAC, next sequence) | Cloud view shows "locked" | Cloud view updates to new state | Cloud view updates to new state |
| 6.2 | Tampered telemetry (modified door state, broken HMAC) | Cloud view shows "locked" | Cloud view updates to tampered value | Rejected; cloud view retains "locked" |
| 6.3 | Replayed telemetry (old sequence number, valid HMAC) | Cloud view shows "locked"; sequence 5 already seen | Cloud view accepts (no sequence check) | Rejected (stale sequence); cloud view unchanged |
| 6.4 | Valid telemetry after a rejected record | Record 6.2 rejected; cloud view shows "locked" | N/A | Cloud view updates normally (legitimate use confirmed) |

Test 6.1 and 6.4 confirm legitimate use in secured mode.

### Interfaces

| Direction | What | With whom |
|-----------|------|-----------|
| Consumes | Door state, speed telemetry, security events | Member 5 |
| Consumes | `SecurityEvent` records from all components | All members |
| Provides | Validated telemetry to cloud status endpoint | Member 2 |
| Provides | Consolidated results table | All members |
| Uses | `SecurityEvent` dataclass, `EventSink` protocol from `shared/security_events.py` | Member 5 (shared code) |

### Evidence to deliver

- Telemetry validation test output showing acceptance and rejection.
- Dashboard screenshots showing security events from all components.
- Consolidated before-and-after results table.
- Evidence that last-verified-state is retained after tampering.

### Known limitations

- The HMAC-based telemetry authentication uses the same general mechanism as Member 3's command authentication (see the "Recommendation for discussion" section in the project plan).
- The test adapter simulates in-transit modification; real telemetry interception scenarios are not modelled.

### Work by stage

| Stage | Work |
|-------|------|
| 1 | Define `SecurityEvent` format with Member 5. Define telemetry record schema (vehicle ID, sequence, timestamp, door state, battery, HMAC). Agree on `EventSink` protocol. |
| 2 | Build telemetry validator and status return path. Build the event dashboard. Connect to Member 5's door state and speed data. Verify normal telemetry flow. |
| 3 | Build the telemetry test adapter (controlled injection point). Modify telemetry in transit. Record vulnerable-mode results. |
| 4 | Enable HMAC and sequence checking. Rerun tampering tests. Record secured-mode results. |
| 5 | Aggregate all members' results into the consolidated table. Integration testing, dashboard screenshots, evidence collection, report section. |

---

## Dependency Table

This table shows who needs what from whom, and by which stage the dependency must be resolved.

| Consumer | Provider | What is needed | Required by stage |
|----------|----------|---------------|-------------------|
| Member 1 | Member 2 | API endpoint definitions, token format | Stage 1 |
| Member 1 | Member 2 | Working login, status, command endpoints | Stage 2 |
| Member 2 | Member 1 | Authenticated HTTP requests (token in header) | Stage 2 |
| Member 2 | Member 3 | TCU command intake interface (to forward commands) | Stage 2 |
| Member 2 | Member 6 | Validated telemetry for status endpoint | Stage 2 |
| Member 3 | Member 2 | Command schema (vehicle ID, command ID, action, timestamp, HMAC) | Stage 1 |
| Member 3 | Member 4 | SMS command schema (same format after parsing) | Stage 1 |
| Member 3 | Member 5 | `CanFrame` dataclass, `tcu_send` interface | Stage 1 |
| Member 3 | Member 5 | `RecordingBus` stub for TCU testing | Stage 2 |
| Member 3 | Member 5 | Working `VehicleNetwork.tcu_send` | Stage 5 |
| Member 4 | Member 3 | TCU validator interface (to submit parsed SMS commands) | Stage 1 |
| Member 5 | Member 3 | `tcu_send` calls (TCU sending frames into the network) | Stage 5 |
| Member 5 | Member 6 | `SecurityEvent` / `EventSink` protocol agreement | Stage 1 |
| Member 6 | Member 5 | Door state, speed telemetry, security events | Stage 2 |
| Member 6 | All | `SecurityEvent` records from all components | Stage 2–5 |
| All | Member 5 | ECU execution count for results evidence | Stage 3 |
| All | Member 6 | Consolidated results table | Stage 5 |

> [!NOTE]
> Members 3 and 5 can develop independently until Stage 5 by using the stubs in `testing/stubs.py`: Member 3 uses `RecordingBus` and Member 5 uses `FakeTcu`.
