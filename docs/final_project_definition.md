# Final Project Definition

This document describes what a successful finished project looks like: the repository layout, how to run it, what normal operation looks like, what each attack demonstrates, and how to verify every requirement is met.

> [!IMPORTANT]
> Describe results as observed test outcomes, not universal guarantees, as required by the project plan.

---

## Repository Layout

```
Computer_Security/
├── README.md                        # Unified setup, run_server.py, and test commands
├── pyproject.toml                   # Editable packaging mapping tcu_gateway -> tcu-gateway/tcu_gateway
├── requirements.txt                 # Pinned Python dependencies (Flask==3.1.3, pytest==9.2.0, setuptools)
├── config.py                        # TestbedConfig unified vulnerable/secured configuration
├── run_server.py                    # Unified local Flask server (--mode vulnerable|secured)
├── run_all.py                       # Runs Member 1..6 suites -> results/consolidated.csv
├── run_member1_suite.py             # Member 1 token auth & lifecycle suite -> results/member1.csv
├── run_member2_suite.py             # Member 2 IDOR & rate-limiter suite -> results/member2.csv
├── run_member3_suite.py             # Member 3 TCU HMAC & replay suite -> results/member3.csv
├── run_member4_suite.py             # Member 4 SMS spoof & replay suite -> results/member4.csv
├── run_member5_suite.py             # Member 5 CAN segmentation & interlock suite -> results/member5.csv
├── run_member6_suite.py             # Member 6 telemetry tamper & freshness suite -> results/member6.csv
│
├── cloud_api/                       # Members 1 & 2: Driver App UI, sessions, rate limiter, & Cloud API
│   ├── app.py                       # /login, /logout, /vehicles, /vehicle/<vid>/*, /sms/send, /monitor*
│   ├── sessions.py                  # Server-side SessionStore (TTL + revocation)
│   ├── rate_limiter.py              # Per-user sliding-window RateLimiter (10 req/60s on /vehicle/*)
│   └── static/index.html            # Phone-style multi-vehicle UI with IDOR override input
│
├── api/                             # Deprecated Express prototype (see api/DEPRECATED.md per D-INT-1)
│   └── DEPRECATED.md
│
├── tcu-gateway/                     # Members 3 & 4: TCU command validator & SMS adapter
│   ├── tcu_gateway/
│   │   ├── gateway.py               # Gateway, SQLite replay Store, HMAC-SHA256, freshness, _verify_hmac seam
│   │   ├── protocol.py              # Command schema, canonical JSON signing, wire parser
│   │   ├── sms.py                   # SMSAdapter, SMSEmulator, legacy fallback
│   │   └── demo.py                  # Standalone TCU smoke demo
│   ├── docs/INTEGRATION.md          # M3 -> M6 VehicleTelemetryBridge interface contract
│   └── tests/                       # 45 unit tests (python -m unittest discover -s tcu-gateway/tests -v)
│
├── shared/                          # Shared code (Members 5+3, 5+6)
│   ├── can_frame.py                 # CanFrame dataclass, door_command (0x2A0), door_status (0x2A1), speed (0x1F0)
│   └── security_events.py           # 7-field SecurityEvent, EventSink protocol, ListSink
│
├── vehicle_net/                     # Member 5: Segmented CAN network, CentralGateway, & DoorLockECU
│   ├── sim_clock.py                 # Deterministic SimClock
│   ├── node.py                      # CanNode base class
│   ├── segment.py                   # CanSegment (broadcast, history)
│   ├── network.py                   # VehicleNetwork.build, tcu_send
│   ├── gateway.py                   # RoutingPolicy, Decision, CentralGateway, GatewayPort
│   ├── door_ecu.py                  # DoorState, DoorLockECU, speed interlock, execution_count
│   ├── speed_sender.py              # SpeedSender broadcasting 0x1F0 frames on body segment
│   ├── modes.py                     # SecurityMode enum
│   └── routing_policy.json          # Default-deny CAN gateway forwarding allowlist
│
├── attacks/                         # Standalone per-attack CLI demonstrators (--mode vulnerable|secured|both)
│   ├── _cli.py                      # Shared CLI reporting wrapper
│   ├── expired_token.py             # Member 1 (1.3, 1.4)
│   ├── idor.py                      # Member 2 (2.2, 2.4)
│   ├── api_abuse.py                 # Member 2 (2.5)
│   ├── replay.py                    # Member 3 (3.2)
│   ├── sms_spoof.py                 # Member 4 (4.2, 4.3)
│   ├── rogue_node.py                # Member 5 RogueNode helper
│   ├── can_injection.py             # Member 5 (5.1, 5.2, 5.4)
│   └── telemetry_tamper.py          # Member 6 (6.2, 6.3)
│
├── testing/                         # Shared test infrastructure & lab fixtures
│   ├── lab_fixtures.py              # Centralized lab-only accounts, vehicle ownership, & trusted SMS numbers
│   ├── clock_utils.py               # epoch_sim_clock() reusing SimClock
│   ├── suite_utils.py               # Evidence-derived stopping-layer classification & CSV writers
│   ├── stubs.py                     # RecordingBus, FakeTcu
│   └── scenarios.py                 # Scenario, Result, ALL_SCENARIOS, run (veh01)
│
├── monitoring/                      # Member 6: Telemetry integrity, EventJournal, & Bridge
│   ├── vehicle_bridge.py            # VehicleTelemetryBridge: M3 -> M5 tcu_send handoff + 0x2A1 bridge
│   ├── dashboard.py                 # EventJournal (7-field SecurityEvent sanitizer)
│   ├── static/dashboard.html        # /monitor web UI
│   ├── telemetry_validator.py       # TelemetryPublisher & TelemetryValidator (HMAC + sequence + freshness)
│   ├── telemetry_adapter.py         # TelemetryTestAdapter (alter_next, replay_next)
│   └── results_table.py             # Consolidated CSV aggregator (collect_results, write_consolidated)
│
├── tests/                           # Unified pytest suite (unit, API, E2E, single-layer mutations, attack CLIs)
├── results/                         # Generated member1..6.csv, consolidated.csv, member6_events.jsonl, logs
└── docs/                            # Design, tasks, integration plan, and execution logs
```

### Setup and Run

```powershell
# 1. Create virtual environment, install dependencies & editable package
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\pip install --no-build-isolation -e .

# 2. Run automated test suites
.\.venv\Scripts\python.exe -m pytest tests/ -v
.\.venv\Scripts\python.exe -m unittest discover -s tcu-gateway/tests -v

# 3. Run the consolidated before-and-after evaluation across all six members
.\.venv\Scripts\python.exe run_all.py

# 4. Run the interactive local web server (secured vs vulnerable)
.\.venv\Scripts\python.exe run_server.py --mode secured
.\.venv\Scripts\python.exe run_server.py --mode vulnerable --ttl 10
```

`run_all.py` runs `run_member1_suite.py` through `run_member6_suite.py` in isolated fresh per-row state using `SimClock`, consolidates `results/member1.csv`..`results/member6.csv` into `results/consolidated.csv`, prints the summary table, and exits nonzero on any failed row or layer mismatch.

---

## Normal-Operation Walkthrough

This is what a user sees and what happens internally when everything works correctly (secured mode, no attacks).

### Unlock flow

```mermaid
sequenceDiagram
    participant App as Phone App (M1)
    participant Cloud as Cloud API (M2)
    participant TCU as TCU Gateway (M3)
    participant GW as Central Gateway (M5)
    participant ECU as Door Lock ECU (M5)

    App->>Cloud: POST /vehicle/veh01/command {action: unlock} + Bearer token
    Cloud->>Cloud: Validate token, rate limit, ownership; sign & capture at CommandTap
    Cloud->>TCU: Gateway.handle(cmd, ingress="cloud")
    TCU->>TCU: Verify HMAC, check timestamp window, reserve (veh01, command_id) in Store
    TCU->>GW: VehicleTelemetryBridge -> VehicleNetwork.tcu_send(CanFrame(0x2A0, [0x02, 0x00, 0x01]))
    Note over GW: Source: telematics segment<br/>Rule: telematics→body for 0x2A0 → FORWARD
    GW->>ECU: Deliver frame on body segment
    ECU->>ECU: Check interlock: speed=0 → allow
    ECU->>ECU: Execute unlock. DoorState → UNLOCKED. execution_count += 1
    ECU-->>GW: Broadcast door_status (0x2A1) on body segment
    Note over GW: Rule: body→telematics for 0x2A1 → FORWARD
    GW-->>TCU: TelemetryPublisher signs record -> TelemetryValidator verifies
    TCU-->>Cloud: Response returned (accepted, door, execution_count)
    Cloud-->>App: 200 OK {accepted: true, door: "unlocked", execution_count: 1}
```

**What the user sees:** The app shows `Door: unlocked`, speed, and simulated battery after refresh.

### Status flow

The phone app calls `GET /vehicles` after login, then polls `GET /vehicle/veh01/status` (`GET /vehicle/veh02/status` for `chris`). The cloud API returns the last verified telemetry state (`door`, `speed_kph`, `battery`, `sequence`, `timestamp`) validated by Member 6's `TelemetryValidator`.

### SMS alternate path

An authorized sender delivers a structured signed JSON SMS via `POST /sms/send` (`SMSEmulator` -> `SMSAdapter` -> shared `tcu_gateway.Gateway`). From `Gateway`, the flow shares replay deduplication (`Store`) and calls `VehicleTelemetryBridge` -> `tcu_send` (`ORIGIN_SMS = 0x02`) -> CAN gateway -> `DoorLockECU` -> `0x2A1` telemetry.

---

## Attack Demonstrations

For each attack, the same input and starting state are used in both vulnerable and secured modes.

### Attack 1: Expired or Revoked Token (Member 1)

**Setup:** User logs in, obtains a token, then logs out (revoking the token) or waits for expiration.

**Vulnerable run:** The stale token is submitted with an unlock command. The API accepts it (no expiration/revocation check). The command flows through to the ECU. Door unlocks. ECU execution count increments.

**Secured run:** The API checks the token against the revocation list / expiration time. Returns HTTP 401. No command is forwarded. ECU execution count unchanged. Door stays locked.

### Attack 2: Unauthorized Vehicle Access — IDOR (Member 2)

**Setup:** User A is logged in. User A changes the vehicle ID in a command or status request to User B's vehicle.

**Vulnerable run:** The API processes the request without ownership check. User A can read User B's status or unlock User B's vehicle. ECU execution count increments for B's vehicle.

**Secured run:** The API checks ownership. Returns HTTP 403. No data returned, no command forwarded. ECU execution count unchanged.

### Attack 3: Cloud Command Replay (Member 3)

**Setup:** A legitimate unlock command is captured (valid HMAC, fresh timestamp, unique command ID).

**Vulnerable run:** The captured command is resubmitted. The TCU accepts it again (no deduplication). ECU execution count goes from 1 to 2.

**Secured run:** The TCU recognizes the duplicate command ID. Rejects the replay. ECU execution count remains at 1.

### Attack 4: SMS Sender Spoofing (Member 4)

**Setup:** An attacker sends an SMS with a forged sender phone number (the authorized owner's number) containing an unlock command but no valid HMAC.

**Vulnerable run:** The TCU trusts the phone number as authentication. Command accepted. Door unlocks. ECU execution count increments.

**Secured run:** The TCU requires HMAC authentication (via Member 3's validator). The forged SMS has no valid HMAC. Rejected. Door stays locked. ECU execution count unchanged.

### Attack 5: CAN Injection from Untrusted Segment (Member 5)

**Setup:** A rogue node on the diagnostic/infotainment segment injects a forged unlock frame (`0x2A0`).

**Vulnerable run (flat bus):** All nodes are on one bus. The rogue frame reaches the ECU directly. Door unlocks. ECU execution count increments.

**Secured run (segmented bus with gateway):**
- The gateway receives the frame from the diagnostic segment.
- Policy lookup: (diagnostic, `0x2A0`) → not in allowlist → DROP.
- The frame never reaches the body segment.
- Door stays locked. ECU execution count is 0.
- Additionally, if speed > 0, the interlock would independently reject the unlock even if the frame somehow reached the ECU.

**Additional interlock test:** A legitimate TCU unlock while moving (speed > 0). The gateway forwards it (telematics → body for `0x2A0` is allowed), but the ECU's interlock rejects the unlock because speed > 0. This shows a defence that works even on authentic messages.

### Attack 6: Telemetry Tampering (Member 6)

**Setup:** A telemetry record is intercepted in the test adapter. The door-state value is modified (e.g., "locked" → "unlocked").

**Vulnerable run:** The cloud view accepts the tampered telemetry. Dashboard shows the wrong door state.

**Secured run:** The telemetry validator detects the HMAC mismatch. Rejects the record. The cloud view retains the last verified state ("locked").

### Supporting Test: API Abuse (Member 2)

**Setup:** An authenticated user sends 50 rapid requests in succession. Rate limit is configured at 10 requests per minute.

**Vulnerable run:** All 50 requests are processed.

**Secured run:** The first 10 succeed. Requests 11–50 are rejected with HTTP 429. The rate limiter's configured policy is enforced.

---

## Before-and-After Results Table Template

This is the template for the consolidated results table that Member 6 aggregates. Each test case gets one row per mode.

| Test ID | Attack | Owner | Mode | Input | Observed Outcome (ECU state / execution count) | Pass/Fail |
|---------|--------|-------|------|-------|-------------------------------------------------|-----------|
| 1.1 | — (legitimate) | M1 | Vulnerable | Valid credentials login | Login succeeds; token returned | — |
| 1.1 | — (legitimate) | M1 | Secured | Valid credentials login | Login succeeds; token returned | — |
| 1.2 | — (legitimate) | M1 | Vulnerable | Unlock with valid token | Door: UNLOCKED; exec count: +1 | — |
| 1.2 | — (legitimate) | M1 | Secured | Unlock with valid token | Door: UNLOCKED; exec count: +1 | PASS |
| 1.3 | Expired token | M1 | Vulnerable | Unlock with expired token | Door: UNLOCKED; exec count: +1 | (baseline) |
| 1.3 | Expired token | M1 | Secured | Unlock with expired token | API 401; door: LOCKED; exec count: 0 | PASS |
| 1.4 | Revoked token | M1 | Vulnerable | Unlock after logout | Door: UNLOCKED; exec count: +1 | (baseline) |
| 1.4 | Revoked token | M1 | Secured | Unlock after logout | API 401; door: LOCKED; exec count: 0 | PASS |
| 2.2 | IDOR | M2 | Vulnerable | Status request for other user's vehicle | 200 with other user's data | (baseline) |
| 2.2 | IDOR | M2 | Secured | Status request for other user's vehicle | API 403; no data | PASS |
| 2.4 | IDOR | M2 | Vulnerable | Unlock other user's vehicle | Door: UNLOCKED; exec count: +1 | (baseline) |
| 2.4 | IDOR | M2 | Secured | Unlock other user's vehicle | API 403; exec count: 0 | PASS |
| 2.5 | API abuse | M2 | Vulnerable | 50 rapid requests | All 50 succeed | (baseline) |
| 2.5 | API abuse | M2 | Secured | 50 rapid requests | 10 succeed; 40 get 429 | PASS |
| 3.1 | — (legitimate) | M3 | Vulnerable | Valid command, correct HMAC | Door: UNLOCKED; exec count: 1 | — |
| 3.1 | — (legitimate) | M3 | Secured | Valid command, correct HMAC | Door: UNLOCKED; exec count: 1 | PASS |
| 3.2 | Replay | M3 | Vulnerable | Replay of 3.1 | Door: UNLOCKED; exec count: 2 | (baseline) |
| 3.2 | Replay | M3 | Secured | Replay of 3.1 | Rejected (dup cmd ID); exec count: 1 | PASS |
| 4.1 | — (legitimate) | M4 | Vulnerable | Valid SMS with HMAC | Door: UNLOCKED; exec count: +1 | — |
| 4.1 | — (legitimate) | M4 | Secured | Valid SMS with HMAC | Door: UNLOCKED; exec count: +1 | PASS |
| 4.2 | SMS spoof | M4 | Vulnerable | Forged sender, no HMAC | Door: UNLOCKED; exec count: +1 | (baseline) |
| 4.2 | SMS spoof | M4 | Secured | Forged sender, no HMAC | Rejected; exec count: 0 | PASS |
| 5.1 | CAN injection (parked) | M5 | Vulnerable | Rogue `0x2A0` on flat bus; speed=0 | Door: UNLOCKED; exec count: +1 | (baseline) |
| 5.1 | CAN injection (parked) | M5 | Secured | Rogue `0x2A0` from diagnostic; speed=0 | Gateway DROP; door: LOCKED; exec count: 0 | PASS |
| 5.2 | CAN injection (moving) | M5 | Vulnerable | Rogue `0x2A0` on flat bus; speed=60 | Door: UNLOCKED; exec count: +1 | (baseline) |
| 5.2 | CAN injection (moving) | M5 | Secured | Rogue `0x2A0` from diagnostic; speed=60 | Gateway DROP; door: LOCKED; exec count: 0 | PASS |
| 5.3 | — (legitimate) | M5 | Vulnerable | TCU `tcu_send` unlock; speed=0 | Door: UNLOCKED; exec count: +1 | — |
| 5.3 | — (legitimate) | M5 | Secured | TCU `tcu_send` unlock; speed=0 | Door: UNLOCKED; exec count: 1 | PASS |
| 5.4 | Interlock test | M5 | Vulnerable | TCU `tcu_send` unlock; speed=60 | Door: UNLOCKED; exec count: +1 | (baseline) |
| 5.4 | Interlock test | M5 | Secured | TCU `tcu_send` unlock; speed=60 | Interlock reject; door: LOCKED; exec count: 0 | PASS |
| 6.1 | — (legitimate) | M6 | Vulnerable | Valid telemetry record | Cloud view updates | — |
| 6.1 | — (legitimate) | M6 | Secured | Valid telemetry record | Cloud view updates | PASS |
| 6.2 | Telemetry tamper | M6 | Vulnerable | Modified door state in transit | Cloud view shows tampered value | (baseline) |
| 6.2 | Telemetry tamper | M6 | Secured | Modified door state in transit | Rejected; last verified state retained | PASS |

> [!TIP]
> Copy this table into a spreadsheet or the monitoring module. Fill in the "Observed Outcome" column during each test run. Mark PASS when the secured-mode outcome matches the required result, FAIL otherwise. Vulnerable-mode rows are baselines, not pass/fail.

---

## Demo Script for Final Presentation

This is the recommended order of steps for the live demonstration or recorded walkthrough.

### Part 1: Normal Operation (3–5 minutes)

1. **Start the system.** Run `.\.venv\Scripts\python.exe run_server.py --mode secured` and open `http://127.0.0.1:5001/`.
2. **Login.** Open the phone app (`cloud_api/static/index.html`). Log in as `alaina` (`testing/lab_fixtures.py`). Confirm `veh01` loads from `/vehicles` and shows `Door: locked`.
3. **Unlock via cloud.** Click Unlock. Confirm flow: app -> Cloud API (`RateLimiter`, ownership) -> `tcu_gateway.Gateway` -> `VehicleTelemetryBridge` -> `CentralGateway` (`0x2A0` FORWARD) -> `DoorLockECU` -> `unlocked`, telemetry `seq` increments.
4. **Lock via cloud.** Click Lock. Confirm `Door: locked`.
5. **Unlock via SMS.** Send a signed SMS via `POST /sms/send` (or demonstrate via `run_member4_suite.py` `4.1`), confirming `ORIGIN_SMS` (`0x02`) on CAN and updated ECU/telemetry state.
6. **Show dashboard.** Open `http://127.0.0.1:5001/monitor` (authenticated as `alaina`). Show 7-field `SecurityEvent` entries across `cloud_api`, `tcu`, `gateway`, `door_ecu`, and `telemetry_validator`.

### Part 2: Attacks in Vulnerable Mode & CLI Demos (5–7 minutes)

7. **Switch to vulnerable mode.** Restart `.\.venv\Scripts\python.exe run_server.py --mode vulnerable --ttl 10` (or run standalone `attacks/*.py --mode vulnerable` scripts).
8. **Run attack demonstrators (Vulnerable vs Secured side by side):**
   - `.\.venv\Scripts\python.exe attacks\expired_token.py` (M1: expired/revoked token)
   - `.\.venv\Scripts\python.exe attacks\idor.py` (M2: cross-owner `veh02` IDOR)
   - `.\.venv\Scripts\python.exe attacks\api_abuse.py` (M2: 50-request burst vs 10/min `RateLimiter`)
   - `.\.venv\Scripts\python.exe attacks\replay.py` (M3: captured `CommandTap` replay)
   - `.\.venv\Scripts\python.exe attacks\sms_spoof.py` (M4: unstructured `"UNLOCK veh01"` & forged HMAC)
   - `.\.venv\Scripts\python.exe attacks\can_injection.py` (M5: diagnostic `0x2A0` injection & moving interlock)
   - `.\.venv\Scripts\python.exe attacks\telemetry_tamper.py` (M6: altered payload & stale sequence)
9. **Show the consolidated results table.** Run `.\.venv\Scripts\python.exe run_all.py` and inspect `results/consolidated.csv` (56 observed rows, 0 FAIL).

### Part 3: Secured Mode — Attacks Blocked (5–7 minutes)

15. **Switch to secured mode.** Enable all countermeasures.
16. **Rerun each attack (same inputs):**
    - Expired token → 401, door stays locked.
    - IDOR → 403, no data or command.
    - Replay → rejected (dup cmd ID), execution count stays at 1.
    - SMS spoof → rejected (no HMAC), door stays locked.
    - CAN injection → gateway DROP, door stays locked, execution count 0.
    - Telemetry tamper → rejected, last verified state retained.
17. **Legitimate operations still work.** Run one normal unlock in secured mode. It succeeds. Execution count increments. Status returns correctly.
18. **Interlock demonstration (M5).** Set speed > 0. Send a legitimate TCU unlock. Interlock rejects it — door stays locked. Set speed to 0. Send unlock again. It succeeds.
19. **Show final results table.** All secured-mode outcomes match requirements. All legitimate-use tests pass.

### Part 4: Summary (2–3 minutes)

20. **Show the before-and-after results table** (consolidated by Member 6).
21. **Walk through the architecture diagram** and each member's contribution.
22. **State limitations honestly.** Each member states the known limitations of their defence.
23. **Q&A.**

---

## Completion Criteria Checklist

This checklist maps directly to the plan's completion criteria. Check each item when the evidence is collected.

### Normal operation
- [ ] Lock command flows from app → cloud → TCU → gateway → ECU and updates door state
- [ ] Unlock command flows from app → cloud → TCU → gateway → ECU and updates door state
- [ ] Status returns from ECU → gateway → cloud → app and displays correctly
- [ ] SMS unlock path works through the same TCU validation and CAN path
- [ ] Two test accounts and two vehicle records are used; cross-owner access control is verified
- [ ] Execution count increments by exactly 1 per accepted command

### Attack demonstrations (vulnerable mode)
- [ ] Expired/revoked token reuse succeeds (door unlocks)
- [ ] IDOR succeeds (cross-owner access works)
- [ ] Command replay succeeds (execution count increments twice)
- [ ] SMS spoofing succeeds (forged sender unlocks door)
- [ ] CAN injection succeeds (rogue frame unlocks door on flat bus)
- [ ] Telemetry tampering succeeds (cloud view shows tampered value)

### Countermeasures (secured mode)
- [ ] Expired/revoked token is rejected (HTTP 401/403); no command forwarded; ECU execution count unchanged
- [ ] IDOR is rejected (HTTP 403); no data or command crosses ownership boundary
- [ ] Replayed command is rejected (duplicate command ID); ECU execution count remains at 1
- [ ] Spoofed SMS is rejected (invalid/missing HMAC); door stays locked
- [ ] CAN injection is blocked by gateway (diagnostic→body for 0x2A0 is DROP); frame never reaches body segment; door stays locked; execution count 0
- [ ] Interlock rejects unlock while speed > 0 (even for legitimate TCU commands)
- [ ] Parked TCU unlock still works in secured mode (execution count 1)
- [ ] Tampered telemetry is rejected (HMAC/sequence mismatch); last verified state retained

### Legitimate use in secured mode
- [ ] Valid login succeeds
- [ ] Unlock with valid, active token succeeds
- [ ] Status read by vehicle owner succeeds
- [ ] New (non-replayed) command succeeds
- [ ] Valid SMS with correct HMAC succeeds
- [ ] Legitimate TCU unlock while parked succeeds
- [ ] Valid telemetry record updates the cloud view

### API-abuse test (if integration time permits)
- [ ] Rate limiter rejects excess requests (HTTP 429)
- [ ] Requests within the limit succeed

### Deliverables
- [ ] One runnable repository with setup instructions
- [ ] Architecture figure
- [ ] Repeatable attack scripts (one per member)
- [ ] Consolidated before-and-after results table
- [ ] Supporting screenshots and logs
- [ ] Report with each member's attack, defence, and limitations
- [ ] Gateway routing test results (6 cases)
- [ ] Member 5's `run_member5_suite.py` outputs

---

## Open Items

> [!WARNING]
> These items must be resolved by the team. They are flagged, not decided.

1. **Common language and repository.** Python is assumed for Member 5's file layout and throughout this document. The team must confirm one common language (Stage 1).
2. **Deadlines.** The plan says to agree on deadlines after checking the course schedule. No dates have been set.
3. **Speed arbitration ID and staleness window.** `0x1F0` and 1 second are proposals; confirm in Stage 1.
4. **TCU-to-`tcu_send` wiring.** Members 3 and 5 must agree on exactly how the TCU module calls `VehicleNetwork.tcu_send` (import path, error return, what happens if the network is not yet built).
5. **Member 6 overlap with Member 3.** Both use HMAC + counter/sequence. See the "Recommendation for discussion" section in the project plan for options to differentiate.
6. **Repository hosting.** GitHub, GitLab, or university-provided — to be decided.
7. **Optional speed rule.** If the body → diagnostic rule for `0x1F0` is included, a test must show that a speed frame sent from diagnostic is dropped.
