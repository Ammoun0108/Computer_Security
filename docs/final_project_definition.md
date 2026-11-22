# Final Project Definition

This document describes what a successful finished project looks like: the repository layout, how to run it, what normal operation looks like, what each attack demonstrates, and how to verify every requirement is met.

> [!IMPORTANT]
> Describe results as observed test outcomes, not universal guarantees, as required by the project plan.

---

## Repository Layout

```
connected-vehicle-testbed/
├── README.md                        # Setup and run instructions
├── requirements.txt                 # Python dependencies (or equivalent)
├── run_all.py                       # Runs the full test suite in both modes
│
├── app/                             # Member 1: Driver application
│   ├── ui.py                        # Phone-style interface
│   ├── session.py                   # Client-side session/token handling
│   └── tests/
│
├── cloud/                           # Member 2: Cloud API
│   ├── api.py                       # Login, status, command endpoints
│   ├── auth.py                      # Token validation, ownership checks
│   ├── rate_limiter.py              # Per-user rate limiting
│   ├── data/                        # User and vehicle fixtures
│   └── tests/
│
├── tcu/                             # Member 3: TCU gateway
│   ├── gateway.py                   # Command intake, HMAC verify, replay detection
│   ├── frame_builder.py             # Builds CanFrame and calls tcu_send
│   └── tests/
│
├── sms/                             # Member 4: SMS emulator
│   ├── emulator.py                  # SMS input and sender metadata
│   ├── parser.py                    # Text → command schema
│   └── tests/
│
├── shared/                          # Shared code (Members 5+3, 5+6)
│   ├── can_frame.py                 # CanFrame dataclass, builders, parsers, constants
│   └── security_events.py           # SecurityEvent, EventSink protocol, ListSink
│
├── vehicle_net/                     # Member 5: CAN network and ECU
│   ├── sim_clock.py                 # Deterministic simulation clock
│   ├── node.py                      # CanNode base class
│   ├── segment.py                   # CanSegment (broadcast, history)
│   ├── network.py                   # VehicleNetwork.build, tcu_send
│   ├── gateway.py                   # RoutingPolicy, Decision, CentralGateway, GatewayPort
│   ├── door_ecu.py                  # DoorState, DoorLockECU, interlock, execution_count
│   ├── speed_sender.py              # Speed frame broadcaster
│   ├── modes.py                     # SecurityMode enum
│   └── routing_policy.json          # Gateway forwarding rules (default deny)
│
├── attacks/                         # Attack scripts
│   ├── expired_token.py             # Member 1
│   ├── idor.py                      # Member 2
│   ├── replay.py                    # Member 3
│   ├── sms_spoof.py                 # Member 4
│   ├── rogue_node.py                # Member 5
│   └── telemetry_tamper.py          # Member 6
│
├── testing/                         # Test infrastructure
│   ├── stubs.py                     # RecordingBus, FakeTcu
│   └── scenarios.py                 # Scenario, Result, ALL_SCENARIOS, run
│
├── tests/                           # Member 5 unit/integration tests
│   ├── test_segment.py
│   ├── test_gateway.py
│   ├── test_door_ecu.py
│   ├── test_injection.py
│   └── test_tcu_integration.py
│
├── monitoring/                      # Member 6: Dashboard and results
│   ├── dashboard.py                 # Event dashboard
│   ├── telemetry_validator.py       # HMAC + sequence check
│   └── results_table.py             # Consolidated before/after table
│
├── run_member5_suite.py             # Member 5 scenario runner
└── docs/
    ├── architecture.png             # Architecture diagram
    ├── member_tasks.md              # This task guide
    └── final_project_definition.md  # This document
```

> [!NOTE]
> The exact directory names and file splits are proposals. The team should confirm in Stage 1. The structure above assumes Python; if the team chooses a different language, the layout will adapt accordingly.

### Setup and Run

```bash
# 1. Clone and install
git clone <repo-url>
cd connected-vehicle-testbed
pip install -r requirements.txt    # or: python -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt

# 2. Run the full test suite (both vulnerable and secured modes)
python run_all.py
```

`run_all.py` should:
1. Start the cloud API server (locally).
2. Run each member's test suite in vulnerable mode, recording results.
3. Run each member's test suite in secured mode, recording results.
4. Output the consolidated before-and-after results table.
5. Exit nonzero if any expected outcome does not match.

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

    App->>Cloud: POST /command/V001 {action: unlock, token, HMAC, cmd_id, timestamp}
    Cloud->>Cloud: Validate token, check ownership, check rate limit
    Cloud->>TCU: Forward command
    TCU->>TCU: Verify HMAC, check timestamp window, check cmd_id not seen
    TCU->>GW: tcu_send(CanFrame(0x2A0, [0x02, 0x00, 0x01]))
    Note over GW: Source: telematics segment<br/>Rule: telematics→body for 0x2A0 → FORWARD
    GW->>ECU: Deliver frame on body segment
    ECU->>ECU: Check interlock: speed=0 → allow
    ECU->>ECU: Execute unlock. DoorState → UNLOCKED. execution_count += 1
    ECU-->>GW: Broadcast door_status (0x2A1) on body segment
    Note over GW: Rule: body→telematics for 0x2A1 → FORWARD
    GW-->>TCU: Deliver status frame
    TCU-->>Cloud: Report new door state
    Cloud-->>App: 200 OK {door_state: unlocked}
```

**What the user sees:** The app shows "Unlocked" after a brief round trip. The status view updates to reflect the new door state.

### Status flow

The phone app calls `GET /status/V001`. The cloud API returns the last verified door state and optional battery level (validated by Member 6's telemetry module). The app displays it.

### SMS alternate path

An authorized user sends a structured SMS (with HMAC). The SMS emulator (Member 4) parses it and forwards it to the TCU (Member 3). From there, the flow is identical: HMAC check → `tcu_send` → gateway → ECU → status return.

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

1. **Start the system.** Run `python run_all.py --mode demo` or start services manually. Show the architecture diagram.
2. **Login.** Open the phone app (Member 1). Log in as User A. Show the status view — door is locked.
3. **Unlock via cloud.** Press the unlock button. Show the command flowing through: app → cloud API → TCU → gateway (FORWARD) → ECU → door unlocks. Show the status update returning to the app.
4. **Lock via cloud.** Press lock. Door locks. Show execution count incrementing by 1 each time.
5. **Unlock via SMS.** Send a valid SMS unlock command. Show it taking the same path through the TCU and resulting in the same ECU state change.
6. **Show dashboard.** Open the monitoring dashboard (Member 6). Show security events from all components — all accepted, no rejections.

### Part 2: Attacks in Vulnerable Mode (5–7 minutes)

7. **Switch to vulnerable mode.** Show that the same system runs without countermeasures.
8. **Expired token (M1).** Log out. Resubmit the token. Door unlocks — attack succeeds.
9. **IDOR (M2).** Log in as User A. Change vehicle ID to User B's. Status returned, door unlocked — attack succeeds.
10. **Replay (M3).** Capture a command. Resubmit it. Execution count goes from 1 to 2 — attack succeeds.
11. **SMS spoof (M4).** Send an SMS with a forged number. Door unlocks — attack succeeds.
12. **CAN injection (M5).** Rogue node on the flat bus injects `0x2A0`. Door unlocks — attack succeeds.
13. **Telemetry tamper (M6).** Modify a telemetry record in transit. Dashboard shows wrong state — attack succeeds.
14. **Show the results table.** All attacks succeeded; this is the vulnerable baseline.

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
