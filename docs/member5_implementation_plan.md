# Member 5 Implementation Plan

> [!IMPORTANT]
> This plan describes **what to build and in what order**. It does not contain implementation code. A later prompt will execute it step by step.

---

## 1. File Inventory

### Existing files

| # | Path | Status | Purpose | Classes / functions | Depends on | Used by |
|---|------|--------|---------|-------------------|------------|---------|
| 1 | `shared/can_frame.py` | Existing stub | CAN frame dataclass, builders, parsers, constants | `CanFrame` (frozen dataclass: `arb_id: int`, `data: bytes`, `sender: str`, `trace: dict`), `door_command(action, origin, trace?) → CanFrame`, `door_status(locked) → CanFrame`, `speed_frame(kph) → CanFrame`, `parse_door_command(frame) → (action, target, origin)`, `parse_speed(frame) → int`, constants `DOOR_CMD_ID`, `DOOR_STATUS_ID`, `SPEED_ID`, `LOCK`, `UNLOCK`, `ORIGIN_CLOUD`, `ORIGIN_SMS` | None | All M5 files, Member 3, Member 6 |
| 2 | `shared/security_events.py` | Existing stub | Security event dataclass and sink protocol | `SecurityEvent` (frozen dataclass), `EventSink` (Protocol with `emit`), `ListSink` (concrete: `events`, `emit`, `by_outcome`) | None | Gateway, door ECU, scenarios, Member 6 |
| 3 | `vehicle_net/modes.py` | Existing stub | Security mode enum | `SecurityMode` (Enum: `VULNERABLE`, `SECURED`) | None | door_ecu, network, scenarios |
| 4 | `vehicle_net/sim_clock.py` | Existing stub | Deterministic simulation clock | `SimClock` (`__init__(start=0.0)`, `now() → float`, `advance(seconds)`) | None | door_ecu, speed_sender, gateway, network, scenarios |
| 5 | `vehicle_net/node.py` | Existing stub | Abstract CAN node base class | `CanNode` (ABC: `name`, `segment`, `attach(segment)`, `send(frame)`, abstract `on_frame(frame)`) | `can_frame` | segment, door_ecu, speed_sender, rogue_node, stubs |
| 6 | `vehicle_net/segment.py` | Existing stub | CAN bus segment with broadcast | `CanSegment` (`name`, `_nodes`, `_history`, `attach(node)`, `broadcast(frame, sender)`, `history()`) | `can_frame` | network, gateway, tests |
| 7 | `vehicle_net/gateway.py` | Existing stub | Routing policy, decision, central gateway | `Decision` (frozen dataclass: `allowed`, `target_segment`, `reason`), `RoutingPolicy` (`__init__(rules)`, `load(path) → cls`, `decide(arb_id, from_segment) → Decision`), `CentralGateway` (CanNode: `on_frame`, `route(frame, from_segment)`, `stats() → Counter`) | `can_frame`, `security_events`, `node`, `sim_clock` | network |
| 8 | `vehicle_net/door_ecu.py` | Existing stub | Door lock ECU with interlock | `DoorState` (Enum: `LOCKED`, `UNLOCKED`), `DoorLockECU` (CanNode: `state`, `execution_count`, `_speed_kph`, `_speed_time`, `_audit`, `on_frame`, `_update_speed`, `interlock_allows(action) → (bool, str)`, `handle_command(frame)`, `audit_log()`) | `can_frame`, `security_events`, `modes`, `node`, `sim_clock` | network, scenarios |
| 9 | `vehicle_net/speed_sender.py` | Existing stub | Periodic speed broadcaster | `SpeedSender` (CanNode: `speed_kph`, `_last_sent`, `set_speed(kph)`, `broadcast()`, `tick()`, `on_frame`) | `can_frame`, `node`, `sim_clock` | network, scenarios |
| 10 | `vehicle_net/network.py` | Existing stub | Network builder and `tcu_send` entry point | `VehicleNetwork` (`vehicle_id`, `mode`, `segments`, `gateway`, `ecu`, `speed_sender`, `build(cls, ...) → VehicleNetwork`, `segment(name) → CanSegment`, `tcu_send(frame)`) | `security_events`, `modes`, `sim_clock`, `segment`, `gateway`, `door_ecu`, `speed_sender` | scenarios, stubs, Member 3 |
| 11 | `vehicle_net/routing_policy.json` | Existing | Gateway forwarding rules (default deny, 2 rules) | N/A — JSON data | None | `RoutingPolicy.load` |
| 12 | `attacks/rogue_node.py` | Existing stub | Rogue node for injection attacks | `RogueNode` (CanNode: `captured`, `on_frame`, `inject_unlock()`, `replay(frame)`, commented `flood`) | `can_frame`, `node` | test_injection, scenarios |
| 13 | `testing/stubs.py` | Existing stub | Test doubles for cross-member development | `RecordingBus` (`sent`, `tcu_send(frame)`), `FakeTcu` (CanNode: `send_lock()`, `send_unlock()`, `on_frame`) | `can_frame`, `node` | Member 3 tests, test_tcu_integration |
| 14 | `testing/scenarios.py` | Existing stub | Scenario runner | `Scenario` (frozen dataclass: `name`, `start_speed_kph`, `sender`, `action`, `expected`), `Result` (dataclass: `scenario`, `mode`, `door_state`, `execution_count`, `gateway_stats`, `events`), `ALL_SCENARIOS`, `run(scenario, mode) → Result` | `modes`, `network` (via `VehicleNetwork.build`) | test_injection, run_member5_suite |
| 15 | `tests/test_injection.py` | Existing stub | Parametrized scenario tests | `test_scenario(scenario, mode)` — parametrized over ALL_SCENARIOS × SecurityMode | `scenarios`, `modes` | — |
| 16 | `tests/test_door_ecu.py` | Existing (empty) | ECU unit and interlock tests | To be filled | `can_frame`, `door_ecu`, `sim_clock`, `security_events` | — |
| 17 | `tests/test_gateway.py` | Existing (empty) | Gateway routing tests | To be filled | `can_frame`, `gateway`, `segment`, `sim_clock`, `security_events` | — |
| 18 | `tests/test_segment.py` | Existing (empty) | Segment broadcast and isolation tests | To be filled | `can_frame`, `segment`, `node` | — |
| 19 | `tests/test_tcu_integration.py` | Existing (empty) | TCU-to-ECU integration tests with FakeTcu | To be filled | `stubs`, `network`, `can_frame` | — |
| 20 | `run_member5_suite.py` | Existing stub | Suite runner; writes CSV; exits nonzero on mismatch | `main()` | `scenarios` | Member 6 results table |
| 21 | `README.md` | Existing (minimal) | Project README | N/A | None | — |
| 22 | `.gitignore` | Existing | Git ignore rules | N/A | None | — |

### New files to add

| # | Path | Justification | Purpose | Contents |
|---|------|---------------|---------|----------|
| 23 | `shared/__init__.py` | Required for `shared` to be an importable Python package. Without it, `from shared.can_frame import CanFrame` fails. | Package init | Empty |
| 24 | `vehicle_net/__init__.py` | Required for `vehicle_net` to be an importable Python package. | Package init | Empty |
| 25 | `testing/__init__.py` | Required for `testing` to be an importable Python package. | Package init | Empty |
| 26 | `attacks/__init__.py` | Required for `attacks` to be an importable Python package. | Package init | Empty |
| 27 | `tests/__init__.py` | Not strictly required by pytest, but ensures consistent import behaviour when tests import from sibling packages. | Package init | Empty |
| 28 | `tests/conftest.py` | Shared pytest fixtures: fresh `SimClock`, `ListSink`, `VehicleNetwork` built in each mode, speed-sender helper. Avoids duplicating setup in every test file. | Fixtures | Fixtures: `clock`, `sink`, `vulnerable_net`, `secured_net`, `parked(net)`, `moving(net)` |
| 29 | `results/.gitkeep` | Output directory for `run_member5_suite.py` CSV. `.gitkeep` ensures the directory is tracked; a `.gitignore` inside it ignores `*.csv` so generated results are not committed. | Output directory placeholder | Empty |
| 30 | `results/.gitignore` | Prevents generated CSV files from being committed. | Ignore generated results | `*.csv` |
| 31 | `tests/test_can_frame.py` | Unit tests for the `CanFrame` dataclass, builders, and parsers. This validates the shared contract with Member 3 and catches malformed-frame edge cases early. | Frame unit tests | `test_door_command_builds_correct_bytes`, `test_door_status_builds`, `test_speed_frame_builds`, `test_data_max_8_bytes`, `test_parse_door_command_valid`, `test_parse_door_command_wrong_id`, `test_parse_door_command_wrong_length`, `test_parse_door_command_unknown_action`, `test_parse_speed_valid`, `test_with_sender` |
| 32 | `tests/test_routing_policy.py` | Unit tests for `RoutingPolicy.load` and `decide` in isolation, including error cases (undeclared segment, bad hex ID). Keeps gateway routing logic tests separate from full-network integration. | Policy unit tests | `test_load_valid`, `test_load_undeclared_segment_fails`, `test_load_bad_hex_fails`, `test_decide_allowed`, `test_decide_denied_no_rule`, `test_decide_unknown_id`, `test_default_deny` |
| 33 | `tests/test_speed_sender.py` | Unit tests for `SpeedSender.tick`, `set_speed`, and broadcast behaviour. | Speed sender tests | `test_initial_speed_zero`, `test_set_speed`, `test_tick_broadcasts_after_period`, `test_tick_does_not_broadcast_before_period` |
| 34 | `vehicle_net/test_data/bad_segment_policy.json` | Invalid routing policy referencing an undeclared segment ("engine"). Used by `test_routing_policy.py`. | Test fixture | `{"default":"deny","segments":["telematics","body"],"rules":[{"from":"engine","to":"body","arb_id":"0x2A0"}]}` |
| 35 | `vehicle_net/test_data/bad_hex_policy.json` | Invalid routing policy with a malformed hex string. Used by `test_routing_policy.py`. | Test fixture | `{"default":"deny","segments":["telematics","body"],"rules":[{"from":"telematics","to":"body","arb_id":"ZZZZ"}]}` |

### Files NOT added (considered and rejected)

| Candidate | Reason not added |
|-----------|-----------------|
| `vehicle_net/gateway_port.py` (separate file for `GatewayPort`) | The existing `gateway.py` stub already contains `CentralGateway`. The `GatewayPort` adapter is small (a wrapper that tags frames with their source segment name and calls `gateway.route`). It fits naturally inside `gateway.py` as a nested or sibling class. A separate file would add an import hop with no benefit. |
| `vehicle_net/rate_limiter.py` | Only needed for the flood stretch goal. The plan marks the stretch goal as optional and deferred to after all core work is done. If attempted, the rate limiter can be added as a small class inside `gateway.py` or as a new file at that time. |
| `requirements.txt` | The core implementation uses only the Python standard library (`dataclasses`, `enum`, `json`, `abc`, `collections`, `typing`). The only external dependency is `pytest` for testing. A one-line `requirements.txt` with `pytest` will be created in Step 1 alongside the README update. |

### Consistency note

The `member_tasks.md` document lists `dlc` and `source_segment` as fields on `CanFrame`. The existing stub does not have these fields — it derives DLC from `len(data)` and uses `sender` (the node name). The source segment is determined by the `GatewayPort` adapter, not stored on the frame. **This is the correct design**: frames on a real CAN bus do not carry a "source segment" field; the gateway infers it from which port received the frame. I will note in `member_tasks.md` that `dlc` is implicit (`len(data)`) and `source_segment` is not on the frame but is provided by the `GatewayPort` adapter. No functional change is needed.

---

## 2. Build Order

### Step 1: Project scaffolding and shared frame module

**Goal:** Make the repository importable and implement the foundational `CanFrame` dataclass that every other module depends on.

**Files created or edited:**
- Create: `shared/__init__.py`, `vehicle_net/__init__.py`, `testing/__init__.py`, `attacks/__init__.py`, `tests/__init__.py`, `tests/conftest.py`, `results/.gitkeep`, `results/.gitignore`, `requirements.txt`
- Edit: `shared/can_frame.py` (fill in all stubs), `README.md` (add Member 5 section with run instructions), `.gitignore` (add `results/*.csv`, `__pycache__/`, `.pytest_cache/`)

**Behaviour to implement:**

`CanFrame`:
- `__post_init__`: raise `ValueError` if `len(data) > 8`.
- `with_sender(name)`: return a new `CanFrame` via `dataclasses.replace` with `sender` set to `name`. (The frame is frozen, so mutation is not possible.)
- Property `dlc`: returns `len(self.data)`. (Implicit, not stored.)

`door_command(action, origin, trace=None)`:
- `action` must be `LOCK` or `UNLOCK`; raise `ValueError` otherwise.
- `origin` must be `ORIGIN_CLOUD` or `ORIGIN_SMS`; raise `ValueError` otherwise.
- Target is always `0x00` (all doors).
- Returns `CanFrame(arb_id=DOOR_CMD_ID, data=bytes([action, 0x00, origin]), trace=trace or {})`.

`door_status(locked)`:
- `locked` is a bool. Data byte 0: `0x01` if locked, `0x02` if unlocked.
- Returns `CanFrame(arb_id=DOOR_STATUS_ID, data=bytes([0x01 if locked else 0x02]))`.

`speed_frame(kph)`:
- `kph` is a non-negative int (0–255 fits in one byte). Raise `ValueError` if negative or > 255.
- Returns `CanFrame(arb_id=SPEED_ID, data=bytes([kph]))`.

`parse_door_command(frame)`:
- Raise `ValueError` if `frame.arb_id != DOOR_CMD_ID`.
- Raise `ValueError` if `len(frame.data) != 3`.
- Raise `ValueError` if `frame.data[0]` is not `LOCK` or `UNLOCK`.
- Return `(action, target, origin)` as `(frame.data[0], frame.data[1], frame.data[2])`.

`parse_speed(frame)`:
- Raise `ValueError` if `frame.arb_id != SPEED_ID`.
- Raise `ValueError` if `len(frame.data) < 1`.
- Return `frame.data[0]` as an int.

`shared/security_events.py` — fill in `ListSink.emit` (append to `self.events`) and `by_outcome` (filter by outcome string).

`tests/conftest.py`:
- Fixture `clock()`: returns `SimClock(start=0.0)`.
- Fixture `sink()`: returns `ListSink()`.
- Fixtures `vulnerable_net(clock, sink)` and `secured_net(clock, sink)`: call `VehicleNetwork.build` with the respective mode. (These will fail until Step 7/10; mark them with a conditional skip or leave them for later steps. The conftest is created now so test files can reference fixtures from the start.)

**Tests to write:** `tests/test_can_frame.py`
- `test_door_command_lock`: build a lock frame, assert `arb_id == 0x2A0`, `data == bytes([0x01, 0x00, 0x01])`, `len(data) == 3`.
- `test_door_command_unlock`: same with `UNLOCK`.
- `test_door_command_invalid_action`: `door_command(0xFF, ORIGIN_CLOUD)` raises `ValueError`.
- `test_door_status_locked`: `door_status(True)` → arb_id `0x2A1`, data `[0x01]`.
- `test_door_status_unlocked`: `door_status(False)` → data `[0x02]`.
- `test_speed_frame_zero`: `speed_frame(0)` → arb_id `0x1F0`, data `[0x00]`.
- `test_speed_frame_60`: `speed_frame(60)` → data `[0x3C]`.
- `test_speed_frame_negative_raises`: `speed_frame(-1)` raises `ValueError`.
- `test_data_max_8_bytes`: `CanFrame(arb_id=0x100, data=bytes(9))` raises `ValueError`.
- `test_data_8_bytes_ok`: `CanFrame(arb_id=0x100, data=bytes(8))` succeeds.
- `test_parse_door_command_valid`: parse a valid door command frame, check tuple.
- `test_parse_door_command_wrong_id`: parse a speed frame as door command → `ValueError`.
- `test_parse_door_command_wrong_length`: frame with 2 data bytes → `ValueError`.
- `test_parse_door_command_unknown_action`: data `[0xFF, 0x00, 0x01]` → `ValueError`.
- `test_parse_speed_valid`: parse speed frame, get int.
- `test_with_sender`: `frame.with_sender("tcu")` returns a new frame with `sender == "tcu"`.
- `test_trace_not_compared`: two frames identical except for `trace` compare equal (since `compare=False` on the field).

Also test `ListSink`:
- `test_list_sink_emit`: emit an event, check `events` list length.
- `test_list_sink_by_outcome`: emit accepted and rejected events, filter by `"rejected"`.

**Acceptance criteria:**
- `pytest tests/test_can_frame.py -v` passes all tests.
- `python -c "from shared.can_frame import CanFrame, door_command, DOOR_CMD_ID"` succeeds (packages importable).

**Verify command:** `pytest tests/test_can_frame.py -v`

**Commit:** all new and edited files. Message: `feat: implement CanFrame, builders, parsers, security events, and project scaffolding`

---

### Step 2: SimClock

**Goal:** Implement the deterministic simulation clock.

**Files edited:** `vehicle_net/sim_clock.py`

**Behaviour:**
- `now()`: return `self._now`.
- `advance(seconds)`: add `seconds` to `self._now`. Raise `ValueError` if `seconds < 0`.

**Tests:** Inline verification — no separate test file needed; the clock is trivial. Add two assertions to `tests/conftest.py` or a small `test_sim_clock` section in `tests/test_can_frame.py` (or a dedicated file if preferred):
- `test_clock_starts_at_zero`: `SimClock().now() == 0.0`.
- `test_clock_advance`: advance by 1.5, `now() == 1.5`, advance again by 0.5, `now() == 2.0`.
- `test_clock_negative_advance_raises`: `advance(-1)` raises `ValueError`.

**Acceptance criteria:** Clock tests pass.

**Verify command:** `pytest tests/test_can_frame.py -v` (if tests are co-located) or `pytest tests/ -k "clock" -v`

**Commit:** `feat: implement SimClock with deterministic time`

---

### Step 3: CanNode base class and CanSegment

**Goal:** Implement the node and segment so frames can be broadcast and received.

**Files edited:** `vehicle_net/node.py`, `vehicle_net/segment.py`

**Behaviour — `CanNode`:**
- `attach(segment)`: set `self.segment = segment` and call `segment.attach(self)`.
- `send(frame)`: stamp the frame with `self.name` via `frame.with_sender(self.name)`, then call `self.segment.broadcast(stamped_frame, sender=self)`. Raise `RuntimeError` if `self.segment` is None.
- `on_frame(frame)`: abstract, no default implementation.

**Behaviour — `CanSegment`:**
- `attach(node)`: append `node` to `self._nodes`. Raise `ValueError` if `node` is already attached.
- `broadcast(frame, sender)`: append `frame` to `self._history`. For each node in `self._nodes` that is not `sender`, call `node.on_frame(frame)`. Delivery is synchronous: the method returns after all deliveries complete.
- `history()`: return a copy of `self._history`.

**Tests to write:** `tests/test_segment.py`
- `test_broadcast_delivers_to_all_except_sender`: attach three nodes (simple concrete subclass that records received frames), one sends a frame, the other two receive it, the sender does not.
- `test_broadcast_records_history`: after one broadcast, `segment.history()` has one frame.
- `test_sender_field_set`: the frame delivered to receivers has `sender` set to the sending node's name.
- `test_no_duplicate_attach`: attaching the same node twice raises `ValueError`.
- `test_send_without_segment_raises`: calling `send` on an unattached node raises `RuntimeError`.
- `test_two_segments_isolated`: attach node A to segment 1, node B to segment 2. A sends a frame; B does not receive it. (This establishes segment isolation before the gateway exists.)

For these tests, create a minimal concrete `_TestNode(CanNode)` inside the test file with an `on_frame` that appends to a list.

**Acceptance criteria:** `pytest tests/test_segment.py -v` passes all tests.

**Verify command:** `pytest tests/test_segment.py -v`

**Commit:** `feat: implement CanNode and CanSegment with broadcast and isolation`

---

### Step 4: SpeedSender

**Goal:** Implement the speed broadcaster that the door ECU reads.

**Files edited:** `vehicle_net/speed_sender.py`

**Behaviour:**
- `__init__(clock, period_s=0.1)`: call `super().__init__("speed_sender")`. Set `speed_kph = 0`, `_last_sent = None`, store clock and period.
- `set_speed(kph)`: set `self.speed_kph = kph`. (No broadcast — that happens on the next tick or explicit `broadcast()`.)
- `broadcast()`: build a `speed_frame(self.speed_kph)` and call `self.send(frame)`. Update `_last_sent = clock.now()`.
- `tick()`: if `_last_sent is None` or `clock.now() - _last_sent >= period_s`, call `broadcast()`.
- `on_frame(frame)`: no-op (speed sender ignores incoming frames).

**Tests to write:** `tests/test_speed_sender.py`
- `test_initial_speed_zero`: `sender.speed_kph == 0`.
- `test_set_speed`: after `set_speed(60)`, `sender.speed_kph == 60`.
- `test_broadcast_sends_speed_frame`: attach sender to a segment, call `broadcast()`, check segment history has one frame with arb_id `0x1F0` and data `[0x00]`.
- `test_tick_broadcasts_first_time`: tick at time 0 broadcasts (since `_last_sent is None`).
- `test_tick_does_not_broadcast_before_period`: tick, advance clock by 0.05 (less than 0.1), tick again — still one frame in history.
- `test_tick_broadcasts_after_period`: tick, advance by 0.1, tick — two frames in history.

**Acceptance criteria:** `pytest tests/test_speed_sender.py -v` passes.

**Verify command:** `pytest tests/test_speed_sender.py -v`

**Commit:** `feat: implement SpeedSender with periodic broadcast`

---

### Step 5: DoorLockECU (vulnerable mode — no interlock)

**Goal:** Implement the ECU state machine. In this step, the interlock is structurally present but only active in SECURED mode. Test in VULNERABLE mode first so the ECU processes every command it receives.

**Files edited:** `vehicle_net/door_ecu.py`

**Behaviour:**
- `__init__`: store `vehicle_id`, `mode`, `clock`, `sink`. Set `state = DoorState.LOCKED`, `execution_count = 0`, `_speed_kph = None`, `_speed_time = None`, `_audit = []`.
- `on_frame(frame)`:
  - If `arb_id == SPEED_ID`: call `_update_speed(frame)`.
  - If `arb_id == DOOR_CMD_ID`: call `handle_command(frame)`.
  - Otherwise: ignore silently.
- `_update_speed(frame)`: parse speed, store `_speed_kph` and `_speed_time = clock.now()`.
- `interlock_allows(action)`:
  - If `mode == VULNERABLE`: return `(True, "interlock_disabled")`.
  - If `action == LOCK`: always allow → `(True, "lock_always_allowed")`.
  - If `_speed_kph is None`: deny → `(False, "speed_unknown")`.
  - If `clock.now() - _speed_time > SPEED_MAX_AGE_S`: deny → `(False, "speed_stale")`.
  - If `_speed_kph > 0`: deny → `(False, "speed_nonzero")`.
  - Otherwise: allow → `(True, "accepted")`.
- `handle_command(frame)`:
  - Call `parse_door_command(frame)`. On `ValueError`, emit a rejected event with reason `"malformed_frame"` and return.
  - Call `interlock_allows(action)`. If not allowed, emit rejected event with the reason string and return.
  - Update `self.state` based on action.
  - Increment `self.execution_count`.
  - Emit accepted event.
  - Append to `_audit`.
  - Build and send a `door_status` frame on the body segment.
  - **The ECU must never read or use `frame.data[2]` (origin byte) for any decision.** It is logged in the audit entry only.
  - **The ECU must never read `frame.trace` for any decision.**
- `audit_log()`: return a copy of `_audit`.

**Tests to write:** `tests/test_door_ecu.py` (first batch — vulnerable mode)
- `test_initial_state_locked`: new ECU has `state == LOCKED`, `execution_count == 0`.
- `test_unlock_vulnerable`: send an unlock frame, `state == UNLOCKED`, `execution_count == 1`.
- `test_lock_after_unlock_vulnerable`: unlock then lock, `state == LOCKED`, `execution_count == 2`.
- `test_repeated_unlock_increments_count`: unlock twice, `state == UNLOCKED`, `execution_count == 2` (count increments even when visible state doesn't change).
- `test_malformed_frame_rejected`: send a frame with wrong DLC, `state == LOCKED`, `execution_count == 0`, one rejected event with reason `"malformed_frame"`.
- `test_unknown_action_rejected`: data `[0xFF, 0x00, 0x01]`, rejected with `"malformed_frame"`.
- `test_speed_update`: send a speed frame with kph=60, check `_speed_kph == 60`.
- `test_ecu_sends_status_after_command`: after unlock, the body segment history contains a `0x2A1` frame.
- `test_audit_log_has_entry`: after one command, `audit_log()` has one entry.
- `test_origin_not_used_for_decision`: send two unlock commands with different origins (cloud, SMS), both succeed — proves origin is not checked.
- `test_trace_ignored`: send a frame with `trace={"command_id": "X"}` and one without; both produce identical ECU state changes.

**Acceptance criteria:** `pytest tests/test_door_ecu.py -v` passes all tests.

**Verify command:** `pytest tests/test_door_ecu.py -v`

**Commit:** `feat: implement DoorLockECU state machine (vulnerable mode tested)`

---

### Step 6: VehicleNetwork — flat bus (vulnerable mode only)

**Goal:** Implement the `VehicleNetwork.build` factory for VULNERABLE mode: a single flat segment with all nodes attached.

**Files edited:** `vehicle_net/network.py`

**Behaviour — `VehicleNetwork.build` (VULNERABLE):**
- Create one `CanSegment("flat")`.
- Create a `SpeedSender(clock)` and attach to flat.
- Create a `DoorLockECU(vehicle_id, VULNERABLE, clock, sink)` and attach to flat.
- Store `self.segments = {"flat": flat_seg}`. Also store `"telematics"`, `"diagnostic"`, `"body"` all pointing to the same flat segment, so callers using segment names get the flat bus transparently.
- Store `self.ecu`, `self.speed_sender`, `self.gateway = None`.

**Behaviour — `segment(name)`:**
- In vulnerable mode, return the flat segment regardless of `name`. In secured mode (implemented later), look up `self.segments[name]` and raise `KeyError` if not found.

**Behaviour — `tcu_send(frame)`:**
- Get the telematics segment (which is the flat segment in vulnerable mode).
- Stamp the frame with sender `"tcu"` and broadcast it on that segment. The TCU is not a full `CanNode` on the network; `tcu_send` simulates the TCU injecting a frame onto the telematics segment from the outside. Use `segment.broadcast(frame.with_sender("tcu"), sender=None)` — passing `sender=None` means every node on the segment receives it, including the ECU.

**Note on `sender=None`:** `CanSegment.broadcast` must handle `sender=None` by delivering to all nodes. Update `broadcast` if needed: "deliver to every node except `sender`; if `sender is None`, deliver to all."

**Tests to add to `tests/test_segment.py`:**
- `test_broadcast_sender_none_delivers_to_all`: broadcast with `sender=None` delivers to every attached node.

**Integration-level test (manual verification for now):**
- Build a vulnerable network. Call `speed_sender.set_speed(0)`, `speed_sender.broadcast()`, then `tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))`. Assert `ecu.state == UNLOCKED` and `ecu.execution_count == 1`.

This can go in `tests/test_tcu_integration.py` as `test_vulnerable_tcu_unlock_parked`.

**Acceptance criteria:**
- `pytest tests/test_segment.py tests/test_tcu_integration.py -v` passes.
- A vulnerable-mode network can deliver a TCU unlock to the ECU.

**Verify command:** `pytest tests/test_segment.py tests/test_tcu_integration.py -v`

**Commit:** `feat: implement VehicleNetwork flat bus (vulnerable mode)`

---

### Step 7: RogueNode and vulnerable-mode injection

**Goal:** Complete the rogue node and verify that injection succeeds on the flat bus.

**Files edited:** `attacks/rogue_node.py`

**Behaviour:**
- `on_frame(frame)`: append `frame` to `self.captured`.
- `inject_unlock()`: build `door_command(UNLOCK, ORIGIN_CLOUD)` and call `self.send(frame)`. (The rogue node must be attached to a segment for `send` to work.)
- `replay(frame)`: call `self.send(frame)`.
- (Stretch) `flood(arb_id, count)`: deferred.

**Tests to write:** add to `tests/test_injection.py` (or verify existing parametrized test works once scenarios are defined):

First, the existing `test_injection.py` is parametrized over `ALL_SCENARIOS`. Those scenarios are not yet populated. For this step, verify rogue injection manually:
- `test_rogue_inject_on_flat_bus`: build vulnerable network, attach rogue to flat segment, `set_speed(0)`, broadcast speed, `inject_unlock()`, assert `ecu.state == UNLOCKED`, `execution_count == 1`.
- `test_rogue_inject_moving_flat_bus`: same with `set_speed(60)`, assert `ecu.state == UNLOCKED`, `execution_count == 1` (no interlock in vulnerable mode).

These can go in `tests/test_injection.py` as standalone tests (not parametrized) for now.

**Acceptance criteria:** `pytest tests/test_injection.py -v` passes the two new tests.

**Verify command:** `pytest tests/test_injection.py -v`

**Commit:** `feat: implement RogueNode; vulnerable-mode injection succeeds`

---

### Step 8: RoutingPolicy and gateway routing

**Goal:** Implement the routing policy loader and the `CentralGateway` with `GatewayPort` adapters.

**Files created:** `vehicle_net/test_data/bad_segment_policy.json`, `vehicle_net/test_data/bad_hex_policy.json`

**Files edited:** `vehicle_net/gateway.py`

**Behaviour — `RoutingPolicy`:**
- `__init__(rules, segments)`: `rules` is a dict of `(from_segment, arb_id_int) → target_segment`. `segments` is the set of declared segment names. Store both.
- `load(cls, path)`:
  - Read and parse the JSON file.
  - Extract `segments` list.
  - For each rule: validate `from` and `to` are in `segments` (raise `ValueError` with a descriptive message if not). Parse `arb_id` from hex string to int (raise `ValueError` on failure). Build the rules dict.
  - Return `cls(rules, set(segments))`.
- `decide(arb_id, from_segment)`:
  - Look up `(from_segment, arb_id)` in rules.
  - If found: return `Decision(allowed=True, target_segment=rules[key], reason="allowed")`.
  - If not found: return `Decision(allowed=False, target_segment=None, reason="no_route")`.

**Behaviour — `GatewayPort`:**
- A small class (or a closure) that wraps a `CentralGateway` and a segment name. It is attached to a `CanSegment` as a node. When it receives a frame via `on_frame`, it calls `gateway.route(frame, from_segment=self.segment_name)`.
- It extends `CanNode` with name `"gateway_port_{segment_name}"`.

**Behaviour — `CentralGateway`:**
- `__init__(policy, segments, sink, clock, vehicle_id)`:
  - Store policy, segments dict, sink, clock, vehicle_id.
  - `self._stats = Counter()`.
  - Create a `GatewayPort` for each segment and attach it to that segment.
  - The gateway itself is NOT a `CanNode` attached to any segment. Only the ports are attached. This avoids the gateway being a direct node — it only receives frames via ports.
- **Design revision from stub:** The existing stub has `CentralGateway(CanNode)` with `on_frame`. This needs to change: the gateway should not be a single node attached to one segment. Instead, it creates `GatewayPort` nodes (one per segment). The `CentralGateway` class does NOT extend `CanNode`; it is a plain class. The `route` method is called by ports. If changing the inheritance breaks the existing stub's API, the stub must be updated. The `on_frame` method on the gateway stub becomes `route(frame, from_segment)`.
- `route(frame, from_segment)`:
  - Call `policy.decide(frame.arb_id, from_segment)`.
  - If allowed: get the target segment from `self.segments[decision.target_segment]`. Broadcast the frame on it (using the port as sender, so the port on the target segment does not re-receive it — wait, the port on the target segment is a different node, so it WILL receive it. This would cause infinite recursion. **Solution:** The port's `on_frame` must check that the frame was not forwarded by the gateway. The simplest approach: when the gateway forwards a frame onto a target segment, it broadcasts with `sender=target_port` so the target port is excluded from delivery. This requires the gateway to have a reference to each port. The gateway stores `self._ports: dict[str, GatewayPort]`. When forwarding to target segment, call `target_segment.broadcast(frame, sender=self._ports[target_segment_name])`. This way the target port doesn't receive its own forwarded frame, breaking the loop.)
  - Increment `self._stats[(from_segment, frame.arb_id, "forwarded")]`.
  - Emit a security event: component `"gateway"`, action `f"route_{hex(frame.arb_id)}"`, outcome `"accepted"`, reason `"allowed"`.
  - If denied: increment `self._stats[(from_segment, frame.arb_id, "dropped")]`. Emit event with outcome `"rejected"`, reason from the Decision (`"no_route"`).
- `stats()`: return a copy of `self._stats`.

**Tests to write:** `tests/test_routing_policy.py`
- `test_load_valid`: load the real `routing_policy.json`, check two rules exist.
- `test_load_undeclared_segment_fails`: load `bad_segment_policy.json` → `ValueError`.
- `test_load_bad_hex_fails`: load `bad_hex_policy.json` → `ValueError`.
- `test_decide_telematics_door_cmd_allowed`: decide `(0x2A0, "telematics")` → allowed, target `"body"`.
- `test_decide_body_door_status_allowed`: decide `(0x2A1, "body")` → allowed, target `"telematics"`.
- `test_decide_diagnostic_door_cmd_denied`: decide `(0x2A0, "diagnostic")` → not allowed, reason `"no_route"`.
- `test_decide_body_door_cmd_denied`: decide `(0x2A0, "body")` → not allowed (wrong direction).
- `test_decide_diagnostic_door_status_denied`: decide `(0x2A1, "diagnostic")` → not allowed.
- `test_decide_unknown_id_denied`: decide `(0x999, "telematics")` → not allowed.

**Tests to write:** `tests/test_gateway.py`
- `test_gateway_forwards_door_cmd_telematics_to_body` (G1): three segments, gateway with real policy. Inject `0x2A0` on telematics via a test node. Assert body segment history contains the frame. Assert diagnostic segment history does not.
- `test_gateway_drops_door_cmd_from_diagnostic` (G2): inject `0x2A0` on diagnostic. Body and telematics histories are empty.
- `test_gateway_drops_door_cmd_from_body` (G3): inject `0x2A0` on body. Telematics history does not contain it (only `0x2A1` would be forwarded).
- `test_gateway_forwards_door_status_body_to_telematics` (G4): inject `0x2A1` on body. Telematics history contains it.
- `test_gateway_drops_door_status_from_diagnostic` (G5): inject `0x2A1` on diagnostic. No forwarding.
- `test_gateway_drops_unknown_id` (G6): inject `0x999` on telematics. No forwarding.
- `test_gateway_stats_counts`: after G1 and G2, stats show one forwarded and one dropped for `0x2A0`.
- `test_gateway_emits_events`: check `sink.events` after a forward and a drop.
- `test_no_recursion`: forward a frame telematics→body; the body port receives it but does not re-route it back (because the port on body is the sender for that broadcast, so it's excluded). Assert only one frame in body history.

**Acceptance criteria:** `pytest tests/test_routing_policy.py tests/test_gateway.py -v` passes all tests.

**Verify command:** `pytest tests/test_routing_policy.py tests/test_gateway.py -v`

**Commit:** `feat: implement RoutingPolicy, GatewayPort, and CentralGateway`

---

### Step 9: VehicleNetwork — segmented bus (secured mode)

**Goal:** Implement `VehicleNetwork.build` for SECURED mode: three segments, gateway, and all nodes attached to their correct segments.

**Files edited:** `vehicle_net/network.py`

**Behaviour — `VehicleNetwork.build` (SECURED):**
- Create three `CanSegment`s: `"telematics"`, `"diagnostic"`, `"body"`.
- Load `RoutingPolicy` from `policy_path`.
- Create `CentralGateway(policy, segments_dict, sink, clock, vehicle_id)`. The gateway creates its ports and attaches them to each segment.
- Create `SpeedSender(clock)` and attach to `"body"`.
- Create `DoorLockECU(vehicle_id, SECURED, clock, sink)` and attach to `"body"`.
- Store `self.segments`, `self.gateway`, `self.ecu`, `self.speed_sender`.

**Behaviour — `segment(name)` in SECURED mode:**
- Return `self.segments[name]`. Raise `KeyError` if not found.

**Behaviour — `tcu_send(frame)` in SECURED mode:**
- Broadcast the frame on the telematics segment. The gateway's telematics port will receive it and call `gateway.route(frame, "telematics")`, which will forward it to the body segment if the policy allows.

**Tests to add to `tests/test_tcu_integration.py`:**
- `test_secured_tcu_unlock_parked`: build secured network, set speed 0, broadcast speed, `tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))`, assert `ecu.state == UNLOCKED`, `execution_count == 1`.
- `test_secured_tcu_unlock_moving`: same with speed 60, assert `ecu.state == LOCKED`, `execution_count == 0` (interlock rejects).
- `test_secured_rogue_inject_blocked`: build secured network, attach rogue to diagnostic, `inject_unlock()`, assert `ecu.state == LOCKED`, `execution_count == 0`, body segment history has no `0x2A0` frame.

**Acceptance criteria:**
- `pytest tests/test_tcu_integration.py -v` passes.
- Secured-mode network correctly routes TCU frames and blocks rogue frames.

**Verify command:** `pytest tests/test_tcu_integration.py -v`

**Commit:** `feat: implement VehicleNetwork segmented bus (secured mode)`

---

### Step 10: ECU interlock (secured-mode tests)

**Goal:** Verify the interlock works correctly in secured mode, including edge cases (speed unknown, speed stale).

**Files edited:** `tests/test_door_ecu.py` (add secured-mode tests)

**Tests to add to `tests/test_door_ecu.py`:**
- `test_interlock_allows_lock_while_moving`: in SECURED mode, lock is allowed even at speed 60 → `(True, "lock_always_allowed")`.
- `test_interlock_rejects_unlock_speed_nonzero`: speed=60, unlock → `(False, "speed_nonzero")`.
- `test_interlock_rejects_unlock_speed_unknown`: no speed frame received, unlock → `(False, "speed_unknown")`.
- `test_interlock_rejects_unlock_speed_stale`: speed was 0, but clock advanced past staleness window (>1s), unlock → `(False, "speed_stale")`.
- `test_interlock_allows_unlock_speed_zero_fresh`: speed=0 and fresh → `(True, "accepted")`.
- `test_interlock_allows_unlock_speed_zero_at_boundary`: speed frame at exactly `SPEED_MAX_AGE_S` ago → allowed (boundary: `>=` vs `>`). Assumption: at exactly the boundary, the reading is still considered fresh.
- `test_secured_ecu_handles_command_blocked_by_interlock`: full frame → ECU, speed 60, check state unchanged, event emitted with reason `"speed_nonzero"`.
- `test_secured_ecu_handles_command_allowed`: full frame → ECU, speed 0 and fresh, check state changes, event emitted with reason `"accepted"`.

**Acceptance criteria:** `pytest tests/test_door_ecu.py -v` passes all vulnerable and secured tests.

**Verify command:** `pytest tests/test_door_ecu.py -v`

**Commit:** `feat: verify ECU interlock in secured mode`

---

### Step 11: Scenarios, test stubs, and parametrized injection tests

**Goal:** Populate `ALL_SCENARIOS`, implement `run()`, complete `FakeTcu` and `RecordingBus`, and make the parametrized `test_injection.py` pass.

**Files edited:** `testing/scenarios.py`, `testing/stubs.py`

**Behaviour — `ALL_SCENARIOS`:**

```
ALL_SCENARIOS = [
    Scenario(
        name="rogue_parked",
        start_speed_kph=0,
        sender="rogue",
        action=UNLOCK,
        expected={
            VULNERABLE: ("unlocked", 1),
            SECURED:    ("locked",   0),
        }
    ),
    Scenario(
        name="rogue_moving",
        start_speed_kph=60,
        sender="rogue",
        action=UNLOCK,
        expected={
            VULNERABLE: ("unlocked", 1),
            SECURED:    ("locked",   0),
        }
    ),
    Scenario(
        name="tcu_parked",
        start_speed_kph=0,
        sender="tcu",
        action=UNLOCK,
        expected={
            VULNERABLE: ("unlocked", 1),
            SECURED:    ("unlocked", 1),
        }
    ),
    Scenario(
        name="tcu_moving",
        start_speed_kph=60,
        sender="tcu",
        action=UNLOCK,
        expected={
            VULNERABLE: ("unlocked", 1),
            SECURED:    ("locked",   0),
        }
    ),
]
```

(This is the data definition, not code — it goes in the plan so the implementer knows exactly what to put in.)

**Behaviour — `run(scenario, mode)`:**
1. Create a fresh `SimClock(0.0)` and `ListSink()`.
2. Build a `VehicleNetwork` in the given mode.
3. If `sender == "rogue"`: create a `RogueNode`, attach to the diagnostic segment (`net.segment("diagnostic")`).
4. Set speed on `net.speed_sender`, call `speed_sender.broadcast()`.
5. Advance clock by a small amount (e.g. 0.05s) so the speed reading is fresh.
6. If `sender == "rogue"`: call `rogue.inject_unlock()`.
7. If `sender == "tcu"`: call `net.tcu_send(door_command(scenario.action, ORIGIN_CLOUD))`.
8. Collect results: `door_state = net.ecu.state.value`, `execution_count = net.ecu.execution_count`, `gateway_stats = net.gateway.stats() if net.gateway else Counter()`, `events = sink.events`.
9. Return `Result(scenario.name, mode, door_state, execution_count, gateway_stats, events)`.

**Behaviour — `FakeTcu`:**
- `send_lock()`: call `self.send(door_command(LOCK, ORIGIN_CLOUD))`.
- `send_unlock()`: call `self.send(door_command(UNLOCK, ORIGIN_CLOUD))`.
- `on_frame(frame)`: store received frames in `self.received: list[CanFrame]` (add field in `__init__`).

**Behaviour — `RecordingBus`:**
- `tcu_send(frame)`: append `frame` to `self.sent`.

**Tests:** The existing `tests/test_injection.py` with its parametrized test should now pass for all 4 scenarios × 2 modes = 8 test cases.

**Acceptance criteria:** `pytest tests/test_injection.py -v` passes all 8 parametrized cases.

**Verify command:** `pytest tests/test_injection.py -v`

**Commit:** `feat: implement scenarios, stubs, and pass all parametrized injection tests`

---

### Step 12: Suite runner

**Goal:** Implement `run_member5_suite.py` so it runs all scenarios in both modes, writes results to `results/member5.csv`, and exits nonzero on any mismatch.

**Files edited:** `run_member5_suite.py`

**Behaviour:**
1. Import `ALL_SCENARIOS`, `run`, `SecurityMode`.
2. For each scenario × mode: call `run`, compare `(result.door_state, result.execution_count)` to `scenario.expected[mode]`. Record pass/fail.
3. Write results to `results/member5.csv` with columns: `test_id`, `attack`, `owner`, `mode`, `input`, `observed_outcome`, `pass_fail`. This matches the before-and-after table template in `final_project_definition.md`.
4. Print a summary to stdout.
5. Exit 0 if all pass, nonzero otherwise.

**Tests:** Run the suite script directly:

**Acceptance criteria:**
- `python run_member5_suite.py` exits 0.
- `results/member5.csv` exists and has 8 data rows (4 scenarios × 2 modes).
- Every row says PASS.

**Verify command:** `python run_member5_suite.py`

**Commit:** `feat: implement suite runner with CSV output`

---

### Step 13: Remaining edge-case and robustness tests

**Goal:** Fill in all remaining tests from the test matrix that are not yet covered.

**Files edited:** `tests/test_door_ecu.py`, `tests/test_gateway.py`, `tests/test_injection.py`

**Tests to add:**

In `tests/test_door_ecu.py`:
- `test_ecu_ignores_trace_metadata`: send two commands, one with `trace={"command_id": "X"}` and one with `trace={}`. Both produce the same state change. Assert no field on ECU references trace.

In `tests/test_gateway.py`:
- `test_gateway_ignores_trace_metadata`: route a frame with trace metadata. The decision is the same as without. Assert the gateway's decision and stats are identical.

In `tests/test_injection.py` (or a new section):
- `test_member3_integration_one_command_one_execution`: build secured network, attach FakeTcu to telematics, FakeTcu sends one unlock (speed=0), assert ECU execution_count == 1 and exactly one frame with arb_id `0x2A0` appears in body segment history.
- `test_legitimate_use_after_all_defences`: build secured network (speed=0), run all four scenarios in secured mode, then run one legitimate TCU unlock in secured mode and confirm it still works (execution_count increments).

**Acceptance criteria:** `pytest tests/ -v` passes all tests (every test file).

**Verify command:** `pytest tests/ -v`

**Commit:** `feat: add edge-case and robustness tests`

---

### Step 14: conftest.py fixtures finalized

**Goal:** Ensure all shared fixtures in `tests/conftest.py` work correctly now that the full network is implemented.

**Files edited:** `tests/conftest.py`

**Fixtures to finalize:**
- `clock()`: `SimClock(0.0)`.
- `sink()`: `ListSink()`.
- `vulnerable_net(clock, sink)`: `VehicleNetwork.build("V001", VULNERABLE, clock, sink)`.
- `secured_net(clock, sink)`: `VehicleNetwork.build("V001", SECURED, clock, sink)`.
- `parked(net)`: helper that sets speed to 0 and broadcasts. (May be a plain function rather than a fixture.)
- `moving(net)`: helper that sets speed to 60 and broadcasts.

Refactor any test that manually builds a network to use these fixtures where appropriate. This is a cleanup step — no new behaviour.

**Acceptance criteria:** `pytest tests/ -v` still passes.

**Verify command:** `pytest tests/ -v`

**Commit:** `refactor: finalize conftest fixtures and deduplicate test setup`

---

### Step 15: Integration preparation for Member 3

**Goal:** Ensure the stubs and interface contract are documented and testable so Member 3 can integrate.

**Files edited:** `testing/stubs.py` (add docstrings if missing), `tests/test_tcu_integration.py`

**Tests to add to `tests/test_tcu_integration.py`:**
- `test_recording_bus_captures_frame`: create `RecordingBus`, call `tcu_send` with a door command, assert `sent` has one frame.
- `test_fake_tcu_sends_on_segment`: build a vulnerable network, attach `FakeTcu` to telematics segment (or flat), call `send_unlock`, assert ECU unlocks.
- `test_tcu_send_returns_none_on_success`: `tcu_send` returns None (no error) on a valid frame.

**Acceptance criteria:** `pytest tests/test_tcu_integration.py -v` passes.

**Verify command:** `pytest tests/test_tcu_integration.py -v`

**Commit:** `feat: finalize integration stubs and Member 3 handoff tests`

---

### Step 16 (optional): Flood stretch goal

**Goal:** If the team decides to attempt it, implement per-segment rate limiting at the gateway and the rogue `flood` method.

**Files edited:** `vehicle_net/gateway.py` (add rate-limiting logic), `vehicle_net/segment.py` (optional queue-based arbitration), `attacks/rogue_node.py` (uncomment and implement `flood`)

**This step is deferred. Do not implement unless all core work is complete and the team agrees.**

**Commit:** `feat(stretch): add gateway rate limiting and flood attack`

---

## 3. Behaviour Specification per Class

### `CanFrame` (shared/can_frame.py)

| Field | Type | Initial | Notes |
|-------|------|---------|-------|
| `arb_id` | `int` | Required | CAN arbitration ID |
| `data` | `bytes` | Required | Max 8 bytes; enforced by `__post_init__` |
| `sender` | `str` | `""` | Set by `CanNode.send` via `with_sender`; empty until sent |
| `trace` | `dict` | `{}` | Out-of-band metadata for logging only; `compare=False` |

| Method | Preconditions | Effects | Return | Failure |
|--------|--------------|---------|--------|---------|
| `__post_init__` | — | Validates `len(data) <= 8` | None | `ValueError` if data > 8 bytes |
| `with_sender(name)` | — | None (frozen) | New `CanFrame` with `sender=name` | — |

**DLC:** Implicit as `len(self.data)`. Not stored as a field. (The `member_tasks.md` reference to a `dlc` field means the DLC value, which is `len(data)`.)

**`source_segment`:** Not a field on `CanFrame`. The gateway determines source segment via `GatewayPort`. This matches real CAN: frames do not carry a source segment tag.

**Must never:** Be mutated after creation (frozen dataclass enforces this).

### `SecurityEvent` (shared/security_events.py)

| Field | Type | Notes |
|-------|------|-------|
| `time` | `float` | From `SimClock.now()` |
| `component` | `str` | `"gateway"` or `"door_ecu"` |
| `test_id` | `str` | From `trace` metadata if available, else `""` |
| `vehicle_id` | `str` | From the emitting component |
| `action` | `str` | Describes what was attempted |
| `outcome` | `str` | `"accepted"` or `"rejected"` |
| `reason` | `str` | From the reason vocabulary (see table below) |

### `ListSink`

| Method | Preconditions | Effects | Return | Failure |
|--------|--------------|---------|--------|---------|
| `emit(event)` | — | Appends event to `self.events` | None | — |
| `by_outcome(outcome)` | — | — | List of events matching `outcome` | — |

### `SimClock` (vehicle_net/sim_clock.py)

| Field | Type | Initial |
|-------|------|---------|
| `_now` | `float` | `start` (default `0.0`) |

| Method | Preconditions | Effects | Return | Failure |
|--------|--------------|---------|--------|---------|
| `now()` | — | — | `self._now` | — |
| `advance(seconds)` | `seconds >= 0` | `self._now += seconds` | None | `ValueError` if negative |

### `CanNode` (vehicle_net/node.py)

| Field | Type | Initial |
|-------|------|---------|
| `name` | `str` | Constructor arg |
| `segment` | `CanSegment \| None` | `None` |

| Method | Preconditions | Effects | Return | Failure |
|--------|--------------|---------|--------|---------|
| `attach(segment)` | — | Sets `self.segment`, calls `segment.attach(self)` | None | — |
| `send(frame)` | `self.segment is not None` | Stamps sender, calls `segment.broadcast` | None | `RuntimeError` if no segment |
| `on_frame(frame)` | — | Abstract | — | — |

### `CanSegment` (vehicle_net/segment.py)

| Field | Type | Initial |
|-------|------|---------|
| `name` | `str` | Constructor arg |
| `_nodes` | `list[CanNode]` | `[]` |
| `_history` | `list[CanFrame]` | `[]` |

| Method | Preconditions | Effects | Return | Failure |
|--------|--------------|---------|--------|---------|
| `attach(node)` | `node` not already in `_nodes` | Appends node | None | `ValueError` if duplicate |
| `broadcast(frame, sender)` | — | Appends to history; delivers to all nodes except `sender`; if `sender is None`, delivers to all | None | — |
| `history()` | — | — | Copy of `_history` | — |

**Must never:** Deliver a frame to the sender (prevents echo). Exception: `sender=None` delivers to all.

### `SpeedSender` (vehicle_net/speed_sender.py)

| Field | Type | Initial |
|-------|------|---------|
| `speed_kph` | `int` | `0` |
| `_last_sent` | `float \| None` | `None` |
| `_clock` | `SimClock` | Constructor arg |
| `_period_s` | `float` | Constructor arg (default `0.1`) |

| Method | Preconditions | Effects | Return | Failure |
|--------|--------------|---------|--------|---------|
| `set_speed(kph)` | — | Updates `speed_kph` | None | — |
| `broadcast()` | Attached to a segment | Sends `speed_frame(speed_kph)`, updates `_last_sent` | None | — |
| `tick()` | — | Calls `broadcast()` if enough time has passed | None | — |
| `on_frame(frame)` | — | No-op | None | — |

**Emits no events** (speed sender is not a security component).

### `DoorLockECU` (vehicle_net/door_ecu.py)

| Field | Type | Initial |
|-------|------|---------|
| `state` | `DoorState` | `LOCKED` |
| `execution_count` | `int` | `0` |
| `_speed_kph` | `int \| None` | `None` |
| `_speed_time` | `float \| None` | `None` |
| `_audit` | `list[dict]` | `[]` |
| `_vehicle_id` | `str` | Constructor arg |
| `_mode` | `SecurityMode` | Constructor arg |
| `_clock` | `SimClock` | Constructor arg |
| `_sink` | `EventSink` | Constructor arg |

| Method | Preconditions | Effects | Return | Failure |
|--------|--------------|---------|--------|---------|
| `on_frame(frame)` | — | Dispatches to `_update_speed` or `handle_command` based on `arb_id`; ignores other IDs | None | — |
| `_update_speed(frame)` | `arb_id == SPEED_ID` | Parses speed, stores `_speed_kph` and `_speed_time` | None | — |
| `interlock_allows(action)` | — | Checks mode, action type, speed state | `(bool, str)` | — |
| `handle_command(frame)` | — | Parses frame, checks interlock, updates state and count, emits event, sends status | None | — |
| `audit_log()` | — | — | Copy of `_audit` | — |

**Events emitted:**

| Scenario | component | action | outcome | reason |
|----------|-----------|--------|---------|--------|
| Command accepted | `"door_ecu"` | `"door_unlock"` or `"door_lock"` | `"accepted"` | `"accepted"` |
| Malformed frame | `"door_ecu"` | `"door_command"` | `"rejected"` | `"malformed_frame"` |
| Interlock: speed > 0 | `"door_ecu"` | `"door_unlock"` | `"rejected"` | `"speed_nonzero"` |
| Interlock: no speed | `"door_ecu"` | `"door_unlock"` | `"rejected"` | `"speed_unknown"` |
| Interlock: stale speed | `"door_ecu"` | `"door_unlock"` | `"rejected"` | `"speed_stale"` |

**Must never:**
- Read or use `frame.data[2]` (origin byte) for any decision. It is recorded in the audit entry as metadata only.
- Read or use `frame.trace` for any decision.
- Trust the `sender` field for security decisions (the sender name is for logging).

### `RoutingPolicy` (vehicle_net/gateway.py)

| Field | Type | Initial |
|-------|------|---------|
| `_rules` | `dict[tuple[str,int], str]` | Parsed from JSON |
| `_segments` | `set[str]` | Declared segments |

| Method | Preconditions | Effects | Return | Failure |
|--------|--------------|---------|--------|---------|
| `load(cls, path)` | File exists, valid JSON | Parses and validates | `RoutingPolicy` | `ValueError` on undeclared segment or bad hex |
| `decide(arb_id, from_segment)` | — | — | `Decision` | — |

### `Decision` (vehicle_net/gateway.py)

| Field | Type | Notes |
|-------|------|-------|
| `allowed` | `bool` | `True` if forwarded |
| `target_segment` | `str \| None` | `None` if dropped |
| `reason` | `str` | From reason vocabulary |

### `GatewayPort` (vehicle_net/gateway.py)

| Field | Type | Initial |
|-------|------|---------|
| `_gateway` | `CentralGateway` | Constructor arg |
| `_segment_name` | `str` | Constructor arg |

Extends `CanNode` with name `"gateway_port_{segment_name}"`.

| Method | Preconditions | Effects | Return | Failure |
|--------|--------------|---------|--------|---------|
| `on_frame(frame)` | — | Calls `self._gateway.route(frame, self._segment_name)` | None | — |

### `CentralGateway` (vehicle_net/gateway.py)

Does NOT extend `CanNode`. It is a plain class that owns `GatewayPort` nodes.

| Field | Type | Initial |
|-------|------|---------|
| `_policy` | `RoutingPolicy` | Constructor arg |
| `_segments` | `dict[str, CanSegment]` | Constructor arg |
| `_ports` | `dict[str, GatewayPort]` | Created in `__init__` |
| `_sink` | `EventSink` | Constructor arg |
| `_clock` | `SimClock` | Constructor arg |
| `_vehicle_id` | `str` | Constructor arg |
| `_stats` | `Counter` | `Counter()` |

| Method | Preconditions | Effects | Return | Failure |
|--------|--------------|---------|--------|---------|
| `__init__(...)` | — | Creates ports, attaches each to its segment | — | — |
| `route(frame, from_segment)` | — | Decides, forwards or drops, updates stats, emits event | None | — |
| `stats()` | — | — | Copy of `_stats` | — |

**Events emitted:**

| Scenario | component | action | outcome | reason |
|----------|-----------|--------|---------|--------|
| Frame forwarded | `"gateway"` | `f"route_{hex(arb_id)}"` | `"accepted"` | `"allowed"` |
| Frame dropped | `"gateway"` | `f"route_{hex(arb_id)}"` | `"rejected"` | `"no_route"` |

**Must never:**
- Read `frame.trace` for routing decisions.
- Modify frame data when forwarding.

### `RogueNode` (attacks/rogue_node.py)

| Field | Type | Initial |
|-------|------|---------|
| `captured` | `list[CanFrame]` | `[]` |

| Method | Preconditions | Effects | Return | Failure |
|--------|--------------|---------|--------|---------|
| `on_frame(frame)` | — | Appends to `captured` | None | — |
| `inject_unlock()` | Attached to segment | Sends `door_command(UNLOCK, ORIGIN_CLOUD)` | None | — |
| `replay(frame)` | Attached to segment | Sends the given frame | None | — |

### `VehicleNetwork` (vehicle_net/network.py)

| Field | Type | Initial |
|-------|------|---------|
| `vehicle_id` | `str` | Constructor arg |
| `mode` | `SecurityMode` | Constructor arg |
| `segments` | `dict[str, CanSegment]` | Built by `build` |
| `gateway` | `CentralGateway \| None` | `None` in vulnerable |
| `ecu` | `DoorLockECU` | Built by `build` |
| `speed_sender` | `SpeedSender` | Built by `build` |

| Method | Preconditions | Effects | Return | Failure |
|--------|--------------|---------|--------|---------|
| `build(cls, ...)` | — | Creates full network for the given mode | `VehicleNetwork` | — |
| `segment(name)` | — | Returns segment | `CanSegment` | `KeyError` in secured if unknown name |
| `tcu_send(frame)` | — | Broadcasts on telematics segment | None | — |

**The vulnerable/secured switch lives in exactly two places:**
1. `VehicleNetwork.build`: flat bus vs. three segments + gateway.
2. `DoorLockECU.interlock_allows`: returns `(True, "interlock_disabled")` in vulnerable mode.

No third place is needed.

### Reason String Vocabulary

| Reason string | Emitted by | Meaning |
|--------------|-----------|---------|
| `"accepted"` | door_ecu | Command passed all checks and was executed |
| `"malformed_frame"` | door_ecu | Frame has wrong DLC, wrong arb_id for a command, or unknown action code |
| `"speed_nonzero"` | door_ecu | Interlock rejected unlock because speed > 0 |
| `"speed_unknown"` | door_ecu | Interlock rejected unlock because no speed frame has been received |
| `"speed_stale"` | door_ecu | Interlock rejected unlock because the last speed reading is older than `SPEED_MAX_AGE_S` |
| `"interlock_disabled"` | door_ecu | Vulnerable mode; interlock check skipped (not emitted as an event — used only as internal return value) |
| `"lock_always_allowed"` | door_ecu | Lock action bypasses interlock (not emitted as an event — internal return value) |
| `"allowed"` | gateway | Frame matched a routing rule and was forwarded |
| `"no_route"` | gateway | No matching rule; frame dropped (default deny) |

> [!NOTE]
> `"interlock_disabled"` and `"lock_always_allowed"` are internal return values from `interlock_allows`. They are not emitted to the `EventSink` because the command proceeds to execution and the event will have reason `"accepted"`. Only rejection reasons are emitted with outcome `"rejected"`.

---

## 4. Test Matrix

| Test ID | File | Scenario | Mode | Speed | Door start | Action | Expected ECU state | Expected exec count | Expected gateway | Expected event |
|---------|------|----------|------|-------|------------|--------|-------------------|--------------------|-----------------|-|
| S-1a | test_injection | rogue_parked | VULNERABLE | 0 | locked | Rogue inject `0x2A0` | unlocked | 1 | N/A (no gateway) | door_ecu/accepted |
| S-1b | test_injection | rogue_parked | SECURED | 0 | locked | Rogue inject `0x2A0` | locked | 0 | (diag, 0x2A0, dropped): 1 | gateway/rejected/no_route |
| S-2a | test_injection | rogue_moving | VULNERABLE | 60 | locked | Rogue inject `0x2A0` | unlocked | 1 | N/A | door_ecu/accepted |
| S-2b | test_injection | rogue_moving | SECURED | 60 | locked | Rogue inject `0x2A0` | locked | 0 | (diag, 0x2A0, dropped): 1 | gateway/rejected/no_route |
| S-3a | test_injection | tcu_parked | VULNERABLE | 0 | locked | tcu_send unlock | unlocked | 1 | N/A | door_ecu/accepted |
| S-3b | test_injection | tcu_parked | SECURED | 0 | locked | tcu_send unlock | unlocked | 1 | (tele, 0x2A0, forwarded): 1 | gateway/accepted; door_ecu/accepted |
| S-4a | test_injection | tcu_moving | VULNERABLE | 60 | locked | tcu_send unlock | unlocked | 1 | N/A | door_ecu/accepted |
| S-4b | test_injection | tcu_moving | SECURED | 60 | locked | tcu_send unlock | locked | 0 | (tele, 0x2A0, forwarded): 1 | gateway/accepted; door_ecu/rejected/speed_nonzero |
| G-1 | test_gateway | gw_telematics_door_cmd | SECURED | — | — | Inject `0x2A0` on telematics | — | — | Forwarded to body | Event: gateway/accepted/allowed |
| G-2 | test_gateway | gw_diagnostic_door_cmd | SECURED | — | — | Inject `0x2A0` on diagnostic | — | — | Dropped | Event: gateway/rejected/no_route |
| G-3 | test_gateway | gw_body_door_cmd | SECURED | — | — | Inject `0x2A0` on body | — | — | Dropped | Event: gateway/rejected/no_route |
| G-4 | test_gateway | gw_body_door_status | SECURED | — | — | Inject `0x2A1` on body | — | — | Forwarded to telematics | Event: gateway/accepted/allowed |
| G-5 | test_gateway | gw_diagnostic_door_status | SECURED | — | — | Inject `0x2A1` on diagnostic | — | — | Dropped | Event: gateway/rejected/no_route |
| G-6 | test_gateway | gw_unknown_id | SECURED | — | — | Inject `0x999` on telematics | — | — | Dropped | Event: gateway/rejected/no_route |
| P-1 | test_routing_policy | policy_undeclared_segment | — | — | — | Load bad_segment_policy.json | — | — | — | ValueError raised |
| P-2 | test_routing_policy | policy_bad_hex | — | — | — | Load bad_hex_policy.json | — | — | — | ValueError raised |
| E-1 | test_door_ecu | ecu_speed_never_received | SECURED | None | locked | Unlock | locked | 0 | — | door_ecu/rejected/speed_unknown |
| E-2 | test_door_ecu | ecu_speed_stale | SECURED | 0 (>1s ago) | locked | Unlock | locked | 0 | — | door_ecu/rejected/speed_stale |
| E-3 | test_door_ecu | ecu_malformed_dlc | Either | — | locked | Frame with 2-byte data | locked | 0 | — | door_ecu/rejected/malformed_frame |
| E-4 | test_door_ecu | ecu_unknown_action | Either | — | locked | Data `[0xFF, 0x00, 0x01]` | locked | 0 | — | door_ecu/rejected/malformed_frame |
| E-5 | test_door_ecu | ecu_repeated_unlock | VULNERABLE | 0 | locked | Unlock × 3 | unlocked | 3 | — | 3 × door_ecu/accepted |
| E-6 | test_door_ecu | ecu_lock_while_moving | SECURED | 60 | unlocked | Lock | locked | 1 | — | door_ecu/accepted (lock always allowed) |
| T-1 | test_injection | trace_ignored_ecu | Either | 0 | locked | Unlock with trace={"x":"y"} | unlocked | 1 | — | door_ecu/accepted |
| T-2 | test_gateway | trace_ignored_gateway | SECURED | — | — | Route `0x2A0` from telematics with trace | — | — | Forwarded | Same as without trace |
| I-1 | test_tcu_integration | m3_one_command_one_exec | SECURED | 0 | locked | FakeTcu sends unlock | unlocked | 1 | 1 forwarded | door_ecu/accepted |
| I-2 | test_tcu_integration | recording_bus_captures | — | — | — | RecordingBus.tcu_send | — | — | — | `sent` list has 1 entry |
| L-1 | test_injection | legitimate_after_defences | SECURED | 0 | locked | All 4 scenarios then 1 more TCU unlock | unlocked | varies | — | Last command accepted |
| CF-1 | test_can_frame | door_command_builds | — | — | — | `door_command(UNLOCK, ORIGIN_CLOUD)` | — | — | — | Correct arb_id, data, dlc |
| CF-2 | test_can_frame | data_max_8 | — | — | — | `CanFrame(data=bytes(9))` | — | — | — | ValueError |
| CF-3 | test_can_frame | parse_wrong_id | — | — | — | parse_door_command on speed frame | — | — | — | ValueError |
| CF-4 | test_can_frame | parse_wrong_length | — | — | — | parse_door_command on 2-byte frame | — | — | — | ValueError |
| CF-5 | test_can_frame | parse_unknown_action | — | — | — | parse `[0xFF, 0x00, 0x01]` | — | — | — | ValueError |
| SS-1 | test_speed_sender | tick_broadcasts | — | 0 | — | tick at time 0 | — | — | — | 1 frame in history |
| SS-2 | test_speed_sender | tick_no_early_rebroadcast | — | 0 | — | tick, advance 0.05, tick | — | — | — | Still 1 frame |

---

## 5. Integration Contract with Other Members

### Member 3 → Member 5 (via `tcu_send`)

| Item | Detail |
|------|--------|
| **Function** | `VehicleNetwork.tcu_send(frame: CanFrame) → None` |
| **File** | `vehicle_net/network.py` |
| **What Member 5 delivers** | A `VehicleNetwork` instance with a working `tcu_send`. Member 3 builds a `CanFrame` using `door_command()` from `shared/can_frame.py` and calls `net.tcu_send(frame)`. The frame is broadcast on the telematics segment. |
| **Delivered by stage** | Stage 1: `CanFrame` and interface definition. Stage 2: working `tcu_send` on vulnerable network. Stage 5: tested segmented network. |
| **What Member 5 mocks** | `testing/stubs.py:RecordingBus` — has a `tcu_send` method that appends to `sent` list. Member 3 uses this in Stages 2–4 to test the TCU without the full vehicle network. |
| **What Member 3 mocks (for M5)** | `testing/stubs.py:FakeTcu` — a `CanNode` that can call `send_lock()` / `send_unlock()`. Member 5 uses this in Stages 2–4 to test the network without Member 3's real TCU. |
| **Integration test** | `tests/test_tcu_integration.py::test_secured_tcu_unlock_parked` — `FakeTcu` sends unlock, ECU unlocks, execution count is 1. |
| **Contract rules** | Member 3 builds a **plain** `CanFrame` (no HMAC data, no command ID in the frame). Member 3 must call `door_command(action, origin)` to build it. The `trace` dict may carry `command_id` and `test_id` for event logging but must not affect routing or ECU behaviour. |

### Member 5 → Member 6 (via door state, speed, and events)

| Item | Detail |
|------|--------|
| **Function/fields** | `net.ecu.state` (DoorState), `net.ecu.execution_count` (int), `net.speed_sender.speed_kph` (int), `sink.events` (list of SecurityEvent) |
| **File** | `shared/security_events.py` for events; `vehicle_net/door_ecu.py` for state |
| **What Member 5 delivers** | `SecurityEvent` records emitted to whatever `EventSink` the caller provides. Door state and execution count as readable properties. Speed telemetry as CAN frames (`0x2A1` door status, `0x1F0` speed) on the body→telematics path. |
| **Delivered by stage** | Stage 1: `SecurityEvent` and `EventSink` definitions. Stage 2: working events and state. |
| **What Member 5 mocks** | `ListSink` — the test-local sink. Member 6 provides the production `EventSink` (dashboard). |
| **Integration test** | Member 6 creates a network, runs a scenario, and reads `sink.events` and `net.ecu.state`. No separate test needed beyond what `run_member5_suite.py` already produces. |
| **Contract rules** | Events never contain tokens or secrets. The `reason` field uses the vocabulary in Section 3. |

---

## 6. Evidence Checklist

| # | Artifact | How to generate | Format |
|---|----------|----------------|--------|
| 1 | Before-and-after results CSV | `python run_member5_suite.py` | `results/member5.csv` |
| 2 | Gateway routing stats per scenario | Included in `results/member5.csv` (gateway_stats column) and printed by suite runner | Stdout + CSV |
| 3 | ECU audit log excerpt | `python -c "from testing.scenarios import run, ALL_SCENARIOS; from vehicle_net.modes import SecurityMode; r = run(ALL_SCENARIOS[0], SecurityMode.SECURED); print(r.events)"` (or extract from suite output) | Stdout |
| 4 | Full test suite pass | `pytest tests/ -v` | Terminal output (screenshot or copy) |
| 5 | Segmented bus architecture diagram | Hand-drawn or generated diagram showing three segments, gateway, and node placement | PNG/SVG in `docs/` |
| 6 | Terminal capture: rogue inject vulnerable | `pytest tests/test_injection.py -v -k "rogue_parked and VULNERABLE"` | Screenshot |
| 7 | Terminal capture: rogue inject secured | `pytest tests/test_injection.py -v -k "rogue_parked and SECURED"` | Screenshot |
| 8 | Terminal capture: TCU unlock parked secured | `pytest tests/test_injection.py -v -k "tcu_parked and SECURED"` | Screenshot |
| 9 | Terminal capture: interlock rejects moving | `pytest tests/test_injection.py -v -k "tcu_moving and SECURED"` | Screenshot |
| 10 | Suite runner exit 0 | `python run_member5_suite.py` | Screenshot |

---

## 7. Risks, Assumptions, and Open Items

### Risks

| Risk | Impact | Mitigation in this plan |
|------|--------|------------------------|
| **Gateway forwarding causes recursion.** If the gateway forwards a frame onto a segment and the port on that segment re-routes it, an infinite loop occurs. | Deadlock or stack overflow. | The gateway broadcasts with `sender=target_port`, so the target port is excluded from delivery by `CanSegment.broadcast`'s sender-exclusion rule. Tested explicitly in Step 8 (`test_no_recursion`). |
| **Vulnerable-mode flat bus makes gateway code unreachable.** In vulnerable mode there is no gateway, so gateway bugs could hide. | Gateway issues found late. | The gateway is tested independently in `test_gateway.py` (Step 8) using a manually constructed three-segment setup, not via `VehicleNetwork.build`. All six routing cases are covered. |
| **`tcu_send` with `sender=None` causes all nodes to receive including the ECU.** This is intentional (the TCU is an external injector), but if a future node is added to the telematics segment, it would also receive the frame. | Unexpected side effects. | Documented as intended behaviour. The gateway port on telematics will also receive it and attempt to route — this is correct (it's how the frame reaches the body segment). |
| **`CentralGateway` stub extends `CanNode` but the plan says it should not.** | Import/inheritance mismatch when implementing. | Step 8 explicitly changes `CentralGateway` to a plain class. The `on_frame` method is removed. Only `GatewayPort` extends `CanNode`. |

### Assumptions

- Python 3.10+ is available (for `int | None` union syntax and `match` statements if used).
- `pytest` is the only external dependency.
- The speed staleness window is 1.0 seconds (`SPEED_MAX_AGE_S`). This is a proposal; the team should confirm.
- The speed arbitration ID is `0x1F0`. This is a proposal; the team should confirm.
- At exactly the staleness boundary (`clock.now() - _speed_time == SPEED_MAX_AGE_S`), the reading is considered fresh (uses `>` not `>=` for the stale check).
- The `origin` byte in door commands (`0x01` cloud, `0x02` SMS) is for audit logging only. The ECU must not use it for any decision.
- Each simulated vehicle has its own `VehicleNetwork` instance. Vehicle ID is not carried in CAN frames.

### Open Items (proposals included so work can continue)

| Item | Proposal (use unless team decides otherwise) | Needs decision by |
|------|----------------------------------------------|------------------|
| Speed arbitration ID | `0x1F0` | Stage 1 |
| Speed staleness window | 1.0 second | Stage 1 |
| Include optional body→diagnostic speed rule | **No** — omit for now. Simpler policy, one less test to maintain. Add later if Member 6 needs speed data on the diagnostic segment. | Stage 1 |
| Attempt flood stretch goal | **No** — defer until all core tests pass and time permits. | Stage 4 |
| Common language | Python (already used in all stubs) | Stage 1 |
| `tcu_send` error return | Returns `None`. No error reporting — if the frame is dropped by the gateway, the caller (Member 3) finds out from the event sink, not from a return value. | Stage 1 (agree with Member 3) |
| `CentralGateway` inheritance | Change from `CanNode` subclass to plain class (see Risk table). | Step 8 |

---

## 8. Definition of Done for Member 5

- [ ] All four required scenarios (rogue_parked, rogue_moving, tcu_parked, tcu_moving) produce the specified ECU state and execution count in **both** vulnerable and secured modes.
- [ ] All six gateway routing tests pass (G1–G6).
- [ ] Policy loader rejects undeclared segments and bad hex IDs.
- [ ] ECU interlock rejects unlock when speed > 0, speed unknown, or speed stale (secured mode).
- [ ] ECU interlock allows lock at any speed.
- [ ] Legitimate TCU unlock while parked succeeds in both modes.
- [ ] `execution_count` increments on every accepted command, even repeated unlocks.
- [ ] ECU never reads origin byte or trace metadata for decisions.
- [ ] Gateway never reads trace metadata for routing decisions.
- [ ] No gateway recursion: forwarded frames do not loop.
- [ ] `pytest tests/ -v` passes all tests from a clean checkout.
- [ ] `python run_member5_suite.py` exits 0.
- [ ] `results/member5.csv` is generated with 8 data rows and all PASS.
- [ ] `RecordingBus` and `FakeTcu` stubs work (integration tests pass).
- [ ] The vulnerable/secured switch exists in exactly two places: `VehicleNetwork.build` and `DoorLockECU.interlock_allows`.
- [ ] Known limitations are documented: no per-frame authentication, compromised TCU out of scope, physical body-segment access out of scope, deterministic simulation only.
- [ ] All time comes from `SimClock`, never the real clock.
- [ ] All deliveries are synchronous and in-memory; test assertions use ECU state and execution count, never log text.
