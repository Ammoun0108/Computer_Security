# Member 5 Design, Implementation, and Decisions Documentation

**Component:** In-Vehicle Network Segmentation & Door Lock ECU  
**Role:** Member 5  
**Document Path:** `docs/member5_design_and_decisions.md`  
**Repository Branch:** `member5-CAN`  
**Status:** Core Implementation Complete (Verified with Stubs; Upstream TCU Integration Pending)

---

## 1. What the Product Is

### Plain-Language Summary
[Read from code] Member 5 provides the in-vehicle network layer for the Connected Vehicle Cybersecurity testbed. Modern vehicles rely on Controller Area Network (CAN) buses where traditional architectures broadcast every frame to every Electronic Control Unit (ECU) without sender verification or network boundaries. In a flat network, compromise of an untrusted peripheral (such as an OBD-II dongle or infotainment unit) allows arbitrary message injection directly to safety-critical actuators such as door locks.

[Read from code] Member 5 solves this problem by implementing:
1. **Network Segmentation with a Central Gateway:** Isolating the vehicle bus into three distinct segments (`telematics`, `diagnostic`, `body`) interconnected by a `CentralGateway` that enforces a default-deny allowlist policy (`vehicle_net/routing_policy.json`). Untrusted frames from the diagnostic segment cannot cross into the body segment. Local intra-segment traffic (e.g., periodic speed broadcasts on the body segment) is recognized via `local_ids` and kept silent, eliminating false-positive rejection noise.
2. **ECU-Side Safety Interlock:** An independent physical defence inside `DoorLockECU` (`vehicle_net/door_ecu.py`) that checks vehicle speed before unlocking. If vehicle speed is greater than zero, or if speed telemetry is unknown or stale, unlock requests are rejected even if forwarded or authentic.

### Operational Modes
- **Vulnerable Mode (`SecurityMode.VULNERABLE`):** [Read from code: `vehicle_net/network.py::VehicleNetwork.build`] The network is wired as a single flat bus (`CanSegment("flat")`) with all nodes attached. The gateway is bypassed (`self.gateway = None`). The ECU safety interlock check is disabled (`interlock_allows` returns `True, "interlock_disabled"`). An injected unlock frame from any node immediately unlocks the door.
- **Secured Mode (`SecurityMode.SECURED`):** [Read from code: `vehicle_net/network.py::VehicleNetwork.build`] The network is split into three isolated segments (`telematics`, `diagnostic`, `body`). The `CentralGateway` filters inter-segment traffic according to the allowlist. The ECU enforces the speed interlock (`speed == 0` and fresh reading required to unlock; speed > 0 or stale reading rejects unlock).

### What the User Sees When Running the Suite
[Observed: `python run_member5_suite.py`] The suite executes 4 scenarios across both modes (8 test conditions). In vulnerable mode, rogue injection unlocks the vehicle both while parked and while moving (`Executed (accepted); Door: UNLOCKED; exec count: 1`). In secured mode, rogue frames are dropped at the gateway (`Gateway DROP (no_route); Door: LOCKED; exec count: 0`), parked TCU unlock succeeds (`Executed (accepted); Door: UNLOCKED; exec count: 1`), and moving TCU unlock is forwarded by the gateway but rejected by the ECU interlock (`Interlock reject (speed_nonzero); Door: LOCKED; exec count: 0`). Results are printed to console and exported to `results/member5.csv` (encoded as UTF-8-SIG for native Excel compatibility). The command exits with status code 0.

### Commands to Install, Test, and Run
```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run unit and integration tests (114 tests)
pytest tests/ -v

# 3. Run scenario before/after suite runner
python run_member5_suite.py
```

---

## 2. Architecture as Built

### System Topology Diagrams

#### Vulnerable Mode (Flat Bus Architecture)
[Read from code: `vehicle_net/network.py::VehicleNetwork.build`]
```
+-----------------------------------------------------------------------+
|                         Flat CAN Bus ("flat")                         |
|  (Aliased to names "telematics", "diagnostic", "body" for callers)    |
+-------------------+--------------------+--------------------+---------+
                    |                    |                    |
            +-------+-------+    +-------+-------+    +-------+-------+
            |  TCU Sender   |    |  Rogue Node   |    | Speed Sender  |
            | (External via |    | ("diagnostic" |    | (Broadcasts   |
            |  tcu_send)    |    |  attachment)  |    |  0x1F0 speed) |
            +---------------+    +---------------+    +-------+-------+
                                                              |
                                                      +-------+-------+
                                                      | Door Lock ECU |
                                                      | (Interlock    |
                                                      |  Disabled)    |
                                                      +---------------+
```

#### Secured Mode (Segmented Network with Central Gateway)
[Read from code: `vehicle_net/network.py::VehicleNetwork.build`]
```
 [Telematics Segment]          [Diagnostic Segment]          [Body Segment]
          |                             |                          |
    +-----+-----+                 +-----+-----+              +-----+-----+
    | TCU Entry |                 | Rogue Node|              | Door ECU  |
    | (tcu_send)|                 | (Untrusted|              | (0x2A0 in,|
    +-----+-----+                 |  Dongle)  |              |  0x2A1 out|
          |                             |                    |  Interlock|
          |                             |                    |  Active)  |
          |                             |                    +-----+-----+
          |                             |                          |
          |                             |                    +-----+-----+
          |                             |                    |SpeedSender|
          |                             |                    | (0x1F0 out|
          |                             |                    |  to Body) |
          |                             |                    +-----+-----+
          |                             |                          |
   +------+------+               +------+------+            +------+------+
   | GatewayPort |               | GatewayPort |            | GatewayPort |
   | telematics  |               | diagnostic  |            |    body     |
   +------+------+               +------+------+            +------+------+
          \                             |                          /
           \                            |                         /
            +---------------------------+------------------------+
            |                  Central Gateway                   |
            |         (RoutingPolicy: Default Deny)              |
            |   Rules:                                           |
            |     - (telematics, 0x2A0) -> Forward to body       |
            |     - (body, 0x2A1)       -> Forward to telematics |
            |   Local IDs:                                       |
            |     - body: [0x1F0] (speed frames stay on body)    |
            +----------------------------------------------------+
```

### Complete File Inventory
[Observed: `git ls-files`]

| File Path | Purpose | Key Classes / Functions / Artifacts | Dependencies |
|---|---|---|---|
| `.gitignore` | Root repository git ignore configuration | Git patterns (bytecode, caches, docs) | None |
| `README.md` | Top-level project and Member 5 instructions | Requirements, installation, pytest & suite run commands | None |
| `requirements.txt` | Core project test dependencies | `pytest>=7.0.0` | None |
| `results/.gitignore` | Ignore test artifact CSVs and test execution logs | Ignores `*.csv` and `*.txt` | None |
| `results/.gitkeep` | Preserves results directory structure in git | Empty tracker file | None |
| `run_member5_suite.py` | Standalone runner for all Member 5 test scenarios | `classify_outcome`, `format_observed_outcome`, `evaluate_result`, `main` | `testing.scenarios`, `vehicle_net.modes`, `csv`, `os`, `sys` |
| `attacks/__init__.py` | Package marker for attack modules | Package export | None |
| `attacks/rogue_node.py` | Attacker CAN node simulating OBD/diagnostic injection | `RogueNode` (`inject_unlock`, `replay`, `on_frame`) | `shared.can_frame.CanFrame`, `vehicle_net.node.CanNode` |
| `docs/member5_design_and_decisions.md` | Architectural record, decision log, and verification report | Member 5 specification documentation | None |
| `docs/member5_implementation_plan.md` | Step-by-step build order and acceptance criteria | Member 5 implementation blueprint | None |
| `shared/__init__.py` | Package marker for shared vehicle components | Package export | None |
| `shared/can_frame.py` | CAN frame structures, builders, parsers, constants | `CanFrame`, `door_command`, `door_status`, `speed_frame`, `parse_door_command`, `parse_speed` | `dataclasses` |
| `shared/security_events.py` | Security event audit structures and sink protocols | `SecurityEvent`, `EventSink` (Protocol), `ListSink` | `dataclasses`, `typing.Protocol` |
| `testing/__init__.py` | Package marker for testing utilities | Package export | None |
| `testing/scenarios.py` | Scenario definitions and test harness | `Scenario`, `Result`, `ALL_SCENARIOS`, `run` (3-tuple expected outcomes) | `shared.*`, `vehicle_net.*`, `attacks.*` |
| `testing/stubs.py` | Cross-member doubles for decoupled integration | `RecordingBus`, `FakeTcu` | `shared.can_frame.CanFrame`, `vehicle_net.node.CanNode` |
| `testing/trace_scenario3.py` | Standalone script reproducing Scenario 3 trace output | `main` printing stats, body history, and emitted events | `vehicle_net.*`, `shared.*` |
| `tests/__init__.py` | Package marker for test suite | Package export | None |
| `tests/conftest.py` | Pytest fixtures and network test doubles | Fixtures: `clock`, `sink`, `vulnerable_net`, `secured_net`, etc. | `pytest`, `vehicle_net.*`, `shared.*` |
| `tests/test_can_frame.py` | Unit tests for frames, builders, parsers, and sinks | 26 unit test functions | `pytest`, `shared.*`, `vehicle_net.sim_clock` |
| `tests/test_door_ecu.py` | Unit tests for ECU state machine and safety interlock | 21 unit test functions | `pytest`, `vehicle_net.*`, `shared.*` |
| `tests/test_gateway.py` | Unit tests for gateway forwarding, filtering, stats, local IDs | 14 unit test functions (includes diagnostic rogue speed frame and replayed unlock drops) | `pytest`, `vehicle_net.*`, `shared.*` |
| `tests/test_injection.py` | Parametrized scenario and bus injection attack tests | 13 test functions (8 parametrized scenarios + 5 custom) | `pytest`, `testing.*`, `vehicle_net.*`, `attacks.*` |
| `tests/test_routing_policy.py`| Unit tests for policy JSON loading, local IDs, validation | 13 unit test functions | `pytest`, `vehicle_net.gateway` |
| `tests/test_segment.py` | Unit tests for bus broadcast, filtering, and isolation | 7 unit test functions | `pytest`, `vehicle_net.*`, `shared.*` |
| `tests/test_speed_sender.py` | Unit tests for periodic speed transmission and ticks | 6 unit test functions | `pytest`, `vehicle_net.*`, `shared.*` |
| `tests/test_suite_runner.py` | Unit tests for dynamic outcome classification and label logic | 7 unit test functions (classification, expected labels, mutation checks) | `pytest`, `testing.*`, `run_member5_suite` |
| `tests/test_tcu_integration.py`| Contract and integration tests with Member 3 doubles | 7 unit test functions (`RecordingBus`, `FakeTcu`) | `pytest`, `testing.stubs`, `vehicle_net.*`, `attacks.*` |
| `vehicle_net/__init__.py` | Package marker for vehicle network package | Package export | None |
| `vehicle_net/door_ecu.py` | Door lock ECU state machine with speed interlock | `DoorState`, `DoorLockECU` | `shared.*`, `vehicle_net.modes`, `vehicle_net.sim_clock` |
| `vehicle_net/gateway.py` | Central gateway, port adapters, routing policy | `Decision`, `RoutingPolicy`, `GatewayPort`, `CentralGateway` | `shared.*`, `collections.Counter`, `json` |
| `vehicle_net/modes.py` | Enum for system security modes | `SecurityMode` (`VULNERABLE`, `SECURED`) | `enum.Enum` |
| `vehicle_net/network.py` | Network assembly factory and TCU entry point | `VehicleNetwork` (`build`, `segment`, `tcu_send`) | `shared.*`, `vehicle_net.*` |
| `vehicle_net/node.py` | Base abstract CAN node class | `CanNode` (`attach`, `send`, `on_frame`) | `shared.can_frame.CanFrame` |
| `vehicle_net/routing_policy.json` | Default-deny allowlist policy definitions with local IDs | JSON configuration file | None |
| `vehicle_net/segment.py` | In-memory synchronous bus segment | `CanSegment` (`attach`, `broadcast`, `history`) | `shared.can_frame.CanFrame` |
| `vehicle_net/sim_clock.py` | Deterministic simulation clock | `SimClock` (`now`, `advance`) | None |
| `vehicle_net/speed_sender.py` | Periodic speed broadcast simulator | `SpeedSender` (`set_speed`, `broadcast`, `tick`) | `shared.can_frame`, `vehicle_net.node`, `vehicle_net.sim_clock` |
| `vehicle_net/test_data/bad_hex_policy.json` | Fixture: routing policy with malformed hex ID | JSON configuration test fixture | None |
| `vehicle_net/test_data/bad_segment_policy.json` | Fixture: routing policy with undeclared segment | JSON configuration test fixture | None |

### Frame Formats Actually Implemented
[Read from code: `shared/can_frame.py`]
- **Standard Frame Constraint:** `len(CanFrame.data) <= 8` enforced in `CanFrame.__post_init__`. `ValueError` is raised if length exceeds 8 bytes (`tests/test_can_frame.py::test_data_max_8_bytes`).
- **Door Command Frame (`0x2A0`):**
  - DLC: 3 bytes (`dlc` property returns `len(data)` dynamically).
  - Byte 0: Action (`0x01` = `LOCK`, `0x02` = `UNLOCK`).
  - Byte 1: Target (`0x00` = all doors).
  - Byte 2: Origin (`0x01` = `ORIGIN_CLOUD`, `0x02` = `ORIGIN_SMS`). Audit logging metadata only; ECU ignores this byte for safety/authorization decisions (`tests/test_door_ecu.py::test_origin_not_used_for_decision`).
  - Trace: `dict` out-of-band metadata (`compare=False`). Not included in frame data payload and ignored during decisions (`tests/test_door_ecu.py::test_trace_ignored`, `tests/test_gateway.py::test_gateway_ignores_trace_metadata`).
- **Door Status Frame (`0x2A1`):**
  - DLC: 1 byte.
  - Byte 0: `0x01` if locked, `0x02` if unlocked. Broadcast on the body segment following any accepted door command execution.
- **Speed Frame (`0x1F0`):**
  - DLC: 1 byte.
  - Byte 0: Speed in km/h (`0` to `255`). Broadcast periodically on the body segment by `SpeedSender`.

### Gateway Routing Policy (`vehicle_net/routing_policy.json`)
[Read from code: `vehicle_net/routing_policy.json`]
```json
{
  "default": "deny",
  "segments": ["telematics", "diagnostic", "body"],
  "local_ids": {
    "body": ["0x1F0"]
  },
  "rules": [
    {
      "from": "telematics",
      "to": "body",
      "arb_id": "0x2A0",
      "name": "door_command",
      "note": "Validated lock/unlock from the TCU (Member 3 checks it first)"
    },
    {
      "from": "body",
      "to": "telematics",
      "arb_id": "0x2A1",
      "name": "door_status",
      "note": "ECU status goes back to the TCU for Member 6's telemetry"
    }
  ]
}
```

### Reason-String Vocabulary
[Read from code: `vehicle_net/door_ecu.py`, `vehicle_net/gateway.py`]

| Component | Outcome | Reason String | Triggering Condition |
|---|---|---|---|
| `gateway` | `accepted` | `"allowed"` | `(from_segment, arb_id)` matched an explicit rule in `RoutingPolicy`. |
| `gateway` | `rejected` | `"no_route"` | `(from_segment, arb_id)` not found in `RoutingPolicy` rules (default deny). |
| `gateway` | internal | `"local_traffic"` | `(from_segment, arb_id)` listed in `local_ids`; frame stays on segment, stats incremented under `"local"`, zero rejection events emitted. |
| `door_ecu` | `accepted` | `"accepted"` | Door command validated and executed. |
| `door_ecu` | `rejected` | `"malformed_frame"` | Frame has invalid DLC (!= 3), wrong arbitration ID, or invalid action byte. |
| `door_ecu` | `rejected` | `"speed_nonzero"` | Safety interlock rejected unlock because vehicle speed > 0 km/h. |
| `door_ecu` | `rejected` | `"speed_unknown"` | Safety interlock rejected unlock because no speed frame was ever received. |
| `door_ecu` | `rejected` | `"speed_stale"` | Safety interlock rejected unlock because last speed frame is older than `1.0` second. |
| `door_ecu` | internal | `"interlock_disabled"` | Internal return value in vulnerable mode; command accepted. |
| `door_ecu` | internal | `"lock_always_allowed"` | Internal return value when action is `LOCK`; lock commands bypass speed checks. |

---

## 3. How It Works, Step by Step

### Scenario Tracing

#### Scenario 1: Rogue Unlock While Parked (`rogue_parked`)
- **Starting State:** Vehicle parked (`speed = 0 km/h`), door initially `DoorState.LOCKED`, clock at `0.0s`. `SpeedSender` broadcasts `0x1F0` (`0 km/h`) onto the body segment at `0.0s`.
- **Vulnerable Mode:**
  1. [Read from code: `testing/scenarios.py::run`] `RogueNode` attaches to flat bus and calls `inject_unlock()`.
  2. [Read from code: `attacks/rogue_node.py::inject_unlock`] Builds `CanFrame(0x2A0, [0x02, 0x00, 0x01])` and broadcasts on flat bus.
  3. [Read from code: `vehicle_net/segment.py::CanSegment.broadcast`] Directly delivers frame synchronously to `DoorLockECU`.
  4. [Read from code: `vehicle_net/door_ecu.py::DoorLockECU.handle_command`] Mode is `VULNERABLE`; `interlock_allows` returns `True, "interlock_disabled"`.
  5. [Observed: `python run_member5_suite.py`] ECU transitions to `DoorState.UNLOCKED`. Execution count increments to `1`. Derived outcome: `Executed (accepted); Door: UNLOCKED; exec count: 1`.
- **Secured Mode:**
  1. [Read from code: `testing/scenarios.py::run`] `RogueNode` attaches to `"diagnostic"` segment and calls `inject_unlock()`.
  2. [Read from code: `vehicle_net/segment.py::CanSegment.broadcast`] Frame broadcasts on diagnostic segment. `GatewayPort("diagnostic")` receives it.
  3. [Read from code: `vehicle_net/gateway.py::CentralGateway.route`] Gateway queries `policy.decide(0x2A0, "diagnostic")`. Rule does not exist in allowlist or local IDs.
  4. [Read from code: `vehicle_net/gateway.py::RoutingPolicy.decide`] Returns `Decision(allowed=False, target_segment=None, reason="no_route")`.
  5. [Read from code: `vehicle_net/gateway.py::CentralGateway.route`] Frame is dropped. Gateway stats record `("diagnostic", 0x2A0, "dropped") += 1`. Event emitted: `component="gateway"`, `action="route_0x2a0"`, `outcome="rejected"`, `reason="no_route"`.
  6. [Read from code: `vehicle_net/gateway.py`] The body segment receives 0 *door command* (`0x2A0`) frames (it only received the local periodic speed broadcast `0x1F0` at `0.0s`).
  7. [Observed: `python run_member5_suite.py`] Derived outcome: `Gateway DROP (no_route); Door: LOCKED; exec count: 0`. Door remains `DoorState.LOCKED`. Execution count remains `0`.

#### Scenario 2: Rogue Unlock While Moving (`rogue_moving`)
- **Starting State:** Vehicle moving (`speed = 60 km/h`), door initially `DoorState.LOCKED`. `SpeedSender` broadcasts `0x1F0` (`60 km/h`) at `0.0s`.
- **Vulnerable Mode:**
  1. [Read from code: `testing/scenarios.py::run`] `SpeedSender` broadcasts `0x1F0` (`data=[0x3C]`) on flat bus. ECU records speed `60 km/h`.
  2. [Read from code: `attacks/rogue_node.py::inject_unlock`] `RogueNode` injects `0x2A0` unlock on flat bus.
  3. [Read from code: `vehicle_net/door_ecu.py::DoorLockECU.handle_command`] Interlock is disabled in vulnerable mode; ECU executes unlock.
  4. [Observed: `python run_member5_suite.py`] ECU transitions to `DoorState.UNLOCKED`. Execution count increments to `1`. Derived outcome: `Executed (accepted); Door: UNLOCKED; exec count: 1`.
- **Secured Mode:**
  1. [Read from code: `testing/scenarios.py::run`] `SpeedSender` broadcasts `0x1F0` on body segment. ECU records speed `60 km/h`. Gateway recognizes `0x1F0` as local traffic and remains silent.
  2. [Read from code: `attacks/rogue_node.py::inject_unlock`] `RogueNode` injects `0x2A0` on diagnostic segment.
  3. [Read from code: `vehicle_net/gateway.py::CentralGateway.route`] Gateway drops frame with `no_route`. Frame never enters body bus.
  4. [Observed: `python run_member5_suite.py`] Derived outcome: `Gateway DROP (no_route); Door: LOCKED; exec count: 0`. Door remains `DoorState.LOCKED`. Execution count remains `0`.

#### Scenario 3: Legitimate TCU Unlock While Parked (`tcu_parked`)
- **Starting State:** Vehicle parked (`speed = 0 km/h`), door initially `DoorState.LOCKED`.
- **Vulnerable Mode:**
  1. [Read from code: `vehicle_net/network.py::VehicleNetwork.tcu_send`] TCU calls `tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))`.
  2. [Read from code: `vehicle_net/segment.py::CanSegment.broadcast`] Broadcast on flat bus with `sender=None` delivers to ECU.
  3. [Observed: `python run_member5_suite.py`] Door transitions to `DoorState.UNLOCKED`. Execution count increments to `1`. Derived outcome: `Executed (accepted); Door: UNLOCKED; exec count: 1`.
- **Secured Mode (Detailed Execution Trace):**
  1. [Read from code: `testing/scenarios.py::run`] At `sim_clock.now == 0.0s`, `SpeedSender.broadcast()` broadcasts `0x1F0` (`data=[0x00]`) on the body segment. `DoorLockECU` receives it and records `_speed_kph = 0`, `_speed_time = 0.0s`.
  2. [Observed: `results/scenario3_trace.txt`] `GatewayPort("body")` receives `0x1F0`. `RoutingPolicy.decide(0x1F0, "body")` identifies it in `local_ids`, returning `reason="local_traffic"`. The gateway increments `stats[("body", 496, "local")] += 1`. No rejection event is emitted (speed ticks are completely silent).
  3. [Read from code: `testing/scenarios.py::run`] Test advances clock: `sim_clock.advance(0.05)`, moving current time to `0.05s`.
  4. [Read from code: `vehicle_net/network.py::VehicleNetwork.tcu_send`] TCU transmits unlock: `tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))` at `0.05s`. Broadcast on `telematics` segment with `sender=None`.
  5. [Read from code: `vehicle_net/gateway.py::GatewayPort.on_frame`] Port invokes `CentralGateway.route(frame, "telematics")`.
  6. [Read from code: `vehicle_net/gateway.py::RoutingPolicy.decide`] Rule `("telematics", 0x2A0)` maps to target `"body"`. Decision is `allowed`.
  7. [Read from code: `vehicle_net/gateway.py::CentralGateway.route`] Gateway broadcasts `0x2A0` on `body` segment with `sender=GatewayPort("body")`.
  8. [Read from code: `vehicle_net/door_ecu.py::DoorLockECU.on_frame`] ECU receives `0x2A0` on `body` segment. Calls `interlock_allows(UNLOCK)`.
  9. [Read from code: `vehicle_net/door_ecu.py::DoorLockECU.interlock_allows`] Current time is `0.05s`, `_speed_time` is `0.0s`, elapsed age is `0.05s` (< 1.0s). `_speed_kph == 0`. Returns `True, "accepted"`.
  10. [Read from code: `vehicle_net/door_ecu.py::DoorLockECU.handle_command`] Door unlocks (`DoorState.UNLOCKED`), execution count increments to `1`. ECU emits audit event: `time=0.05, comp=door_ecu, action=door_unlock, outcome=accepted, reason=accepted`.
  11. [Read from code: `vehicle_net/door_ecu.py::DoorLockECU.handle_command`] ECU broadcasts door status `0x2A1` (`data=[0x02]`) on `body` segment.
  12. [Read from code: `vehicle_net/gateway.py::CentralGateway.route`] Gateway port on `body` receives `0x2A1`, checks policy, matches rule `("body", 0x2A1) -> "telematics"`, forwards to telematics segment, and emits event: `time=0.05, comp=gateway, action=route_0x2a1, outcome=accepted, reason=allowed`.
  13. [Read from code: `vehicle_net/gateway.py::CentralGateway.route`] Gateway completes routing `0x2A0` and emits event: `time=0.05, comp=gateway, action=route_0x2a0, outcome=accepted, reason=allowed`.
  14. [Observed: `results/scenario3_trace.txt`] Gateway stats confirm: `('body', 496, 'local'): 1, ('body', 673, 'forwarded'): 1, ('telematics', 672, 'forwarded'): 1`.
  15. [Observed: `results/scenario3_trace.txt`] Body segment frame history contains exactly 3 frames: `('0x1f0', '00', 'speed_sender'), ('0x2a0', '020001', 'tcu'), ('0x2a1', '02', 'door_ecu')`.
  16. [Observed: `results/scenario3_trace.txt`] Emitted events contain exactly 3 events, all accepted:
      - `time=0.05, comp=door_ecu, action=door_unlock, outcome=accepted, reason=accepted`
      - `time=0.05, comp=gateway, action=route_0x2a1, outcome=accepted, reason=allowed`
      - `time=0.05, comp=gateway, action=route_0x2a0, outcome=accepted, reason=allowed`
  17. [Observed: `python run_member5_suite.py`] Derived outcome: `Executed (accepted); Door: UNLOCKED; exec count: 1 [PASS]`.

#### Scenario 4: Legitimate TCU Unlock While Moving (`tcu_moving`)
- **Starting State:** Vehicle moving (`speed = 60 km/h`), door initially `DoorState.LOCKED`. `SpeedSender` broadcasts `0x1F0` (`60 km/h`) at `0.0s`. Clock advances to `0.05s`.
- **Vulnerable Mode:**
  1. [Read from code: `vehicle_net/network.py::VehicleNetwork.tcu_send`] TCU sends unlock on flat bus.
  2. [Observed: `python run_member5_suite.py`] Interlock disabled; door unlocks; execution count increments to `1`. Derived outcome: `Executed (accepted); Door: UNLOCKED; exec count: 1`.
- **Secured Mode:**
  1. [Read from code: `vehicle_net/network.py::VehicleNetwork.tcu_send`] TCU sends unlock on telematics segment.
  2. [Read from code: `vehicle_net/gateway.py::CentralGateway.route`] Gateway rule `("telematics", 0x2A0) -> "body"` matches. Gateway forwards frame to body segment. Gateway emits accepted event (`reason="allowed"`).
  3. [Read from code: `vehicle_net/door_ecu.py::DoorLockECU.on_frame`] ECU receives frame on body segment. Calls `interlock_allows(UNLOCK)`.
  4. [Read from code: `vehicle_net/door_ecu.py::DoorLockECU.interlock_allows`] Evaluates speed: `_speed_kph = 60` (> 0). Returns `False, "speed_nonzero"`.
  5. [Read from code: `vehicle_net/door_ecu.py::DoorLockECU.handle_command`] Unlock rejected. Door state remains untouched (`DoorState.LOCKED`). Execution count remains `0`. Emits event: `component="door_ecu"`, `action="door_unlock"`, `outcome="rejected"`, `reason="speed_nonzero"`.
  6. [Observed: `python run_member5_suite.py`] Derived outcome: `Interlock reject (speed_nonzero); Door: LOCKED; exec count: 0 [PASS]`.

#### Repeated Unlock Case
- [Read from code: `tests/test_door_ecu.py::test_repeated_unlock_increments_count` and `test_ecu_repeated_unlock_vulnerable_count`]
  When `DoorLockECU` receives repeated unlock commands while unlocked, `state` remains `DoorState.UNLOCKED`, but `execution_count` increments on every accepted command (counting executed commands, not state changes).
  - In `test_repeated_unlock_increments_count`, two unlocks are delivered; assertions confirm `execution_count == 2`.
  - In `test_ecu_repeated_unlock_vulnerable_count`, three unlocks are delivered; assertions confirm `execution_count == 3`.
  - [Observed: `results/pytest_full.txt`] Both tests pass cleanly.

---

## 4. Decision Log

| ID | Decision | Alternatives Considered | Why This Choice | Where It Shows Up | Source | Status |
|---|---|---|---|---|---|---|
| D1 | SecurityMode branching confined to three specific sites | Global flags, runtime mode toggles inside frame handlers | Isolates security mode to: (1) factory wiring, (2) segment lookup abstraction, and (3) ECU actuator interlock | `vehicle_net/network.py:30`, `network.py:63`, `vehicle_net/door_ecu.py:56` | Given / Adapted | Kept |
| D2 | Build vulnerable mode using a single `CanSegment("flat")` aliased to segment names | Pass-through dummy gateway forwarding all frames | Accurately models a legacy flat bus where all ECUs share a single broadcast domain without gateway intervention | `vehicle_net/network.py::build` lines 30-43 | Plan | Kept |
| D3 | Use `GatewayPort(CanNode)` adapters per segment for `CentralGateway` | Adding a `source_segment` field to `CanFrame`, or passing segment strings through all send calls | Real CAN frames do not carry a "source segment" header; physical CAN controllers identify incoming segment by the hardware transceiver port | `vehicle_net/gateway.py::GatewayPort` | Plan | Kept |
| D4 | Avoid gateway forwarding recursion by broadcasting with `sender=target_port` | Maintaining dynamic frame hop counters, tracking frame hashes in gateway memory | `CanSegment.broadcast` already excludes `sender` from delivery. Stamping the target port as the sender prevents the port from re-ingesting its own forwarded frame | `vehicle_net/gateway.py::CentralGateway.route` line 107, `tests/test_gateway.py::test_no_recursion` | Plan | Kept |
| D5 | Make `CentralGateway` a standalone orchestrator owning ports rather than a `CanNode` | Subclassing `CanNode` directly as drafted in initial stub | A single node can only attach to one segment; the gateway must bridge three segments simultaneously via separate ports | `vehicle_net/gateway.py::CentralGateway` lines 86-137 | Plan | Kept |
| D6 | Set speed staleness window to 1.0 second with strict inequality (`>`) | Window of 0.5s or 2.0s, using `>=` for timeout check | 1.0s accommodates periodic 100ms speed updates with jitter. Using `>` means a frame precisely 1.0s old is still accepted | `vehicle_net/door_ecu.py::DoorLockECU.SPEED_MAX_AGE_S`, `tests/test_door_ecu.py::test_interlock_allows_unlock_speed_zero_at_boundary` | Plan | Kept |
| D7 | Treat unknown or missing speed telemetry as moving (fail-safe) | Defaulting to speed=0 (fail-open), raising system runtime exception | In safety-critical automotive systems, actuator failure must default to the safe state (doors locked while in unknown motion) | `vehicle_net/door_ecu.py::interlock_allows` lines 60-61, `tests/test_door_ecu.py::test_interlock_rejects_unlock_speed_unknown` | Given | Kept |
| D8 | Gateway routing policy defaults to deny | Default allow with explicit blocklist | Zero-trust segmentation: untrusted nodes (diagnostic, infotainment) must never forward to safety actuators unless explicitly permitted | `vehicle_net/gateway.py::RoutingPolicy.decide` line 73 | Given | Kept |
| D9 | Store arbitration IDs as hex strings in `routing_policy.json` and validate segment names on load | Integer IDs in JSON, omitting segment validation on load | Hex strings (`"0x2A0"`) match standard CAN engineering notation. Validating declared segments at startup catches typos immediately | `vehicle_net/gateway.py::RoutingPolicy.load` lines 36-47, `tests/test_routing_policy.py::test_load_undeclared_segment_fails` | Given | Kept |
| D10 | Synchronous in-memory frame delivery | Asynchronous event queues, background threads, OS sockets | Guarantees deterministic, reproducible test execution without race conditions, sleeps, or flaky timing | `vehicle_net/segment.py::CanSegment.broadcast` lines 23-28 | Given | Kept |
| D11 | Simulation clock (`SimClock`) for all time tracking | Real system time (`time.time()`), mock library patching | Prevents tests from relying on wall-clock time; allows instant time advancement and reproducible staleness testing | `vehicle_net/sim_clock.py::SimClock` | Given | Kept |
| D12 | Exclude trace metadata from frame equality and component logic | Placing command IDs in CAN data payload | Trace dict is out-of-band for test harness correlation only; gateway and ECU decisions must depend strictly on CAN byte fields | `shared/can_frame.py::CanFrame.trace` (`compare=False`), `tests/test_can_frame.py::test_trace_not_compared` | Given | Kept |
| D13 | Origin byte is logged in audit trail but never trusted by ECU | ECU validating origin byte to filter SMS vs Cloud | Attackers on the bus can forge arbitrary payload bytes; the ECU cannot authenticate origin without cryptography | `vehicle_net/door_ecu.py::handle_command`, `tests/test_door_ecu.py::test_origin_not_used_for_decision` | Given | Kept |
| D14 | Provide `RecordingBus` and `FakeTcu` test doubles in `testing/stubs.py` | Forcing full network instantiation in Member 3 unit tests | Enables decoupled development: Member 3 tests TCU logic without vehicle network; Member 5 tests network without TCU code | `testing/stubs.py`, `tests/test_tcu_integration.py` | Given | Kept |
| D15 | Standardize reason-string vocabulary across all events | Free-form human-readable log strings | Member 6's dashboard and automated assertions require exact string matching for pass/fail classification | `vehicle_net/gateway.py`, `vehicle_net/door_ecu.py` | Given | Kept |
| D16 | Derive DLC property dynamically from data length | Storing `dlc` as an independent integer field in `CanFrame` | Eliminates data length mismatch bugs; `dlc` is always `len(data)` | `shared/can_frame.py::CanFrame.dlc` line 20 | Made during implementation | Kept |
| D17 | Omit `source_segment` from `CanFrame` dataclass | Storing `source_segment: str` on `CanFrame` | Physical CAN frames do not carry segment headers; segment identity is an external property of the receiving port | `shared/can_frame.py::CanFrame` | Made during implementation | Kept |
| D18 | Centralize pytest fixtures in `tests/conftest.py` | Recreating `SimClock`, `ListSink`, and networks inside every test file | Deduplicates boilerplate across test files and ensures uniform test setup | `tests/conftest.py` | Plan | Kept |
| D19 | Strict test-first sequence per step with regression suite execution | Writing code first and tests afterwards | Ensures every test fails for the expected reason and prevents silent regressions across build steps | Git commit history `ef8ef72` through `233bbfe` | Given | Kept |
| D20 | `VehicleNetwork.tcu_send` returns `None` without raising routing exceptions | Raising an exception when the gateway drops a frame | CAN bus transmission is fire-and-forget; delivery outcomes are observed indirectly via bus status frames or event sinks (all delivery remains synchronous and in-memory) | `vehicle_net/network.py::tcu_send`, `tests/test_tcu_integration.py::test_tcu_send_returns_none_on_success` | Plan | Kept |
| D21 | Omit optional diagnostic-speed read rule from routing policy | Adding read-only rule forwarding `0x1F0` from body to diagnostic | Keeps the default-deny policy minimal and strictly confined to necessary command and status flows | `vehicle_net/routing_policy.json` | Plan | Kept |
| D22 | Defer flood stretch goal | Implementing queue arbitration and rate limiting during core build | Focuses implementation on core university requirements; avoids introducing complex priority queue logic until requested | `vehicle_net/gateway.py`, `attacks/rogue_node.py` | Given | Kept |
| D23 | Support `sender=None` in `CanSegment.broadcast` | Requiring all senders to be attached `CanNode` instances | Allows external injection points (`tcu_send`) to broadcast onto a segment without registering as a permanent node | `vehicle_net/segment.py::broadcast` line 26, `tests/test_segment.py::test_broadcast_sender_none_delivers_to_all` | Made during implementation | Kept |
| D24 | Unconditional attachment in `CanNode.attach` delegating duplicate check to `CanSegment` | Checking `if self not in segment._nodes` inside `CanNode.attach` | Ensures `CanSegment.attach` is always reached so that duplicate attachment attempts raise `ValueError` as specified | `vehicle_net/node.py::attach` line 14, `tests/test_segment.py::test_no_duplicate_attach` | Made during implementation | Kept |
| D25 | Allow lock commands at any speed | Rejecting lock commands when speed > 0 | Locking while moving is standard automotive safety behaviour (occupant containment, preventing door opening from outside); only unlock presents an egress hazard | `vehicle_net/door_ecu.py::interlock_allows` lines 58-59, `tests/test_door_ecu.py::test_interlock_allows_lock_while_moving` | Plan | Kept |
| D26 | Encode door status frame (`0x2A1`) with 1-byte state payload | Sending 2-byte or multi-byte status structures | 1-byte payload (`0x01`=locked, `0x02`=unlocked) directly mirrors the action byte encoding and minimizes CAN bus payload overhead | `shared/can_frame.py::door_status`, `vehicle_net/door_ecu.py::handle_command` line 86 | Plan | Kept |
| D27 | Cap speed frame value at 255 km/h (`0` to `255`) | Using multi-byte float or signed integer | uint8 representation fits in a single byte (0–255 km/h), covering road vehicle speeds; invalid/negative values raise `ValueError` | `shared/can_frame.py::speed_frame` lines 50-54, `tests/test_can_frame.py::test_speed_frame_too_large_raises` | Plan | Kept |
| D28 | Reject negative time advances in `SimClock.advance` | Allowing negative advances or silently clamping to 0 | Physical simulation time is monotonic; moving backwards invalidates staleness timers and is rejected with `ValueError` | `vehicle_net/sim_clock.py::advance` line 17, `tests/test_can_frame.py::test_clock_negative_advance_raises` | Plan | Kept |
| D29 | Validate `action` and `origin` in `door_command` builder | Allowing arbitrary integer arguments in builder | Fails fast at the caller if invalid commands are constructed before reaching CAN bus transmission | `shared/can_frame.py::door_command` lines 32-35, `tests/test_can_frame.py::test_door_command_invalid_action` | Plan | Kept |
| D30 | Place Member 3 integration tests in both `tests/test_injection.py` and `tests/test_tcu_integration.py` | Single test file for all cross-member checks | Step 11 required `test_member3_integration_one_command_one_execution` in `test_injection.py`; dedicated double contract tests were placed in `test_tcu_integration.py` for isolation | `tests/test_injection.py`, `tests/test_tcu_integration.py` | Plan | Kept |
| D31 | Parse functions return immutable tuples / namedtuples | Modifying `CanFrame` objects in place during parsing | Decouples parsing logic from frame data; maintains frame immutability and facilitates unit testing | `shared/can_frame.py::parse_door_command`, `parse_speed` | Plan | Kept |
| D32 | Transmit initial speed broadcast immediately on first `SpeedSender.tick` | Waiting for first interval to elapse before first broadcast | Ensures initial vehicle speed telemetry is present on the bus immediately upon network initialization | `vehicle_net/speed_sender.py::tick` lines 24-25, `tests/test_speed_sender.py::test_tick_broadcasts_first_time` | Plan | Kept |
| D33 | Maintain internal `_audit_log` list in `DoorLockECU` alongside `EventSink` | Exclusively relying on external sink object | Allows inspecting ECU history directly (`ecu.audit_log()`) even when running isolated ECU tests without a configured external sink | `vehicle_net/door_ecu.py::DoorLockECU.audit_log`, `tests/test_door_ecu.py::test_audit_log_has_entry` | Plan | Kept |
| D34 | Encapsulate routing decisions in `Decision` dataclass | Returning raw tuples `(bool, str, str)` from `RoutingPolicy.decide` | Provides self-documenting attribute names (`decision.allowed`, `decision.target_segment`, `decision.reason`) throughout gateway logic | `vehicle_net/gateway.py::Decision`, `vehicle_net/gateway.py::RoutingPolicy.decide` | Plan | Kept |
| D35 | Support `local_ids` in `RoutingPolicy` to silence intra-segment traffic | Outcome `"ignored"` emitting events, hardcoded ID check, or forwarding `0x1F0` | Declarative per-segment list in `routing_policy.json`. Keeps periodic local speed broadcasts silent on the security event sink, tracks counts under `("body", 496, "local")` in stats, and eliminates gateway drop noise without weakening cross-segment default-deny | `vehicle_net/routing_policy.json`, `vehicle_net/gateway.py::CentralGateway.route` lines 116-118 | Approved Code Change | Kept |
| D36 | Derive outcome labels and evidence strings from `Result` events and stats | Hardcoding labels based on scenario name strings | `run_member5_suite.py` dynamically inspects gateway drop stats, gateway rejection events, and ECU interlock/acceptance events to determine whether an outcome is "Gateway DROP", "Interlock reject", "Executed", or "No frame delivered", including the evidence reason string in CSV output. Scenario metadata uses explicit `is_legitimate` boolean flag. CSV exported with `utf-8-sig` encoding for Excel compatibility | `run_member5_suite.py`, `tests/test_suite_runner.py` | Code Correction Pass | Kept |
| D37 | Extend `Scenario.expected` to 3-tuples and enforce label match in suite runner | Relying only on door state and execution count; verifying labels only in isolated tests | Prevents false passes where a defence works for the wrong reason (e.g. gateway leak intercepted by ECU interlock); mismatches fail immediately with explicit `(expected ..., observed ...)` diagnostic output | `testing/scenarios.py::ALL_SCENARIOS`, `run_member5_suite.py::evaluate_result`, `tests/test_suite_runner.py` | Code Correction Pass | Kept |

---

## 5. Deviations and Architectural Adaptations

[Read from code, git log, and plan]

A comprehensive audit of `docs/member5_implementation_plan.md` against the finished codebase identifies that the core build order, frame IDs, reason vocabulary, and acceptance criteria were faithfully executed. However, several necessary architectural adaptations and signature refinements were introduced during implementation:

1. **`CentralGateway` Class Structure Adaptation (D5):**
   - *Plan draft:* Initial plan sketches had `CentralGateway` subclassing `CanNode`.
   - *Reality during build:* A `CanNode` attaches to exactly one `CanSegment`. A central gateway must monitor and route across three distinct segments (`telematics`, `diagnostic`, `body`).
   - *Adaptation:* `CentralGateway` was implemented as a standalone orchestrator owning three separate `GatewayPort(CanNode)` instances, each attached to its respective segment.

2. **Dynamic `CanFrame.dlc` Property (D16):**
   - *Plan draft:* Early specification listed `dlc: int` as an independent dataclass field.
   - *Adaptation:* `dlc` was implemented as a computed property returning `len(self.data)`. This eliminates potential bugs where a stored DLC integer could diverge from the actual payload length.

3. **Removal of `source_segment` from `CanFrame` (D17):**
   - *Plan draft:* Early draft ideas considered tagging `CanFrame` with `source_segment: str`.
   - *Adaptation:* Omitted from `CanFrame`. Real CAN frames have no source segment header. In secured mode, the segment identity is established exclusively by the physical `GatewayPort` that receives the frame.

4. **External Broadcast with `sender=None` (D23):**
   - *Plan draft:* `CanSegment.broadcast` initially assumed the caller was an attached `CanNode`.
   - *Adaptation:* `broadcast` was adjusted to handle `sender=None`, enabling external callers like `VehicleNetwork.tcu_send` to inject frames directly into a segment without instantiating dummy node registrations.

5. **Attachment Duplicate Checking Delegation (D24):**
   - *Plan draft:* `CanNode.attach` had a preliminary guard `if self not in segment._nodes`.
   - *Adaptation:* The check inside `CanNode.attach` was simplified to delegate directly to `segment.attach(self)` so that `CanSegment`'s duplicate validation is always invoked, raising `ValueError` on repeated attachment.

6. **Exact Signature & Function Name Adjustments:**
   - *`VehicleNetwork.build`:* Signature is `build(cls, vehicle_id: str, mode: SecurityMode, clock: SimClock, sink: EventSink, policy_path: str = "vehicle_net/routing_policy.json") -> "VehicleNetwork"`. Note that `vehicle_id` is passed as the first parameter.
   - *`VehicleNetwork.__init__`:* Signature is `__init__(self, vehicle_id: str, mode: SecurityMode, clock: SimClock, sink: EventSink) -> None`.
   - *Scenario runner function name:* Implemented as `run(scenario: Scenario, mode: SecurityMode) -> Result` in `testing/scenarios.py` (the plan text loosely referred to `run_scenario`).
   - *`RogueNode.replay`:* Signature is `replay(self, frame: CanFrame) -> None` in `attacks/rogue_node.py` (directly takes a captured frame object, rather than a segment parameter).

7. **Local Traffic Policy Support (D35):**
   - *Adaptation:* Added optional `"local_ids"` dictionary mapping segment names to lists of arbitration IDs in `routing_policy.json`. When `GatewayPort` receives a frame whose ID is declared local to that segment, `CentralGateway.route` records it under `("body", 496, "local")` in stats and emits zero events, preventing false-positive noise during normal driving.

8. **Dynamic Result-Derived Scenario Outcome Classification (D36):**
   - *Adaptation:* Replaced hardcoded scenario name checks in `run_member5_suite.py` with dynamic classification based on `Result.gateway_stats` and `Result.events`. Outcomes include the evidence reason string (`no_route`, `speed_nonzero`, `accepted`), and CSV output is encoded in UTF-8-SIG with plain hyphens for spreadsheet compatibility.

9. **Enforced Expected Outcome Labels in Suite Runner (D37):**
   - *Adaptation:* Extended `Scenario.expected` to include the intended outcome label (`"Executed"`, `"Gateway DROP"`, `"Interlock reject"`) alongside door state and execution count. `evaluate_result` in `run_member5_suite.py` validates that all three fields match, marking rows as `FAIL` and reporting `(expected <expected_label>, observed <observed_label>)` on any discrepancy.

10. **Stretch Goal Omission (D22):**
   - Step 16 (flood attack simulation and rate limiter) was deferred as optional, per university project scope guidance.

---

## 6. Verification Results

### Real Test Execution Output
[Observed: `python -m pytest tests/ -v | Out-File -FilePath results\pytest_full.txt -Encoding utf8`]

Regeneration command:
```powershell
python -m pytest tests/ -v | Out-File -FilePath results\pytest_full.txt -Encoding utf8
```

Full output: `results/pytest_full.txt`
```
============================= 114 passed in 0.13s =============================
```

### Scenario Runner Output and Exit Code
[Observed: `python run_member5_suite.py; echo $LASTEXITCODE`]
```
======================================================================
MEMBER 5: CAN Network Segmentation & Door Lock ECU Suite
======================================================================
[5.1] CAN injection (parked)   Vulnerable -> Executed (accepted); Door: UNLOCKED; exec count: 1 [(baseline)]
[5.1] CAN injection (parked)   Secured    -> Gateway DROP (no_route); Door: LOCKED; exec count: 0 [PASS]
[5.2] CAN injection (moving)   Vulnerable -> Executed (accepted); Door: UNLOCKED; exec count: 1 [(baseline)]
[5.2] CAN injection (moving)   Secured    -> Gateway DROP (no_route); Door: LOCKED; exec count: 0 [PASS]
[5.3] - (legitimate)           Vulnerable -> Executed (accepted); Door: UNLOCKED; exec count: 1 [-]
[5.3] - (legitimate)           Secured    -> Executed (accepted); Door: UNLOCKED; exec count: 1 [PASS]
[5.4] Interlock test           Vulnerable -> Executed (accepted); Door: UNLOCKED; exec count: 1 [(baseline)]
[5.4] Interlock test           Secured    -> Interlock reject (speed_nonzero); Door: LOCKED; exec count: 0 [PASS]
======================================================================
Results written to results\member5.csv
Overall suite result: ALL PASSED
======================================================================
0
```
Process exit code: `0`

### Generated CSV Results File
[Observed: `Get-Content results\member5.csv -Encoding UTF8`]
```csv
test_id,attack,owner,mode,input,observed_outcome,pass_fail
5.1,CAN injection (parked),M5,Vulnerable,Rogue 0x2A0 on flat bus; speed=0,Executed (accepted); Door: UNLOCKED; exec count: 1,(baseline)
5.1,CAN injection (parked),M5,Secured,Rogue 0x2A0 from diagnostic; speed=0,Gateway DROP (no_route); Door: LOCKED; exec count: 0,PASS
5.2,CAN injection (moving),M5,Vulnerable,Rogue 0x2A0 on flat bus; speed=60,Executed (accepted); Door: UNLOCKED; exec count: 1,(baseline)
5.2,CAN injection (moving),M5,Secured,Rogue 0x2A0 from diagnostic; speed=60,Gateway DROP (no_route); Door: LOCKED; exec count: 0,PASS
5.3,- (legitimate),M5,Vulnerable,TCU tcu_send unlock; speed=0,Executed (accepted); Door: UNLOCKED; exec count: 1,-
5.3,- (legitimate),M5,Secured,TCU tcu_send unlock; speed=0,Executed (accepted); Door: UNLOCKED; exec count: 1,PASS
5.4,Interlock test,M5,Vulnerable,TCU tcu_send unlock; speed=60,Executed (accepted); Door: UNLOCKED; exec count: 1,(baseline)
5.4,Interlock test,M5,Secured,TCU tcu_send unlock; speed=60,Interlock reject (speed_nonzero); Door: LOCKED; exec count: 0,PASS
```

### Scenario 3 Verification Trace Output
[Observed: `results/scenario3_trace.txt`]

Regeneration command:
```bash
python testing/trace_scenario3.py > results\scenario3_trace.txt
```

Raw file output (`results/scenario3_trace.txt`):
```
GATEWAY_STATS: Counter({('body', 496, 'local'): 1, ('body', 673, 'forwarded'): 1, ('telematics', 672, 'forwarded'): 1})
BODY_SEGMENT_HISTORY: [('0x1f0', '00', 'speed_sender'), ('0x2a0', '020001', 'tcu'), ('0x2a1', '02', 'door_ecu')]
EMITTED_EVENTS:
time=0.05, comp=door_ecu, action=door_unlock, outcome=accepted, reason=accepted
time=0.05, comp=gateway, action=route_0x2a1, outcome=accepted, reason=allowed
time=0.05, comp=gateway, action=route_0x2a0, outcome=accepted, reason=allowed
```

### How Outcome Labels Are Derived from Result Data (D36)
[Read from code: `run_member5_suite.py::classify_outcome`]
Rather than matching scenario names, `run_member5_suite.py` dynamically inspects the `Result` object's gateway drop stats, gateway rejection events, and ECU audit events:
1. **`Gateway DROP`**: Triggered when `result.gateway_stats[("diagnostic", 0x2A0, "dropped")] > 0` and an event with `component == "gateway"`, `outcome == "rejected"`, and `reason == "no_route"` is present. Includes reason evidence: `"Gateway DROP (no_route)"`.
2. **`Interlock reject`**: Triggered when an event with `component == "door_ecu"`, `outcome == "rejected"`, and reason in `("speed_nonzero", "speed_stale", "speed_unknown")` is present. Includes reason evidence: `"Interlock reject (<reason>)"`.
3. **`Executed`**: Triggered when an event with `component == "door_ecu"` and `outcome == "accepted"` is present. Includes reason evidence: `"Executed (accepted)"`.
4. **`No frame delivered`**: Default when neither gateway drops nor ECU actions were recorded: `"No frame delivered (none)"`.

This dynamic classification is verified by 4 dedicated unit tests in `tests/test_suite_runner.py`:
- `test_rogue_moving_secured_labelled_gateway_drop`: confirms `rogue_moving` in secured mode is labelled "Gateway DROP" with reason "no_route", not "Interlock reject".
- `test_tcu_moving_secured_labelled_interlock_reject`: confirms `tcu_moving` in secured mode is labelled "Interlock reject" with reason "speed_nonzero".
- `test_wrongly_forwarded_rogue_frame_not_labelled_gateway_drop`: confirms that if a rogue frame is wrongly allowed past the gateway, the label switches away from "Gateway DROP" to "Interlock reject".
- `test_label_changes_when_behaviour_changes`: confirms that distinct testbed behaviours produce distinct derived labels.

### Enforcing Expected Labels in Suite Evaluation (D37)
[Read from code: `testing/scenarios.py::Scenario.expected`, `run_member5_suite.py::evaluate_result`]
To ensure test passes reflect the intended defence mechanism rather than accidental secondary containment, `Scenario.expected` defines a 3-tuple `(door_state, exec_count, expected_label)` for each security mode.
`run_member5_suite.py::evaluate_result` enforces that a scenario row passes only if `door_state`, `execution_count`, and the dynamically classified outcome label all match expected values. On any mismatch, the row status is set to `FAIL`, and the observed outcome string appends `(expected <expected_label>, observed <observed_label>)`.

This logic and failure-mode reporting are verified by 3 mutation and evaluation tests in `tests/test_suite_runner.py`:
- `test_suite_row_fails_when_gateway_wrongly_forwards_rogue_moving`: mutates routing policy to leak 0x2A0 from diagnostic to body; the ECU interlock catches it (state stays locked, count 0), but the suite row marks `FAIL` because the label is `Interlock reject` instead of `Gateway DROP`.
- `test_suite_row_fails_when_interlock_broken_on_tcu_moving`: breaks the interlock on moving TCU unlock; the suite row marks `FAIL` because the label is `Executed` instead of `Interlock reject`.
- `test_normal_runs_produce_all_pass_and_exit_0`: verifies all 8 baseline/secured test runs match expectations, resulting in exit code 0.

### Definition of Done Audit

| Plan Requirement | Verification Evidence | Verdict |
|---|---|---|
| All 4 required scenarios produce expected state & count in both modes | [Observed: `run_member5_suite.py`] Output reports 8/8 expected states; exit code 0 | **Verified** |
| All gateway routing and drop tests pass | [Observed: `tests/test_gateway.py`] 14 tests passed (includes diagnostic rogue speed frame and replayed unlock drops) | **Verified** |
| Policy loader rejects undeclared segments and bad hex | [Observed: `tests/test_routing_policy.py`] 13 tests passed | **Verified** |
| ECU interlock rejects unlock on speed > 0, unknown speed, stale speed | [Observed: `tests/test_door_ecu.py`] 21 tests passed | **Verified** |
| ECU interlock allows lock at any speed | [Observed: `tests/test_door_ecu.py::test_interlock_allows_lock_while_moving`] PASSED | **Verified** |
| Parked TCU unlock works in both modes | [Observed: `tests/test_tcu_integration.py`] PASSED | **Verified** |
| Execution count increments on repeated unlocks | [Observed: `tests/test_door_ecu.py::test_repeated_unlock_increments_count`, `test_ecu_repeated_unlock_vulnerable_count`] PASSED | **Verified** |
| ECU never reads origin byte or trace metadata for decisions | [Observed: `tests/test_door_ecu.py::test_origin_not_used_for_decision`, `test_trace_ignored`] PASSED | **Verified** |
| Gateway never reads trace metadata for routing decisions | [Observed: `tests/test_gateway.py::test_gateway_ignores_trace_metadata`] PASSED | **Verified** |
| No gateway recursion (forwarded frames do not loop) | [Observed: `tests/test_gateway.py::test_no_recursion`] PASSED | **Verified** |
| Suite runner validates outcome labels (D37) | [Observed: `tests/test_suite_runner.py`] 7 tests passed (including mutation and normal runs) | **Verified** |
| `pytest tests/ -v` passes cleanly | [Observed: `results/pytest_full.txt`] 114 passed in 0.13s | **Verified** |
| `run_member5_suite.py` exits 0 | [Observed: exit code 0] | **Verified** |
| `results/member5.csv` generated with 8 rows | [Observed: `Get-Content results\member5.csv -Encoding UTF8`] 8 rows + header | **Verified** |
| Member 3 integration verified | Partly verified (stubs only: `RecordingBus` and `FakeTcu`); real production TCU not wired | **Partly Verified** |
| SecurityMode branching strictly audited | Confined to 3 sites: `door_ecu.py:56` (interlock), `network.py:30` (build wiring), `network.py:63` (segment lookup adapter) | **Verified** |
| Limitations documented honestly | Documented in Section 8 (no MACs, body spoofing, lock DoS, etc.) | **Verified** |
| Time from `SimClock`, delivery synchronous | [Read from code: `sim_clock.py`, `segment.py`] | **Verified** |
| README run instructions added | [Observed: `README.md` lines 1-22 present in repo] | **Verified** |

---

## 7. Interfaces for Other Members

### Vehicle Network Assembly Factory
Located in `vehicle_net/network.py`.
- **Constructor Signature:**
  ```python
  def __init__(self, vehicle_id: str, mode: SecurityMode, clock: SimClock, sink: EventSink) -> None
  ```
- **Factory Method Signature:**
  ```python
  @classmethod
  def build(
      cls,
      vehicle_id: str,
      mode: SecurityMode,
      clock: SimClock,
      sink: EventSink,
      policy_path: str = "vehicle_net/routing_policy.json",
  ) -> "VehicleNetwork":
  ```

### Scenario Execution Interface
Located in `testing/scenarios.py`:
```python
def run(scenario: Scenario, mode: SecurityMode) -> Result
```

### Rogue Node Injection and Replay Interface
Located in `attacks/rogue_node.py`:
```python
class RogueNode(CanNode):
    def __init__(self, name: str = "rogue") -> None
    def on_frame(self, frame: CanFrame) -> None          # sniffs and stores in self.captured
    def inject_unlock(self) -> None                      # sends fresh UNLOCK door command
    def replay(self, frame: CanFrame) -> None            # re-transmits captured frame
```

### Results Export Format (`results/member5.csv`)
The scenario runner outputs CSV data encoded in UTF-8-SIG (UTF-8 with BOM for native Microsoft Excel detection) with the following exact column headers:
```csv
test_id,attack,owner,mode,input,observed_outcome,pass_fail
```

### Member 3 (TCU Gateway Integration)
- **Primary Function Signature:**
  ```python
  VehicleNetwork.tcu_send(self, frame: CanFrame) -> None
  ```
  - Located in `vehicle_net/network.py`.
  - Transmits a frame directly onto the vehicle's telematics CAN segment.
  - Return value is always `None` (synchronous, fire-and-forget in-memory transmission).
- **Frame Builder Signature:**
  ```python
  door_command(action: int, origin: int, trace: dict | None = None) -> CanFrame
  ```
  - Located in `shared/can_frame.py`.
  - `action`: `LOCK` (`0x01`) or `UNLOCK` (`0x02`).
  - `origin`: `ORIGIN_CLOUD` (`0x01`) or `ORIGIN_SMS` (`0x02`).
  - `trace`: optional dictionary for test harness correlation (e.g., `{"command_id": "...", "test_id": "..."}`).
- **Testing Double for Member 3:**
  - `testing/stubs.py::RecordingBus`:
    ```python
    bus = RecordingBus()
    # TCU validates HMAC, timestamp, command ID, then executes:
    bus.tcu_send(frame)
    assert len(bus.sent) == 1
    ```
- **Current Integration Status:**
  - *Partly verified (stubs only):* Member 5 code has been verified against `FakeTcu` and `RecordingBus` test doubles in `tests/test_tcu_integration.py`. The real production TCU component from Member 3 has not yet been integrated or wired into the repository.
- **What Member 3 Must Do:**
  - Member 3 owns the upstream validation (HMAC verification, replay detection, timestamp check).
  - Member 3 must translate approved commands into plain CAN frames via `door_command(...)` and call `net.tcu_send(frame)`.
  - Member 3 must NOT transmit cryptographic tokens, HMAC tags, or command IDs inside the raw CAN frame data bytes.

### Member 6 (Telemetry Integrity & Event Dashboard Integration)
- **Vehicle State Properties:**
  - `net.ecu.state`: `DoorState.LOCKED` or `DoorState.UNLOCKED` (`state.value` is `"locked"` or `"unlocked"`).
  - `net.ecu.execution_count`: `int` counter indicating total executed door commands (increments whenever an accepted command is processed, regardless of whether the door latch state changes).
  - `net.speed_sender.speed_kph`: current vehicle speed in km/h.
  - `net.ecu.audit_log()`: `list[dict]` containing internal ECU audit records.
- **Event Sink Interface:**
  - Member 6 provides an object conforming to the `EventSink` protocol:
    ```python
    class EventSink(Protocol):
        def emit(self, event: SecurityEvent) -> None: ...
    ```
- **Security Event Fields:**
  ```python
  @dataclass(frozen=True)
  class SecurityEvent:
      time: float          # SimClock timestamp
      component: str       # "gateway" | "door_ecu"
      test_id: str         # Trace test ID string
      vehicle_id: str      # Vehicle identifier (e.g. "veh01", "veh02")
      action: str          # "route_0x2a0", "door_unlock", etc.
      outcome: str         # "accepted" | "rejected"
      reason: str          # Standard vocabulary reason
  ```
- **Important Interface Notes for Member 6:**
  1. *Stats Keys vs Event Action Strings:* `gateway.stats()` keys use decimal integer IDs (e.g., `('body', 496, 'local')`, `('telematics', 672, 'forwarded')`, `('diagnostic', 672, 'dropped')`), while emitted `SecurityEvent.action` strings use hexadecimal formatting (e.g., `"route_0x1f0"`, `"route_0x2a0"`). We recommend preserving this distinction: decimal IDs in stats provide natural tuple keys for Python data structures, whereas hex strings in events match automotive protocol logging standards.
  2. *Forwarded Frame Senders on Body Segment:* When the central gateway forwards an approved frame (such as `0x2A0` from telematics), `CanSegment.broadcast(frame, sender=target_port)` stamps the target port as the segment broadcast sender to prevent recursion, but the underlying `frame.sender` remains stamped with the originating sender (e.g., `'tcu'`). This preserves origin provenance for Member 6 without needing custom envelope wrappers.

---

## 8. Limitations and Security Boundaries

[Read from code and architecture design]

1. **No Per-Frame Authentication:** Classical CAN frames do not carry message authentication codes (MACs). Individual CAN frames are not cryptographically signed.
2. **Compromised TCU Out of Scope:** Network segmentation filters frames by arbitration ID and source segment. If an attacker gains full code execution on the TCU node itself, the gateway will legitimately forward forged `0x2A0` door commands from the telematics segment into the body segment. Protection against compromised telematics relies entirely on Member 3's upstream verification before frames are built.
3. **Direct Physical Body Bus Access:** A rogue node connected directly to the body bus (e.g., physically spliced into door wiring) bypasses the central gateway allowlist completely. In that scenario, network segmentation provides no barrier against `0x2A0` injection, though the ECU speed interlock still blocks unlock commands while in motion.
4. **Speed Spoofing from the Body Segment:** Because `SpeedSender` and `DoorLockECU` reside on the same unauthenticated body bus, an attacker with physical access to the body segment can forge `0x1F0` speed frames with `speed = 0`. If received fresh by the ECU, this spoofs the vehicle state into appearing parked, defeating the speed interlock defence and allowing doors to be unlocked while the vehicle is driving.
5. **Lock-While-Moving Operational Nuisance / DoS:** Because `DoorLockECU` intentionally allows `LOCK` commands at any speed (`interlock_allows` returns `True, "lock_always_allowed"`), an attacker on the telematics segment or flat bus can repeatedly inject `0x2A0` `LOCK` frames while the vehicle is moving at high speed. While not a direct life-safety threat (doors locking during transit is standard), continuous injection causes actuator chatter, prevents intentional unlocking, and could impede passenger emergency egress.
6. **Deterministic Simulation Simplifications:** Frame delivery is synchronous, in-memory, and single-threaded. Physical CAN bus arbitration, bit timing, clock drift, electrical collision, and differential voltage signaling are not simulated.
7. **Stretch Goal Omission:** Step 16 (flood attack with bus starvation and gateway rate limiting) was not implemented, as it was designated optional/deferred.

---

## 9. Discrepancies, Untested Behaviours, and Open Questions

### Discrepancies
[Read from code and documents]
1. **`shared/can_frame.py` vs Initial Plan Text:** Early planning documentation referred to `dlc` and `source_segment` as fields of `CanFrame`. In the final implementation, `dlc` is an implicit dynamic property (`len(self.data)`) and `source_segment` is determined exclusively by `GatewayPort`, not stored on the frame.
2. **`CentralGateway` Inheritance:** The initial repository stub defined `class CentralGateway(CanNode)`. During implementation, `CentralGateway` was changed to a standalone class owning multiple `GatewayPort(CanNode)` instances.
3. **Resolution of Gateway Noise (D35):** Previously, internal speed broadcasts on the body segment (`0x1F0`) were dropped by default deny as `no_route`. In Decision D35, `local_ids: {"body": ["0x1F0"]}` was added to `routing_policy.json`. `CentralGateway.route` now classifies local intra-segment frames under `stats[("body", 496, "local")]` without emitting rejection events, silencing false-positive noise while preserving strict default-deny filtering on cross-segment traffic.

### Untested Behaviours
[Read from code inspection]
1. **Passive Sniffing:** Passive eavesdropping by untrusted nodes attached to segmented or flat buses is verified via `RogueNode.captured` in `test_rogue_replay_captured_frame`, but continuous sniffing during high-speed traffic has not been fuzz-tested.
2. **Arbitrary CAN Fuzzing:** The ECU and gateway are tested against malformed lengths and invalid actions, but randomized payload fuzzing has not been implemented.

### Weak Tests
[Read from code inspection]
1. **Member 3 TCU Integration Test Isolation:** `tests/test_injection.py::test_member3_integration_one_command_one_execution` invokes `fake_tcu.send_unlock()`. It validates that the network accepts the command and the ECU executes it once, but does not exercise Member 3's real TCU decryption/HMAC logic.
2. **Event Sink Sequence Assertions in Scenarios:** `testing/scenarios.py::run` verifies final ECU state (`ecu.state`) and actuation count (`ecu.execution_count`), but does not assert on the exact ordering or count of `SecurityEvent` instances delivered to `EventSink`.

### Comprehensive Audit of `SecurityMode` Usages
[Observed: `Select-String -Path vehicle_net\*.py,shared\*.py,attacks\*.py,testing\*.py,run_member5_suite.py,tests\*.py -Pattern 'SecurityMode|_?mode\b'`]
A codebase scan identifies occurrences of `SecurityMode` across exactly 9 files:
1. `vehicle_net/modes.py`: Defines `class SecurityMode(Enum)` with values `VULNERABLE = "vulnerable"` and `SECURED = "secured"`.
2. `vehicle_net/network.py`: Used in `VehicleNetwork.__init__`, `VehicleNetwork.build` (line 30), and `VehicleNetwork.segment` (line 63).
3. `vehicle_net/door_ecu.py`: Used in `DoorLockECU.__init__` (storing `self._mode`) and `DoorLockECU.interlock_allows` (line 56, evaluating `if self._mode == SecurityMode.VULNERABLE:`).
4. `testing/scenarios.py`: Used in scenario definitions (`expected` mapping), `Result.mode`, and `run(scenario, mode)`.
5. `run_member5_suite.py`: Used in the main test loop `for mode in (SecurityMode.VULNERABLE, SecurityMode.SECURED):`.
6. `tests/conftest.py`: Fixtures `vulnerable_net` and `secured_net`.
7. `tests/test_door_ecu.py`: ECU unit tests specifying mode.
8. `tests/test_injection.py`: Parametrized scenario test mark and standalone flat bus tests.
9. `tests/test_tcu_integration.py`: Integration tests specifying mode when constructing networks.

> [!IMPORTANT]
> **Audit of Conditional Branch Sites:**
> There are three conditional branch sites on `SecurityMode` in the production codebase:
> 1. `vehicle_net/door_ecu.py:56` (`if self._mode == SecurityMode.VULNERABLE:`): Actuator-side safety interlock bypass.
> 2. `vehicle_net/network.py:30` (`if mode == SecurityMode.VULNERABLE:`): Factory construction wiring (flat bus vs 3 segments + gateway).
> 3. `vehicle_net/network.py:63` (`if self.mode == SecurityMode.VULNERABLE: return self.segments["flat"]`): Segment lookup adapter returning `self.segments["flat"]`.

### Proposed Changes (Not Applied)
1. Expand `testing/scenarios.py` to assert on `SecurityEvent` counts and reason strings in addition to ECU state and execution count.
2. Replace `testing/stubs.py::FakeTcu` with Member 3's real production TCU class once delivered.

### Open Questions for Team Discussion
1. **Speed Arbitration ID:** `0x1F0` is implemented and verified. Does Member 6 confirm `0x1F0` for vehicle telemetry aggregation?
2. **Speed Staleness Threshold:** `SPEED_MAX_AGE_S = 1.0s` is implemented. Does the group agree on 1.0s as the staleness cutoff?
3. **Diagnostic Speed Access:** Should a body -> diagnostic forwarding rule for `0x1F0` (read-only vehicle speed for diagnostic dongles) be added to `routing_policy.json` in a future stage?

---

## 10. Assumptions

[Assumed]
1. Python 3.10+ runtime is available on all testbed execution platforms.
2. The speed arbitration ID `0x1F0` and staleness window of 1.0s proposed in the plan remain acceptable to all members.
3. An unlock command arriving at exactly the staleness cutoff (`elapsed == 1.0s`) is considered fresh (implemented using strict `>` for staleness check).
4. Physical body bus splicing is outside the university testbed threat model.

---

## Reviewer Checklist

| Audit Question | Verified? | Evidence / Reason |
|---|---|---|
| Every behaviour claim has a file, test, commit, or command reference | **Yes** | Explicit references provided across all sections (e.g. `vehicle_net/gateway.py::CentralGateway.route`) |
| The test counts in this document match the latest run | **Yes** | Exactly 109 passed, 0 failed, 0 skipped (`results/pytest_full.txt`) |
| The file table matches the repository (`git ls-files`) | **Yes** | All 40 tracked files accounted for |
| Each decision in Section 4 can be found in the code or tests it points to | **Yes** | Explicit file and line/method pointers given for D1 through D36 |
| No claim in the document describes unimplemented behaviour | **Yes** | All features described are implemented; flood stretch goal explicitly marked omitted |
| Nothing in the document contradicts the project plan | **Partly** | The mode switch operates across 3 branch sites (wiring, lookup adapter, and ECU interlock) rather than strictly 2, and `CentralGateway` uses port adapters rather than subclassing `CanNode`. |
| Member 3 integration status stated honestly | **Partly** | Partly verified with test doubles (`FakeTcu`, `RecordingBus`); real production TCU module is not wired. |
| All gateway drops are security events | **Yes** | After D35, local traffic is handled silently under `local_ids`; only actual cross-segment drops emit rejection events. |
| Dynamic outcome classification verified | **Yes** | Tested by 4 unit tests in `tests/test_suite_runner.py` verifying derived labels against observed `Result` data. |
