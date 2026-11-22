# Member 6 — Telemetry Integrity & Security Monitoring

This is **integrated into the supplied `Computer_Security-main` repository**, not
an unrelated starter project. It implements the Member 6 assignment in the
Connected Vehicle Cybersecurity Project Plan and `docs/member_tasks.md`.

## What was added

| Path | Purpose |
| --- | --- |
| `monitoring/telemetry_validator.py` | Per-vehicle HMAC-SHA256 telemetry signing; cloud HMAC, timestamp, monotonic sequence validation; last-verified-state retention |
| `monitoring/telemetry_adapter.py` | Explicit, test-only in-transit modification/replay point (does not have keys) |
| `monitoring/vehicle_bridge.py` | Uses Member 5's `VehicleNetwork` and actual door ECU to produce signed status from CAN door-status ID `0x2A1` |
| `monitoring/dashboard.py` | Shared bounded `EventJournal` compatible with `shared/security_events.py` and event dicts |
| `monitoring/static/dashboard.html` | Browser security dashboard, showing verified vehicle state, events, and available test results |
| `monitoring/results_table.py` | Aggregates **observed**, not hypothetical, member test CSV rows |
| `run_member6_suite.py` | Repeatable 6.1–6.4 vulnerable/secured demonstrations and evidence CSV/JSONL |
| `tests/test_member6_*.py` | Unit, integration, API, and results-aggregation tests |
| `cloud_api/app.py` (modified) | Cloud status reads verified telemetry; commands use the real Member 5 network; adds monitoring routes |

No edits were necessary to Member 5's `vehicle_net/` or Member 3's
`tcu-gateway/` source files.

## System path

```
Driver app
   | GET /vehicle/veh01/status
   v
Flask Cloud API  <--- last VERIFIED telemetry only
   ^
TelemetryValidator (HMAC + strict increasing sequence + timestamp)
   ^
TelemetryTestAdapter (transparent normally; modifies one record only in tests)
   ^
TelemetryPublisher (HMAC with independent vehicle-only telemetry secret)
   ^
Member 5 CAN status frame 0x2A1, routed from body to telematics
   ^
Real DoorLockECU.state inside VehicleNetwork
```

Command requests still go through Member 3's gateway (or the original gateway
stub when the package is not on `PYTHONPATH`) and then through Member 5's
`VehicleNetwork.tcu_send`. The **cloud response is never sourced directly from
unverified telemetry or `ECU.states`**.

`battery=85` is explicitly simulated for the demo, not a real measurement.
`speed_kph` is taken from Member 5's `SpeedSender`. In this simple cloud demo,
all commands are sent while parked (0 km/h); Member 5's standalone tests cover
moving-vehicle interlocks.

## Run on Windows (PowerShell), from the repository root

1. Install Python 3.10+ and project dependencies:

   ```powershell
   py -m pip install -r requirements.txt
   ```

2. Run the full top-level test suite:

   ```powershell
   py -m pytest tests/ -v
   ```

3. Generate repeatable attack evidence and consolidate available rows:

   ```powershell
   py run_member5_suite.py
   py run_member6_suite.py
   py -m monitoring.results_table
   ```

4. Start the secured driver app and dashboard:

   ```powershell
   py run_server.py --mode secured
   ```

   - Driver app: **http://127.0.0.1:5001/**
   - Dashboard: **http://127.0.0.1:5001/monitor**
   - Demo monitor login: **alaina / alaina-pass** (the monitored `alaina` account
     is the lab-only admin; `chris` cannot view global monitoring data).
   - Status API: authenticated `GET /vehicle/veh01/status`.
   - Secured monitor APIs: `/monitor/events`, `/monitor/status`, and
     `/monitor/results` require a Bearer token from the `alaina` account.
   - Click Unlock/Lock in the driver app to observe real Member 5 ECU changes
     and telemetry sequence increments. Refresh the monitor to see new events.

5. Run the deliberately vulnerable classroom baseline:

   ```powershell
   py run_server.py --mode vulnerable
   ```

   **Never expose the vulnerable mode outside a local classroom test.** It
   intentionally accepts modified and replayed telemetry for comparison.

6. To use **Member 3's real TCU gateway** rather than the repository's automatic
   fallback stub, add `tcu-gateway` to Python's import path before running:

   ```powershell
   $env:PYTHONPATH = ".;tcu-gateway"
   py run_server.py --mode secured
   ```

   Test Member 3's package separately with:

   ```powershell
   $env:PYTHONPATH = ".;tcu-gateway"
   py -m pytest tcu-gateway/tests/ -v
   ```

   Close a running server with `Ctrl+C` before switching modes.

## Required Member 6 demonstrations

`py run_member6_suite.py` writes `results/member6.csv` and
`results/member6_events.jsonl` and exits nonzero if a required observation is
wrong. It uses a **fresh simulated ECU, receiver, and telemetry state per mode**.

| Test | Scenario | Vulnerable observation | Secured observation |
| --- | --- | --- | --- |
| 6.1 | Legitimate door unlock, valid new telemetry | Cloud shows UNLOCKED | Cloud shows UNLOCKED |
| 6.2 | Change signed LOCKED record to UNLOCKED in adapter | Cloud incorrectly shows UNLOCKED, ECU remains LOCKED | `bad_hmac`, cloud remains LOCKED, ECU remains LOCKED |
| 6.3 | Replay same previously accepted telemetry record | Record accepted again | `stale_sequence`, record rejected |
| 6.4 | Legitimate ECU unlock after a rejected tamper | Normal status succeeds | Normal status succeeds, sequence advances |

The observations include actual ECU door state, ECU execution count, cloud
state, validator reason, and sequence. **A dashboard warning alone is not used
as proof of attack prevention.**

`py -m monitoring.results_table` reads only compatible `results/member*.csv`
files. This downloaded repository initially has Member 5's runner and Member
6's runner. When Members 1–4 provide CSV evidence with the same seven columns,
the aggregator will include those rows as well. It will not invent missing
results. `results/consolidated.csv` is the output.

## Shared event interface

All components should send `SecurityEvent` objects using the existing dataclass
in `shared/security_events.py`, for example:

```python
from shared.security_events import SecurityEvent
journal = app.config['EVENTS']
journal.emit(SecurityEvent(
    time=1234.0, component='sms_emulator', test_id='4.2',
    vehicle_id='veh01', action='unlock', outcome='rejected',
    reason='bad_hmac'))
```

For code already using `event_sink=some_list.append`, `journal.append` is a
compatible callback. The dashboard displays fields in an allowlist and does
not store tokens, signatures, or secret keys.

## Key design choices and limits

- **Separate telemetry HMAC keys** per vehicle; also separate from Member 3's
  cloud command keys. Only the vehicle publisher and cloud validator know them.
- **HMAC is integrity/authentication, not encryption.** The payload is readable.
- **HMAC checked before sequence/time validation**; no unverified telemetry
  overwrites state. Sequences must strictly increase for each vehicle.
- **Sequences and verified cloud state are in memory**. For a production system,
  persist the counter/high-water mark across restarts and securely provision
  long-lived keys. This testbed regenerates keys at each start.
- **The test adapter is local Python code**, not a publicly accessible attack
  endpoint. An adversary with the signing key is beyond this test's scope.
- **The source ZIP's Member 5 implementation uses CAN segmentation and speed
  interlocks**, whereas the original short PDF described a CAN message MAC
  with monotonic counter. Member 6 does not claim this mismatch has been fixed.
  The HMAC implemented here protects the **separate vehicle-to-cloud telemetry
  envelope**, not classical CAN frames.
- The dashboard's live events come from connected components in the **current
  server process**. The Member 3 SMS emulator must explicitly use the shared
  event sink to contribute live SMS events. Saved runner results appear in the
  separate results table.
- Demo usernames/passwords, in-memory sessions, and HTTP localhost are lab
  fixtures; not production-ready authentication or deployment.

## Testing performed when packaged

- `pytest tests/ --ignore=tests/test_sessions.py --ignore=tests/test_member6_api.py`:
  **134 passing tests**.
- `PYTHONPATH=tcu-gateway:. python -m pytest tcu-gateway/tests/ -q`:
  **45 passing tests, 7 subtests**.
- `python run_member5_suite.py`: **all 8 before/after rows match expectations**.
- `python run_member6_suite.py`: **all 8 before/after rows match expectations**.
- Both `cloud_api` and `monitoring` compile cleanly.
- **Web tests were not executed here**: this isolated packaging environment
  lacks Flask and cannot download it. On your computer, install dependencies
  and run `py -m pytest tests/ -v` to verify the Flask routes and sessions.
