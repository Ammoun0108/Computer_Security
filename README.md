# Connected Vehicle Security Testbed

Simulated connected-vehicle ecosystem demonstrating end-to-end command delivery, authentication, CAN bus segmentation, door ECU interlocks, and signed vehicle telemetry across **Vulnerable** and **Secured** modes.

## Architecture Overview

1. **Driver App & Cloud API (`cloud_api/`):** Multi-vehicle Flask web UI (`cloud_api/static/index.html`) and REST API (`cloud_api/app.py`) with session tokens (`SessionStore`), ownership checks, and per-user `/vehicle/*` rate limiting (`RateLimiter`, 10 req/60s, `/login` excluded). *(Express `api/` is deprecated per `D-INT-1`.)*
2. **SMS & TCU Command Gateway (`tcu-gateway/`):** Shared `tcu_gateway.Gateway` + SQLite `Store` handling HMAC-SHA256 verification, freshness windows (`max_age=30s`), ingress-vs-`source` binding (`cloud` vs `sms`), and replay deduplication (`duplicate_command`).
3. **CAN Network & Door ECU (`vehicle_net/`, `shared/`):** `VehicleTelemetryBridge` translates validated TCU commands into classical CAN `0x2A0` frames on `VehicleNetwork`, enforced by `CentralGateway` routing allowlists (default deny) and `DoorLockECU` speed interlocks (`0x1F0`, 1.0s staleness).
4. **Signed Telemetry & Monitoring (`monitoring/`):** `DoorLockECU` `0x2A1` status frames are signed by `TelemetryPublisher` (`HMAC-SHA256` + monotonic sequence) and verified by `TelemetryValidator` into `EventJournal`, served on `/monitor`.

## Setup

Use Python 3.10+ (validated on Python 3.14.8):

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\pip install --no-build-isolation -e .
```

## Running the Live Server

Start the unified testbed server on `http://127.0.0.1:5001/`:

```powershell
# Secured mode (all 6 defence layers enabled)
.\.venv\Scripts\python.exe run_server.py --mode secured

# Vulnerable mode (all defences disabled; optional short token TTL)
.\.venv\Scripts\python.exe run_server.py --mode vulnerable --ttl 10
```

- Driver Phone UI: `http://127.0.0.1:5001/`
- Monitoring Dashboard: `http://127.0.0.1:5001/monitor` *(log in as `alaina`)*
- Lab demo credentials live exclusively in [`testing/lab_fixtures.py`](testing/lab_fixtures.py) (`alaina`/`alaina-pass` owns `veh01`; `chris`/`chris-pass` owns `veh02`).

## Running Tests & Suites

Run the full automated test suites:

```powershell
.\.venv\Scripts\python.exe -m pytest tests/ -v
.\.venv\Scripts\python.exe -m unittest discover -s tcu-gateway/tests -v
```

Run the consolidated before-and-after evaluation across all six members:

```powershell
.\.venv\Scripts\python.exe run_all.py
```

Outputs are saved under `results/` (`results/member1.csv` .. `results/member6.csv`, `results/consolidated.csv`, `results/member6_events.jsonl`, `results/pytest_full.txt`). Individual member suites (`run_member1_suite.py` .. `run_member6_suite.py`) can also be executed directly.
