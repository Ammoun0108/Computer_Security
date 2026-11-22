# Member 6 — Telemetry Integrity & Monitoring (Integration Handoff)

This contribution is based on the `Computer_Security-main` repository snapshot and the Connected Vehicle Cybersecurity Project Plan. It adds the status return path, authenticated vehicle telemetry, and shared monitoring view.

## New files (Member 6 owns these)

- `monitoring/__init__.py` — Python package.
- `monitoring/telemetry_validator.py` — Telemetry signing, HMAC verification, freshness/sequence checks, retained verified state.
- `monitoring/vehicle_bridge.py` — Reads real `VehicleNetwork` ECU/door status, emits authenticated telemetry, and serves as a callable ECU sink for the cloud gateway.
- `monitoring/dashboard.py` — Shared `EventJournal` event sink for accepted/rejected security events.
- `monitoring/static/dashboard.html` — Browser monitoring view.
- `monitoring/results_table.py` — Reads result CSVs *when they exist*; does not fabricate data.
- `monitoring/telemetry_adapter.py` — Local-only forwarding hook used for controlled tamper/replay demos later. It normally forwards unchanged messages and has no access to signing keys.

## Existing file that needs a coordinated merge

- `cloud_api/app.py` — The supplied version adds Member 6 imports, constructs the monitoring/telemetry objects in `create_app`, routes cloud status through `TelemetryValidator.last_verified()`, passes the `VehicleTelemetryBridge` to the command gateway, and adds `/monitor`, `/monitor/events`, `/monitor/status`, `/monitor/results`.

**Please merge these changes into the latest shared `cloud_api/app.py`, rather than blindly replacing teammates' current edits.** This snapshot already contains other members' code from the uploaded ZIP.

No change is required to `vehicle_net/` (Member 5), `tcu-gateway/` (Member 3/4), or `shared/security_events.py`.

## Handoff interfaces

**Member 5 — ECU / CAN**
- `VehicleTelemetryBridge` constructs a `VehicleNetwork` per vehicle and listens for door-status CAN ID `0x2A1` on the `telematics` segment.
- Uses `network.ecu.state.value` and `network.speed_sender.speed_kph`; `battery=85` is intentionally simulated.
- Normal `lock`/`unlock` commands go through Member 5's simulated `network.tcu_send(...)`.

**Member 2 — Cloud API**
- `GET /vehicle/<vid>/status` continues to require authentication and, in secure mode, ownership. It now returns the last *accepted* verified telemetry record; error `503 telemetry_unavailable` if none exists.
- `app.config['TELEMETRY']` is the cloud `TelemetryValidator`; `app.config['VEHICLES']` contains the per-vehicle network instances.
- The monitor endpoints `/monitor/events`, `/monitor/status`, and `/monitor/results` require a bearer token for the `alaina` demo admin. `/monitor` serves the HTML page.

**Members 1 / 3 / 4 — UI, TCU, and SMS**
- Existing driver-app status and command URL shapes are retained.
- The command gateway receives the `VehicleTelemetryBridge` as its callable ECU sink; the project optionally imports `tcu_gateway` when it is available.
- Shared components may send `SecurityEvent` objects using `journal.emit(event)` or dicts using `journal.append(event_dict)`. `journal` is `app.config['EVENTS']`.

## Shared record formats

Telemetry record fields: `vehicle_id`, `sequence`, `timestamp`, `door`, `battery`, `speed_kph`, `tag` (HMAC-SHA256 over canonical payload). Use per-vehicle telemetry keys. The secret is not included in the record.

Shared security event fields: `time`, `component`, `test_id`, `vehicle_id`, `action`, `outcome`, `reason` (no secrets or tokens).

When members have actual tests/results, place compatible CSV files in `results/member1.csv` etc. The aggregator expects columns: `test_id,attack,owner,mode,input,observed_outcome,pass_fail`.

## Deferred / not included in this code-only handoff

- Automated tests (`tests/test_member6_*.py`)
- Demo/test runner (`run_member6_suite.py`)
- Generated evidence (`results/member6.csv`, event JSONL, consolidated CSV)

These are deliberately **not** in this handoff ZIP, since testing and evidence capture will be done later. This does not mean the integration has been reverified against any teammate's newer GitHub changes.
