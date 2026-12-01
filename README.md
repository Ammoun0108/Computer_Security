# Connected Vehicle Security Testbed

Simulated connected-vehicle ecosystem demonstrating end-to-end command delivery, authentication, CAN bus segmentation, door ECU interlocks, and signed vehicle telemetry across **Vulnerable** and **Secured** modes.

## Architecture Overview

1. **Driver App & Cloud API (`cloud_api/`):** Multi-vehicle Flask web UI (`cloud_api/static/index.html`) and REST API (`cloud_api/app.py`) with session tokens (`SessionStore`), ownership checks, and per-user `/vehicle/*` rate limiting (`RateLimiter`, 10 req/60s, `/login` excluded). *(Express `api/` is deprecated per `D-INT-1`.)*
2. **SMS & TCU Command Gateway (`tcu-gateway/`):** Shared `tcu_gateway.Gateway` + SQLite `Store` handling HMAC-SHA256 verification, freshness windows (`max_age=30s`), ingress-vs-`source` binding (`cloud` vs `sms`), and replay deduplication (`duplicate_command`).
3. **CAN Network & Door ECU (`vehicle_net/`, `shared/`):** `VehicleTelemetryBridge` translates validated TCU commands into classical CAN `0x2A0` frames on `VehicleNetwork`, enforced by `CentralGateway` routing allowlists (default deny) and `DoorLockECU` speed interlocks (`0x1F0`, 1.0s staleness).
4. **Signed Telemetry & Monitoring (`monitoring/`):** `DoorLockECU` `0x2A1` status frames are signed by `TelemetryPublisher` (`HMAC-SHA256` + monotonic sequence) and verified by `TelemetryValidator` into `EventJournal`, served on `/monitor`.

5. **Hardening extensions (Member 7):** login brute-force lockout and PBKDF2 password hashing (`cloud_api/login_guard.py`), SecOC-style CAN message authentication on `0x2A0` (`vehicle_net/secoc.py`), a passive CAN intrusion detection system (`vehicle_net/can_ids.py`), command-key rotation (`cloud_api/key_rotation.py`, `POST /admin/rotate-keys`), security headers, and optional HTTPS. See [`docs/hardening.md`](docs/hardening.md).

6. **Research extension (Member 8):** vehicle-anchored ownership with phone-signed commands verified in the car, cross-layer command provenance, and tamper-triggered bus guarding, evaluated against today's industry design on attacks modelled on real incidents. See [`docs/research/zero_trust_vehicle.md`](docs/research/zero_trust_vehicle.md).

The driver app (`/`) supports lock/unlock, trunk, horn and lights, remote engine start/stop (parked and locked only, 10-minute auto-off), climate, simulated location, phone keys and key sharing (zero-trust mode), and a per-command activity trail. The *Lab bench* next to the phone simulates physical access (in-car pairing screen, headlight-wiring injection, hacked TCU).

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
- Monitoring Dashboard: `http://127.0.0.1:5001/monitor` *(log in as `owner`)*
- Lab demo credentials live exclusively in [`testing/lab_fixtures.py`](testing/lab_fixtures.py) (`owner`/`owner-pass` owns `veh01`; `chris`/`chris-pass` owns `veh02`).

## Running Tests & Suites

No install step is required to run the tests or scripts: `pytest` and every script find the
`tcu-gateway/` package on their own (see `repo_paths.py`). `pip install --no-build-isolation -e .`
is still supported, and enables one extra test that checks the installed package.

Run the full automated test suites:

```powershell
.\.venv\Scripts\python.exe -m pytest tests/ -v
.\.venv\Scripts\python.exe -m unittest discover -s tcu-gateway/tests -v
```

Run the consolidated before-and-after evaluation across all members plus the research suite:

```powershell
.\.venv\Scripts\python.exe run_all.py
```

Outputs are saved under `results/` (`results/member1.csv` .. `results/member8.csv`, `results/research_metrics.json`, `results/consolidated.csv`, `results/member6_events.jsonl`, `results/pytest_full.txt`). Individual member suites (`run_member1_suite.py` .. `run_member8_suite.py`) can also be executed directly.


## HTTPS (optional)

Without HTTPS, passwords and session tokens cross the network in clear text. To serve over HTTPS:

```powershell
# throwaway self-signed certificate (needs the 'cryptography' package)
.\.venv\Scripts\python.exe run_server.py --mode secured --tls-adhoc

# or your own certificate
openssl req -x509 -newkey rsa:2048 -nodes -keyout lab.key -out lab.crt -days 30 -subj "/CN=localhost"
.\.venv\Scripts\python.exe run_server.py --mode secured --tls-cert lab.crt --tls-key lab.key
```

## Member 7 attack scripts

```powershell
.\.venv\Scripts\python.exe attacks\brute_force.py   # 7.2 password brute force, 7.3 leaked credential store
.\.venv\Scripts\python.exe attacks\can_secoc.py     # 7.4-7.6 compromised CAN nodes + CAN replay, 7.7 bus flood (IDS)
.\.venv\Scripts\python.exe attacks\stolen_key.py    # 7.8 stolen command key after rotation
```

## Research modes

```powershell
.\.venv\Scripts\python.exe run_server.py --mode secured --zero-trust   # phone-signed commands verified by the car
.\.venv\Scripts\python.exe run_server.py --mode secured --legacy-can   # no SecOC (legacy fleet); tamper guard still on
.\.venv\Scripts\python.exe attacks\research.py                          # baseline vs. proposed: 9 incident-based attacks + 2 legitimate-use checks
```

In zero-trust mode: open the Security tab, press *Pair with car*, then approve the fingerprint on the lab bench's in-car screen.

## Run it online (no local install)

The repo includes a Render blueprint (`render.yaml`) and a hosting entry point (`wsgi.py`).

1. Sign in at https://render.com with GitHub and allow it to access this repository.
2. **New** -> **Blueprint** -> choose this repository -> **Apply**.
3. When asked, set `OWNER_PASSWORD` and `CHRIS_PASSWORD` (the link is public, so do not keep the demo passwords).
4. Open the `https://...onrender.com` address Render shows.

Notes: the free plan sleeps after about 15 minutes without visitors, and the first visit after that takes
about a minute. All state is in memory, so pairing, keys and history reset whenever the service restarts or redeploys.
Settings (`ZERO_TRUST`, `LEGACY_CAN`, `TAMPER_GUARD`, `PROVENANCE`, `TESTBED_MODE`) are environment variables
on the service; see `wsgi.py`.
