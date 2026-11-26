# Member 7 — Hardening Extensions

These additions close gaps that remained after the six core attack/defence pairs.
Every item runs in **vulnerable** mode (defence off, attack works) and **secured**
mode (defence on), and is measured by `run_member7_suite.py` → `results/member7.csv`.

| ID  | Attack | Gap before | Defence (secured mode) | Stopping layer |
|-----|--------|-----------|------------------------|----------------|
| 7.1 | — legitimate login + unlock | — | all layers on, still works | N/A (Allowed) |
| 7.2 | Password brute force | `/login` had no attempt limit | 5 failures per user in 5 min → 5 min lockout (429); 20 failures per client address → throttle | Login Guard |
| 7.3 | Leaked credential store | passwords stored as plain text | salted PBKDF2-HMAC-SHA256 (120k iterations); leaked value is not a usable password | Password Hashing |
| 7.4 | Compromised ECU on the body bus | gateway cannot filter a node on the door ECU's own segment | SecOC-style MAC on `0x2A0` | SecOC reject |
| 7.5 | Compromised node on the telematics bus | `telematics → body` for `0x2A0` is an *allowed* route, so the gateway forwards a forged unlock | SecOC-style MAC on `0x2A0` | SecOC reject |
| 7.6 | Replay of a sniffed CAN frame | plain frames can be recorded and replayed | freshness counter inside the MAC | SecOC reject (`can_auth_replay`) |
| 7.7 | Diagnostic bus flood | dropped frames were never reported as an attack | passive CAN IDS on every segment | CAN IDS (detected) |
| 7.8 | Stolen command key | keys never changed, so a leaked key worked forever | key rotation (`POST /admin/rotate-keys`), retired key rejected after grace period | TCU Validator (`unknown_key`) |

## CAN message authentication (`vehicle_net/secoc.py`)

The door command keeps its 3-byte payload and gains 5 bytes, filling the 8-byte classical CAN frame:

```
[action][target][origin][freshness (low byte of counter)][MAC 4 bytes]
MAC = HMAC-SHA256(key, "SECOC-DOOR-V1" || CAN ID || payload || full 64-bit counter)[:4]
```

The ECU rebuilds the full counter from the low byte, accepts it only if it is newer than the last
accepted counter and within a 64-message window, then checks the MAC. Enabled when
`TestbedConfig.can_auth` is true (default) in secured mode; the TCU path (`VehicleNetwork.tcu_send`)
signs automatically.

## CAN IDS (`vehicle_net/can_ids.py`)

One receive-only sensor per segment. Rules: `unexpected_id` (ID not allowed on that segment by the
routing policy), `rate_anomaly` (per-ID frame budget per second), `unauthenticated_cmd` (door command
without SecOC while CAN auth is on), `unlock_while_moving` (unlock seen while last speed > 0).
Alerts go to the shared event journal with `component="can_ids"`, `outcome="alert"`, so they appear
on `/monitor`. The IDS detects; it never blocks.

## Other changes

* Security headers in secured mode (`nosniff`, `X-Frame-Options: DENY`, `no-referrer`, `no-store` on API
  responses, HSTS when served over HTTPS).
* `run_server.py --tls-adhoc` or `--tls-cert/--tls-key` for HTTPS (TLS 1.2+).
* Tests and scripts run without `pip install` or `PYTHONPATH` (`repo_paths.py`).

## Limitations (residual risk)

* Lab passwords are dictionary words; hashing slows offline cracking but does not prevent it.
* Lockout can be abused to lock a real user out (denial of service); the per-account limit is a trade-off.
* A 32-bit truncated MAC can be guessed with probability 2⁻³² per frame; the IDS rate rule makes
  online guessing noisy.
* The SecOC key is symmetric and shared by the TCU and door ECU; a fully compromised TCU can still sign.
  Speed frames (`0x1F0`) are not authenticated, so a body-bus attacker could spoof "parked".
* Within the key-rotation grace period the old key is still accepted.
* Keys and sessions live in memory and reset when the server restarts.
