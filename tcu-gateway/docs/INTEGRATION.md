# Integration contract

This is a proposed contract for team agreement, not a claim that neighboring
modules already use these names. All timestamps are integer UTC Unix seconds.

## Input

```json
{
  "version": 1,
  "vehicle_id": "veh01",
  "command_id": "unique_request_id",
  "action": "unlock",
  "timestamp": 1791900000,
  "source": "cloud",
  "key_id": "v1",
  "hmac": "64 lowercase hexadecimal characters"
}
```

The example tag is a placeholder, not a valid command. `action` is `lock` or
`unlock`; `source` is `cloud` or `sms`. Identifiers contain 1–64 ASCII letters,
digits, underscores or hyphens. No extra fields, nulls, floating timestamps,
boolean integers, or duplicate JSON keys are accepted. Wire input is at most
4096 bytes. Generate a new command ID for a new user intent; preserve it on retries.

The authenticated bytes are the literal ASCII prefix `TCU-COMMAND-V1` followed
by a newline and the seven fields excluding `hmac`, serialized as sorted-key
JSON without spaces. Strings are restricted to ASCII and integer values are
restricted to 0 through 2^53−1. Compute the full HMAC-SHA256 lowercase hex tag.
Use `make_command` rather than reproducing signing manually in Python.

## Calling the gateway

```python
import secrets, time
from tcu_gateway import Store, Gateway, SimulatedECU, make_command

key = secrets.token_bytes(32)  # Provision securely; do not commit this value.
ecu_stub = SimulatedECU()
gateway = Gateway(Store('tcu-state.sqlite'),
                  {('veh01', 'cloud', 'v1'): key}, ecu_stub)
message = make_command('veh01', key, int(time.time()))
result = gateway.handle(message, ingress='cloud')
print(result.accepted, result.reason)
```

Use `handle_wire(raw_bytes, ingress='cloud')` at the network parsing boundary.
Set ingress from the server route/adapter, never from the received body. Cloud
and SMS must share the same persistent store. Do not create a new database for
each request. The demo uses disposable databases only to isolate experiments.

## Member responsibilities

| Member | Required handoff |
|---|---|
| 2 Cloud | Check token and vehicle ownership; sign server-side using the correct vehicle/cloud key; preserve command ID on retry. |
| 3 TCU | Verify, reserve ID and counter, translate, invoke sink, emit sanitized events. |
| 4 SMS | Build authenticated structured commands with separate SMS keys; pass trusted `ingress='sms'`; never trust sender number as authentication. |
| 5 Bus and ECU | Accept translated frame; add separate CAN-purpose authentication; validate counters at receiver; define sink success and acknowledgments. |
| 6 Monitoring | Add trusted test ID around events, store outcomes, correlate by command ID; obtain ECU execution evidence separately. |

## Output to Member 5

`vehicle_id`, `command_id`, `action`, `counter`, `can_id`, `data_hex`.
The proposed standard identifier is 0x101; unlock data is `01` and lock data
is `00`. These are project choices, not OEM identifiers. The envelope metadata
does not fit the one-byte data field and is not serialized as one classical
CAN frame. Member 5 should authenticate the semantic envelope with its own key
and agree on the eventual frame layout. The gateway never forwards input HMACs
as CAN tags. Counter gaps are possible after failed delivery; discuss strictly
increasing acceptance, rather than requiring exactly previous plus one.

Concurrent different commands may reach a non-serial sink out of counter order.
Serialize per vehicle or use a durable ordered outbox in the integrated system.
The present concurrency test covers identical replays, not ordered bus delivery.

## Results and events

`Result.accepted=True` means the sink returned normally. It is not proof of
physical actuation. Rejections include `bad_hmac`, `unknown_key`,
`source_mismatch`, `expired`, `future_timestamp`, `duplicate_command`,
`store_unavailable`, and schema/parser reasons. `delivery_uncertain` means
the sink raised after reservation; delivery may or may not have happened.

Events contain time, component, outcome, reason and, for valid-shaped input,
vehicle ID, command ID, action, source. Treat fields from unauthenticated
rejections as untrusted claims. Events exclude keys, tags, tokens and raw payloads.
Add `test_id` in a trusted harness as the demo does. Event-sink failure is currently
suppressed to preserve control-path behavior; production monitoring must expose
logging health and retain audit events durably.
