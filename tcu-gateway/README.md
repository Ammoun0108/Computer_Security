# TCU gateway command replay defense

Member 3 contribution to the Connected Vehicle Cybersecurity Project.
Prepared for Amna Ben Abdelkader. Python 3.11+, standard library only.

This local software testbed validates authenticated cloud/SMS commands,
reserves command IDs persistently, and translates accepted commands to a
simulated CAN envelope. It includes an intentionally vulnerable comparison,
30 automated tests, repeatable evidence, and a research report.

## Run

From this repository directory:

```bash
python -m unittest discover -s tests -v
python -m tcu_gateway.demo
```

On Windows, use `py -3` in place of `python` if needed. No pip installation,
vehicle hardware, internet connection, credentials, or admin access is required.
The demo generates random temporary keys and temporary databases, then writes
results to `evidence/`. It does not print or save keys or captured authentication tags.
The constant bytes in the tests are public test fixtures.

## Observed experiment

| Mode | Original executions | Executions after replay | Replay result |
|---|---:|---:|---|
| Vulnerable | 1 | 2 | forwarded |
| Secured | 1 | 1 | duplicate_command |

Both final door states are unlocked. Execution counters reveal the repeated
side effect that a door-state screenshot would conceal. A separate automated
test submitted 64 identical commands concurrently to two instances sharing
one database: one was forwarded and 63 were rejected.

## Architecture

```mermaid
flowchart TD
  Cloud[Cloud command] --> V[Common gateway validator]
  SMS[SMS adapter] --> V
  V -->|authenticated and fresh| D[SQLite command reservation]
  D -->|new command| C[CAN translation and sink]
  V -->|invalid| R[Rejection event]
  D -->|duplicate or storage failure| R
```

## Repository contents

- `tcu_gateway/protocol.py`: strict schema, canonical bytes, HMAC, bounded JSON parsing.
- `tcu_gateway/gateway.py`: gateway, persistent replay store, execution-count ECU stub.
- `tcu_gateway/demo.py`: controlled capture/replay experiment and evidence export.
- `tests/test_gateway.py`: functional, tampering, race, restart, and failure tests.
- `docs/RESEARCH.md`: source-backed reasoning, threat model, alternatives, limitations.
- `docs/INTEGRATION.md`: shared formats and integration instructions for Members 2, 4, 5, 6.
- `docs/DEMO.md`: presentation script and reproducibility instructions.
- `.github/workflows/tests.yml`: proposed GitHub CI on Python 3.11–3.13.

## Security boundaries

Secure mode is the default and can only be changed by constructing the gateway
in local code. Message fields cannot disable it. HMAC provides authenticity
and integrity, not confidentiality or proof of driver ownership. Member 2 must
authorize the driver before signing. Member 5 must authenticate the downstream
CAN envelope. The included ECU is a stub and does not implement that defense.

The persistent reservation provides at most one forwarding attempt per vehicle
and command ID while the database is preserved. It does not guarantee successful
execution. A crash after reservation or an ambiguous bus failure consumes the ID.
Do not automatically generate a new ID after an ambiguous response. Production
delivery needs durable outbox handling and receiver-side idempotency.

This version has no HTTP server, TLS deployment, physical CAN framing, full SMS
emulator, hardware key storage, full monitoring dashboard, or automotive standards
conformance. These belong to integration or later work. The cryptographic JSON
format is a restricted project protocol, not an RFC 9421 or full RFC 8785 implementation.

## Add to your group GitHub repository

Copy this directory into a proposed `member3-tcu/` directory on a feature branch.
If the group repository already has CI, merge the workflow commands into that
workflow; update the working directory to `member3-tcu`. Keep existing files.
Review the field names in `docs/INTEGRATION.md` with your teammates before merging.
The package has been prepared locally and has not been published to GitHub.

Research and code were developed with AI assistance; review and understand the
implementation before presenting it, and follow the course's attribution rules.
