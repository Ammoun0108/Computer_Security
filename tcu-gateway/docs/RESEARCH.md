# TCU gateway command replay defense

## Purpose and main finding

This report develops Member 3's contribution to the six-member connected vehicle
cybersecurity testbed: authenticated command handling at the telematics control
unit, replay rejection, and translation into a simulated CAN command. The group
plan supplied for this work requires HMAC, authenticated IDs and timestamps,
an atomic processed-command check, and execution evidence. It also requires
Member 4's SMS path to reuse the gateway validator.

The recommended design combines message authentication, bounded freshness,
and persistent command-ID reservation. These controls solve different problems.
Authentication detects unauthorized modifications; freshness limits command age;
reservation rejects repeated accepted commands, including simultaneous copies.
The implementation passes 30 local automated tests. Its capture/replay experiment
shows two executions in vulnerable mode and one execution in secured mode.
These are measured simulator outcomes, not guarantees about a physical vehicle.

## System boundary and trust model

The primary path is driver application → cloud API → TCU → simulated bus → door
lock ECU. Member 2 authenticates the driver and checks vehicle ownership. The
TCU authenticates the cloud-originated command using a vehicle-specific key.
Member 5 owns downstream message authentication. This separation prevents a
valid cloud command from being mistaken for proof that all bus traffic is safe.

Assets are door-control authority, command integrity, command history, gateway
keys, counter continuity, and truthful evidence. Trust boundaries are cloud-to-TCU,
SMS-to-TCU, TCU-to-bus, and bus-to-ECU. The implementation assumes the cloud
signer and TCU key store are trusted and the SQLite database cannot be rolled back
by the attacker. The attacker can retain and resubmit a valid message at the
defined test adapter, change its fields, or send concurrent copies. The attacker
does not know the secret, control the gateway clock, or compromise the ECU.

An attacker who obtains a valid command before its first delivery may win the
race to submit it. Duplicate detection cannot distinguish the legitimate copy
from an identical captured copy. The design limits processing to one attempt;
it does not establish which network participant submitted that attempt. A valid
key compromise is also outside the defense: an attacker holding the key can
generate new IDs and valid commands. These boundaries must appear in the report.

## Research foundations and their use

RFC 2104 defines HMAC as keyed message authentication [1]. We use the library
implementation with SHA-256 and separate command keys. The project does not
implement HMAC itself, and possession of a shared key does not identify a unique
human sender. HMAC is not encryption.

RFC 9421 explains that signatures can remain valid when replayed and identifies
message coverage, nonce reuse detection, and time bounds as relevant safeguards
[2, Sections 7.2.1–7.2.2]. Our command ID plays the nonce role. This is a design
analogy; our JSON envelope does not implement HTTP Message Signatures.

RFC 8785 motivates invariant serialization for cryptographic operations [3].
The implementation uses a smaller ASCII-only schema with sorted-key compact
JSON and safe integers. It does not claim full JSON Canonicalization Scheme
conformance. RFC 8259 describes duplicate-name interoperability problems [4];
the parser rejects repeated property names instead of choosing the last one.

Python recommends `hmac.compare_digest` for verification [5]. The verifier uses
it after validating the fixed tag format. Python's `secrets` module provides
cryptographic randomness [6]; the demo generates a 32-byte key with it, while
unit tests intentionally use public fixture keys.

SQLite documents immediate write transactions [7] and atomic commit behavior
[8]. We use a composite primary key and one write transaction to reserve an ID
and allocate a counter. Database atomicity applies to those writes; it does
not make an external ECU action part of the transaction.

TLS 1.3 provides a protected transport [9]. A later network deployment should
use authenticated TLS as well as the application validator. TLS 1.3 early data
has replay considerations; state-changing unlock requests should avoid 0-RTT.
The current local implementation has no TLS stack or network endpoint.

AUTOSAR SecOC associates authenticators with freshness information [10]. This
supports the team's decision to assign authenticated downstream envelopes to
Member 5, but the present stub is not SecOC and does not satisfy its specification.
NHTSA's 2022 publication establishes a vehicle-cybersecurity best-practice
context [11]. Neither reference is a certification claim for this class project.

## Replay mechanism and why simple defenses fail

The attacker captures an unlock command with its original tag. After the first
execution, the attacker submits identical bytes again. A naive HMAC verifier
recomputes the same valid tag and forwards both copies. No hash collision,
password cracking, or encryption break is necessary. The simulator preserves
the message and invokes the gateway twice to model that condition.

Timestamp-only rejection leaves a replay opportunity during the allowed window.
ID-only checking is insufficient if an attacker can change the ID without
invalidating the tag. A process-local set can lose history on restart. A check
followed by a separate insert can allow two workers to observe an absent ID
and both execute. Checking the ID after execution detects the attack too late.
An ordinary door-state comparison can miss the extra execution because unlocking
an already unlocked door leaves the same state. Execution counts are therefore
the primary effect measure.

The implementation authenticates every semantic field and commits a new ID
before calling the sink. A failed authentication does not reserve an ID, so an
invalid message cannot poison the replay store and block the later valid command.
IDs are scoped by vehicle, but not by source or key version. Thus rotation and
the shared SMS path do not reopen an already reserved vehicle/command pair.

## Protocol design and validation order

The command has eight fields: version, vehicle_id, command_id, action, timestamp,
source, key_id, and hmac. Version 1 permits only lock/unlock actions and cloud/SMS
sources. Identifiers are bounded ASCII tokens. Timestamps are nonnegative integer
Unix seconds within the safe-integer range. The tag is a full 256-bit digest
represented as 64 lowercase hexadecimal characters. The authenticated input is
a domain prefix followed by canonical bytes for the seven non-tag fields.

The wire parser bounds input to 4096 bytes, rejects duplicate JSON keys, parses
UTF-8, and enforces the exact schema. These checks precede HMAC because the
verifier needs a safe, unambiguous representation. They do not authorize the
message. The gateway then selects a trusted registry key by vehicle, source,
and key ID; verifies the tag; compares authenticated source with trusted ingress;
checks age; reserves the ID and counter atomically; translates; and calls the sink.
No received field selects vulnerable mode or a cryptographic algorithm.

The source comparison matters because a body claiming `cloud` is not itself a
cloud transport. The adapter supplies ingress from a trusted route. SMS uses
different keys and the same store. A phone-number string is never treated as
authentication in Member 3's validator.

## Freshness and clock assumptions

Let age equal gateway time minus authenticated timestamp. Accept only when
−5 ≤ age ≤ 30 seconds, with inclusive boundaries. Values below −5 are too far
in the future; values above 30 are expired. The bounds are configurable project
parameters, not values specified by a cited automotive standard. The tests
exercise both endpoints and the immediately rejected values outside them.

The 30-second window suits a quick local unlock demonstration. Real SMS delays
may be longer, so the team should measure latency before adopting it. Increasing
the window makes delayed first deliveries more likely to be accepted; persistent
ID checking still rejects previously accepted commands. Wall-clock rollback
can weaken timestamp freshness. Database history protects recorded IDs, but an
unseen old command may become time-valid again if the clock moves backward.

A deployment needs trusted time synchronization, clock anomaly handling, and
a defined response when time is unavailable. Possible designs include a signed
session epoch, receiver challenges, or monotonic sequence windows. This version
does not implement those mechanisms. Its demo injects a fixed clock to keep
experiments repeatable; normal construction uses the system clock.

## Persistence concurrency and failure semantics

The replay database uses PRIMARY KEY(vehicle, command). `BEGIN IMMEDIATE`
serializes competing writers before insertion. Within the same transaction,
the store inserts the ID, increments the per-vehicle counter, and commits.
Only the caller that reserved the ID receives a counter and can invoke the sink.
The implementation uses a new SQLite connection per operation, permitting two
gateway instances to share the same file without sharing one Python connection.

The important guarantee is at most one forwarding attempt for a preserved
vehicle/command pair. If the process crashes after commit but before sending,
the command can be lost. If the sink acts and then raises because an acknowledgment
was lost, the outcome is uncertain and the ID stays consumed. Deleting the
reservation to permit retry would risk repeating an already executed action.
The tests cover failure before an effect and failure after an effect.

An in-memory replay cache is easier but loses history at restart. The retained
SQLite history survives gateway reconstruction and key rotation. This version
does not prune records, so disk consumption increases with accepted commands.
It fails closed on SQLite errors, but it does not solve resource exhaustion.
Admission limits, retention policy, protected backups, and rollback-resistant
state remain production requirements. Restoring an old snapshot can lose both
ID history and counter continuity.

Concurrent different IDs can reserve increasing counters yet reach a nonserial
sink out of order. The team must serialize downstream dispatch per vehicle or
build an ordered outbox. Identical-command concurrency protection is tested;
general ordered delivery is not claimed.

## Translation and integration decisions

Accepted unlock and lock actions map to simulated CAN identifier 0x101 with
data bytes 01 and 00 respectively. The metadata envelope also carries vehicle
ID, command ID, action and the persistent counter. These are proposed classroom
values. They are unrelated to a particular manufacturer's door-control protocol.
The envelope is an application object and is not one classical CAN data frame.

Member 2 must perform ownership checks before signing, retain the request ID
on transport retries, and keep cloud keys server-side. Member 4 must route
authenticated SMS commands through this same validator. Member 5 should add
CAN-purpose authentication over semantic fields and verify monotonic freshness
at the ECU. Counter gaps can occur after failure; requiring exactly consecutive
values would turn one missing delivery into a synchronization failure.

Member 6 should correlate gateway decisions and ECU execution evidence by command
ID. A forwarded event means the sink returned normally, not that a real actuator
moved. Events for unauthenticated rejections contain attacker-controlled field
claims and should not be treated as trusted vehicle state. Logger failure is
suppressed in this implementation to avoid altering control behavior; monitoring
health and durable event delivery are open integration work.

## Experimental design and observed results

The replay experiment uses a freshly constructed ECU and separate replay store
for each mode, the same signed command, fixed time, and two submissions. Only
the security mode changes. The vulnerable baseline still enforces schema, but
omits HMAC, freshness and reservation checks. It is a controlled local reference
and is never selected by an incoming request.

| Mode | Submission | Decision | ECU executions | Door state |
|---|---|---|---:|---|
| Vulnerable | Original | forwarded | 1 | unlocked |
| Vulnerable | Replay | forwarded | 2 | unlocked |
| Secured | Original | forwarded | 1 | unlocked |
| Secured | Replay | duplicate_command | 1 | unlocked |

Thirty automated tests passed in the development environment. They cover normal
lock/unlock; repeat submission; every authenticated field; invalid tags; unknown
keys and vehicles; expiry and future skew; timestamp types; extra/missing fields;
duplicate JSON keys; invalid or oversized wire input; reordered JSON; shared SMS
validation; source/key separation; shared ID scope; restart and rotation; concurrent
replays; cache poisoning attempts; delivery failures; storage failure; and sanitized
logging. The concurrency test uses 64 identical requests and two gateway instances
sharing one database, producing one accepted forwarding and 63 duplicate rejections.

The observed duplicate forwarding reduction in this replay experiment is from
one extra forwarding to zero. Do not call it a measured percentage reduction
in all cyberattacks. No physical vehicle, broad fuzzing, performance benchmark,
network transport, or full-system integration was evaluated. The prepared GitHub
workflow is not evidence that remote CI has already passed.

## Alternatives and design tradeoffs

| Approach | Strength | Main limitation | Project decision |
|---|---|---|---|
| HMAC alone | Detects modification | Valid captured message remains valid | Insufficient |
| HMAC and timestamp | Limits age | Replay inside window | Add ID history |
| HMAC and RAM ID set | Simple deduplication | Restart loss and race handling | Use durable store |
| Strict sender sequence | Compact state | Reordering and resynchronization complexity | Downstream extension |
| Receiver challenge | Binds freshness to receiver | Additional round trip and challenge state | Future study |
| Persistent ID reservation | Handles repeats and restart | Storage growth and delivery uncertainty | Implemented |
| Outbox and ECU deduplication | Supports safe retry and recovery | Requires end-to-end integration | Recommended extension |

For the class scope, standard-library Python and SQLite keep setup reproducible
and let the group inspect the security logic. A network adapter can later use
HTTPS over TCP or authenticated messaging. TCP ordering and reliable delivery
are transport properties; they do not make a repeated application command new
or authorized. Application replay checks remain necessary across reconnects,
queues and retries.

## Strong next steps and research ideas

First integrate the cloud signer, common SMS validator, authenticated ECU and
monitoring interfaces without changing field semantics. Then add a durable
outbox: reserve the ID and enqueue the translated command in one transaction,
dispatch in order, and let the ECU persist command-ID or counter deduplication.
Test crashes before send, after send, and before acknowledgment; report loss,
duplicate physical effects, and recovery delay separately.

A useful research question is how timestamp windows affect legitimate SMS
acceptance under delayed delivery while persistent ID deduplication preserves
replay rejection. Sweep measured delay distributions and freshness windows,
reporting legitimate rejection and duplicate execution counts. Another is how
restart recovery changes between an in-memory cache, SQLite reservations and
an outbox with receiver deduplication. This can be investigated reproducibly
with fault injection rather than claims of broad novelty.

Additional extensions include per-vehicle ordered dispatch, key rotation with
overlap and retirement, bounded authenticated admission, parser fuzzing, clock
rollback tests, long-duration storage tests, and an interoperability vector
verified independently in another language. If benchmarking is added, report
hardware, Python/SQLite versions, sample size, throughput, latency percentiles,
contention and failures. No timing data is invented in the current report.

## Conclusions for the class report

Member 3 implements a working local gateway, a controlled replay demonstration,
an authenticated command format, durable atomic ID reservation, and meaningful
tests. The demonstrated defense prevents the tested captured command from
producing a second forwarding. A sound final presentation should show both
gateway decisions and ECU execution counts, explain authenticated freshness,
and acknowledge that real delivery recovery and downstream authenticity depend
on integration with Members 2, 4, 5 and 6.

## References

Accessed October 13 2026. Primary sources underpin the cited concepts; parameter
choices and implementation decisions are this project's proposals. No source
text or external implementation was copied into the gateway.

[1] Krawczyk, Bellare and Canetti. RFC 2104 HMAC Keyed Hashing for Message Authentication. February 1997. https://www.rfc-editor.org/rfc/rfc2104.html

[2] Backman, Richer and Sporny. RFC 9421 HTTP Message Signatures. February 2024. Sections 7.2.1, 7.2.2, 7.3 and 8.2. https://www.rfc-editor.org/rfc/rfc9421.html

[3] Rundgren, Jordan and Erdtman. RFC 8785 JSON Canonicalization Scheme. June 2020. https://www.rfc-editor.org/rfc/rfc8785

[4] Bray. RFC 8259 The JavaScript Object Notation Data Interchange Format. December 2017. Section 4. https://www.rfc-editor.org/rfc/rfc8259.html

[5] Python documentation. hmac Keyed Hashing for Message Authentication. https://docs.python.org/3/library/hmac.html

[6] Python documentation. secrets Generate secure random numbers for managing secrets. https://docs.python.org/3/library/secrets.html

[7] SQLite documentation. Transaction. https://www.sqlite.org/lang_transaction.html

[8] SQLite documentation. Atomic Commit In SQLite. https://www.sqlite.org/atomiccommit.html

[9] Rescorla. RFC 8446 The Transport Layer Security Protocol Version 1.3. August 2018. Section 8 on 0-RTT and replay. https://www.rfc-editor.org/rfc/rfc8446.html

[10] AUTOSAR. Specification of Secure Onboard Communication. Classic Platform R21-11. Document 654. Freshness and authentication concepts from the retrieved official specification excerpt. https://www.autosar.org/fileadmin/standards/R21-11/CP/AUTOSAR_SWS_SecureOnboardCommunication.pdf

[11] NHTSA. NHTSA Updates Cybersecurity Best Practices for New Vehicles. September 2022. Official announcement of the 2022 guidance. https://www.nhtsa.gov/es/node/136321
