# Connected Vehicle Cybersecurity Project Plan

## **Project objective**

We will build a software testbed that connects a driver application to a simulated vehicle through a cloud API and a telematics control unit. We will demonstrate attacks, implement a countermeasure for each attack, and repeat the tests to verify that unauthorized actions are blocked while legitimate operations continue to work.

The main demonstration will follow a door unlock request from the phone application through the cloud and TCU to a door lock ECU. The project will also return vehicle status and demonstrate a simulated SMS entry path and CAN message path, as shown in the supplied sketch.

## **Architecture and scope**

Primary command path: Driver application → Cloud API → TCU gateway → Segmented CAN bus with central gateway → Door lock ECU. Status returns through the gateway and cloud to the application.

Alternate entry path: Simulated SMS message → TCU gateway → the same command validation → Segmented CAN bus with central gateway → Door lock ECU. The SMS path must not bypass security checks.

An attacker test harness targets these interfaces. Each component sends structured security events to a shared monitoring view. Cloud services run locally; no real vehicle, cellular subscription, or physical CAN hardware is required.

|**Component**|**Purpose**|
|---|---|
|Phone application|Login, lock/unlock controls, vehicle status, and user feedback.|
|Cloud API|User identity, vehicle ownership checks, command routing, and rate limits.|
|TCU gateway|Validate cloud and SMS commands and translate approved requests into CAN frames sent via `VehicleNetwork.tcu_send`.|
|Segmented CAN bus, central gateway, and door lock ECU|Three bus segments (telematics, diagnostic/infotainment, body) connected by a central gateway with an allowlist routing policy. The door lock ECU sits on the body segment and enforces a speed-based safety interlock.|
|Attacker and monitoring|Repeat controlled attacks and display rejection reasons and vehicle outcomes.|



Use two test accounts and two vehicle records to prove cross-owner access control. The second vehicle may be another instance of the same simulator. Door lock/unlock and status are the required functions; engine control is an optional extension.

## **Assignments for six members**

Names can be added once the group chooses roles. Every member owns implementation, an attack test, a countermeasure, evidence, and a short explanation for the final report.

### **Member 1 — Driver application and sessions**

Build the phone-style interface, login/logout flow, status display, and lock/unlock buttons. Test reuse of an expired or revoked session token. Implement server-side token expiration and logout revocation with Member 2; show that rejected sessions cannot send commands. Deliver the interface, session tests, and screenshots.

### **Member 2 — Cloud API and authorization**

Build login, status, and command endpoints with two users and two vehicle records. Demonstrate an authenticated user changing the vehicle ID to access another owner's vehicle. Implement server-side ownership checks on every status and command endpoint. Add bounded rate limiting and a small API-abuse test. Deliver the API, authorization tests, and response evidence.

### **Member 3 — TCU gateway and command replay**

Build cloud-to-TCU command handling and the translation to a CAN frame. Capture and resubmit a valid command. Implement HMAC authentication, an authenticated command ID and timestamp, and an atomic processed-command check before execution. After all checks pass, the TCU builds a plain CAN frame and calls `VehicleNetwork.tcu_send` (Member 5's interface). The TCU does not place any HMAC or command ID on the CAN bus. Member 3's "executes only once" claim is evidenced by Member 5's ECU execution counter, not the TCU's own log. Deliver gateway code, replay tests, and execution counters.

### **Member 4 — SMS entry path and spoofing**

Build a local SMS emulator that submits message text and sender metadata to the TCU. Demonstrate a forged sender issuing an unlock request when the vulnerable mode trusts the phone number. Implement authenticated structured SMS commands with a command ID and timestamp, using the common gateway validator. Deliver the emulator, forged-message tests, and evidence that both entry paths enforce security.

### **Member 5 — CAN network segmentation and door lock ECU**

Build an in-memory CAN bus split into three segments: telematics (where the TCU sits), diagnostic/infotainment (where a rogue node sits), and body (where the door lock ECU and a speed sender sit). A central gateway connects them with a default-deny routing allowlist keyed on (source segment, arbitration ID). Only listed pairs are forwarded.

A rogue node on the diagnostic segment (standing in for an OBD-II dongle or compromised infotainment unit) injects a forged unlock frame using the real door-command arbitration ID (`0x2A0`).

Two defences:

1. **Gateway routing allowlist** (default deny). Only explicitly listed (source segment, arbitration ID) pairs are forwarded across segments. The routing policy lives in `vehicle_net/routing_policy.json`.
2. **ECU-side safety interlock.** The door lock ECU rejects unlock while vehicle speed is above zero. Unknown or stale speed is treated as moving (fail-safe).

Vulnerable mode uses a single flat bus with every node attached and no interlock. Secured mode uses the three segments, the gateway, and the interlock. The vulnerable/secured choice lives in exactly two places: how `VehicleNetwork.build` wires the network, and whether the ECU checks the interlock.

Four required test cases (same inputs in both modes):

1. Rogue unlock while parked — Vulnerable: door unlocks. Secured: gateway drops it; door stays locked; execution count 0.
2. Rogue unlock while moving — Secured: blocked (gateway drops it; additionally, interlock would reject it).
3. Legitimate TCU unlock while parked — Succeeds in both modes (execution count 1).
4. Legitimate TCU unlock while moving — Secured: the interlock rejects it, demonstrating a defence that works even when the message is authentic.

Stretch goal (optional): a flood of low-ID frames starving the door command, blocked by per-segment rate limiting at the gateway.

**Per-frame authentication is intentionally NOT part of Member 5's core scope.** It is an optional extension (similar in spirit to AUTOSAR SecOC). A compromised TCU sending allowed IDs is outside what segmentation can stop; the TCU path relies on Member 3's upstream validation.

Deliver bus/ECU simulator, injection tests, gateway routing tests, and door-state evidence including execution counts.

### **Member 6 — Telemetry integrity and monitoring**

Build the status return path and shared event dashboard. Modify a door-state or battery-status value in a controlled test adapter. Implement authenticated telemetry with a sequence counter, validate it before updating the cloud view, and reject stale or modified records. Deliver telemetry tests, monitoring, and the consolidated results table.

Members 1 and 2 share session interfaces. Members 3 and 4 share TCU validation. Members 3 and 5 share the TCU-to-CAN boundary (Member 3 validates commands and calls `tcu_send`; Member 5 owns everything after). Members 5 and 6 share vehicle state (door state and speed feed telemetry). All six contribute to integration, testing, and the final presentation.

## **Attack and countermeasure tests**

Each test uses the same input and starting state in vulnerable and secured modes. Record the API response, validation log, and actual ECU state or execution count. A warning in a dashboard alone does not count as preventing an attack.

|**Attack and owner**|**Implemented countermeasure**|**Required secured result**|
|---|---|---|
|Expired or revoked token<br>Member 1|Check expiration and server-side revocation on protected requests.|Token is rejected and no command is forwarded.|
|Unauthorized vehicle access<br>Member 2|Authenticate the user and verify ownership for the requested vehicle.|Cross-owner reads and commands are rejected.|
|Cloud command replay<br>Member 3|Authenticate command fields; reject duplicate IDs and expired timestamps.|A previously accepted command executes only once.|
|SMS sender spoofing<br>Member 4|Authenticate message content; check freshness and command ID.|A forged sender without the key cannot unlock the door.|
|CAN injection from an untrusted segment<br>Member 5|Gateway allowlist controls which IDs cross into the body segment; ECU rejects unlock when speed is above zero.|Diagnostic-segment frames never reach the body bus; no unlock happens while moving; parked TCU unlock still works.|
|Telemetry tampering<br>Member 6|Verify telemetry authentication and sequence before accepting state.|Altered data is rejected and the last verified state is retained.|
|API abuse<br>Member 2 supporting test|Limit requests per authenticated user and constrain invalid request bursts.|Excess requests are rejected under the configured policy.|



## **Important implementation boundaries**

A valid stolen bearer token may still work until it expires or is revoked. Do not claim ordinary authentication prevents all token theft. The required session test uses expired or explicitly revoked tokens; immediate detection of token theft is outside the core scope.

HMAC authenticates message content using a shared secret; it does not encrypt content. Use separate secrets for each vehicle and purpose, keep them out of message payloads and logs, and use a cryptographic library. The test harness simulates interception or alteration at a defined test point.

The CAN demonstration uses software bus segments and a gateway allowlist; it does not authenticate individual frames. A node physically on the body segment, or a compromised TCU sending allowed IDs, is outside what segmentation can stop. The TCU path relies on Member 3's upstream command validation.

## **Shared interfaces and integration plan**

|**Interface**|**Fields to agree before implementation**|
|---|---|
|User API request|Authenticated user token, vehicle ID, action, and request ID. The server derives identity from the token.|
|Cloud or SMS command|Vehicle ID, command ID, action, timestamp, source, and HMAC over the agreed canonical representation.|
|CAN frame and routing policy|Arbitration ID, source segment, data length and data (up to 8 bytes), the gateway forwarding table, and the speed signal's ID and format.|
|Vehicle telemetry|Vehicle ID, sequence, timestamp, door state, optional battery level, and authentication tag.|
|Security event|Time, component, test ID, vehicle ID, action, accepted/rejected outcome, and reason. Exclude tokens and secrets.|



## **Work sequence**

### **Stage 1 — Agree on interfaces**

Choose a common language and repository, define message formats and endpoints, assign names to roles, and create sample valid and invalid messages.

### **Stage 2 — Build normal operation**

Connect the application, cloud, TCU, bus, and ECU. Confirm that lock/unlock and status work. Each member can use mock inputs until neighboring modules are ready.

### **Stage 3 — Demonstrate vulnerable behavior**

Add the controlled attack scripts and capture baseline results. Count command executions because repeated unlock commands may leave the same visible door state.

### **Stage 4 — Implement countermeasures**

Enable each defense and repeat the same attack. Validate authentication before trusting message fields, checking freshness, or updating vehicle state.

### **Stage 5 — Integrate and present**

Run the complete suite, test normal operation again, collect evidence, and prepare the report and demonstration. Agree on deadlines after checking the course schedule.

## **Completion criteria and final deliverables**

The project is complete when the normal command and telemetry paths work, all six core attacks are demonstrated in vulnerable mode, each implemented countermeasure blocks its corresponding attack in secured mode, and legitimate requests still succeed. For Member 5, the secured result specifically requires that diagnostic-segment frames never reach the body bus, that no unlock occurs while moving, and that a parked TCU unlock still works. Describe results as observed test outcomes rather than universal guarantees.

Deliver one runnable repository with setup instructions, an architecture figure, repeatable attack scripts, a before-and-after results table, supporting screenshots/logs, and a report explaining each member's attack, defense, and limitations. Include the API-abuse test if integration time permits.

## **Changes made (relative to original plan)**

1. **Member 5 role redesigned.** Changed from "CAN bus and door lock ECU" with application-level message authentication and a monotonic counter to "CAN network segmentation and door lock ECU" with a segmented bus, central gateway allowlist, and ECU-side speed interlock. The original Member 5 defence (HMAC plus monotonic counter at the ECU) was largely redundant with Member 3's upstream command validation.
2. **Attack table row for Member 5** replaced. Old: "ECU verifies message authentication and a monotonic counter." New: gateway allowlist plus ECU speed interlock.
3. **CAN command envelope interface** replaced with "CAN frame and routing policy" specifying arbitration ID, source segment, data, gateway forwarding table, and speed signal format.
4. **CAN implementation boundary** rewritten. Old text claimed an "application-level authenticated message envelope on a software bus." New text states the CAN demonstration uses software bus segments and a gateway allowlist and does not authenticate individual frames.
5. **Architecture path text** updated: "Simulated CAN bus" → "Segmented CAN bus with central gateway" in both command paths.
6. **Member pairing sentence** expanded to include the Member 3–5 TCU-to-CAN boundary and the Member 5–6 vehicle-state sharing.
7. **Member 3 description** clarified: the TCU builds a plain CAN frame and calls `VehicleNetwork.tcu_send`; no HMAC or command ID goes on the bus; "executes only once" is evidenced by Member 5's ECU execution counter.
8. **TCU component table row** updated to reference `VehicleNetwork.tcu_send`.
9. **CAN bus component table row** expanded to describe three segments, gateway, and interlock.
10. **Completion criteria** updated with Member 5's specific secured-mode requirements.

## **Recommendation for discussion — Member 6 overlap with Member 3**

> [!NOTE]
> This section is a recommendation for the team and Dr. Saed. It does not change any assignment.

Member 6's current defence (HMAC plus sequence counter on telemetry) uses the same mechanism as Member 3's command-path defence (HMAC plus command ID/timestamp). The overlap is acceptable if the team is comfortable with it, since they protect different data flows (commands vs. telemetry). However, if the team or Dr. Saed would prefer more differentiation, two options:

1. **Telemetry freshness and last-verified-state retention as the distinguishing behaviour.** Member 6 could emphasise staleness detection (rejecting telemetry older than a window, handling gaps in sequence numbers, retaining the last verified state when new data fails validation) rather than the HMAC itself, which could be treated as a shared utility. This makes Member 6's unique contribution the state-management and freshness logic, not the signing.
2. **A different integrity mechanism.** Member 6 could use a different approach such as digital signatures (asymmetric) or a hash chain for telemetry, distinguishing the defence technique itself from Member 3's HMAC.

The team should decide before Stage 2.

## **Open items**

- **Common language and repository.** Python is assumed for Member 5's file layout. The team must confirm one common language for the whole project (Stage 1).
- **Deadlines.** The plan says to agree on deadlines after checking the course schedule. No dates have been set.
- **Speed arbitration ID and staleness window.** `0x1F0` and 1 second are proposals; the team should confirm in Stage 1.
- **TCU-to-`tcu_send` wiring.** Members 3 and 5 must agree on exactly how the TCU module calls `VehicleNetwork.tcu_send` (import path, error handling, what `tcu_send` returns).
