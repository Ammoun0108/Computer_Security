# Connected Vehicle Cybersecurity Project Plan 

## **Project objective** 

We will build a software testbed that connects a driver application to a simulated vehicle through a cloud API and a telematics control unit. We will demonstrate attacks, implement a countermeasure for each attack, and repeat the tests to verify that unauthorized actions are blocked while legitimate operations continue to work. 

The main demonstration will follow a door unlock request from the phone application through the cloud and TCU to a door lock ECU. The project will also return vehicle status and demonstrate a simulated SMS entry path and CAN message path, as shown in the supplied sketch. 

## **Architecture and scope** 

Primary command path: Driver application → Cloud API → TCU gateway → Simulated CAN bus → Door lock ECU. Status returns through the gateway and cloud to the application. 

Alternate entry path: Simulated SMS message → TCU gateway → the same command validation → simulated CAN bus → door lock ECU. The SMS path must not bypass security checks. 

An attacker test harness targets these interfaces. Each component sends structured security events to a shared monitoring view. Cloud services run locally; no real vehicle, cellular subscription, or physical CAN hardware is required. 

|**Component**|**Purpose**|
|---|---|
|Phone application|Login, lock/unlock controls, vehicle status, and user feedback.|
|Cloud API|User identity, vehicle ownership checks, command routing, and rate limits.|
|TCU gateway|Validate cloud and SMS commands and translate approved requests into simulated<br>CAN messages.|
|CAN bus and ECU|Carry messages and update door state only when the receiving ECU accepts them.|
|Attacker and monitoring|Repeat controlled attacks and display rejection reasons and vehicle outcomes.|



Use two test accounts and two vehicle records to prove cross-owner access control. The second vehicle may be another instance of the same simulator. Door lock/unlock and status are the required functions; engine control is an optional extension. 

## **Assignments for six members** 

Names can be added once the group chooses roles. Every member owns implementation, an attack test, a countermeasure, evidence, and a short explanation for the final report. 

### **Member 1 Driver application and sessions** 

Build the phone-style interface, login/logout flow, status display, and lock/unlock buttons. Test reuse of an expired or revoked session token. Implement server-side token expiration and logout revocation with Member 2; show that rejected sessions cannot send commands. Deliver the interface, session tests, and screenshots. 

### **Member 2 Cloud API and authorization** 

Build login, status, and command endpoints with two users and two vehicle records. Demonstrate an authenticated user changing the vehicle ID to access another owner’s vehicle. Implement server-side ownership checks on every status and command endpoint. Add bounded rate limiting and a small API-abuse test. Deliver the API, authorization tests, and response evidence. 

### **Member 3 TCU gateway and command replay** 

Build cloud-to-TCU command handling and the translation to a simulated CAN message. Capture and resubmit a valid command. Implement HMAC authentication, an authenticated command ID and timestamp, and an atomic processed-command check before execution. Deliver gateway code, replay tests, and execution counters. 

### **Member 4 SMS entry path and spoofing** 

Build a local SMS emulator that submits message text and sender metadata to the TCU. Demonstrate a forged sender issuing an unlock request when the vulnerable mode trusts the phone number. Implement authenticated structured SMS commands with a command ID and timestamp, using the common gateway validator. Deliver the emulator, forged-message tests, and evidence that both entry paths enforce security. 

### **Member 5 CAN bus and door lock ECU** 

Build an in-memory simulated bus and ECU door state machine. Inject a forged unlock message with a valid-looking CAN identifier. Implement application-level message authentication and a monotonic counter verified at the ECU; only accepted messages update door state. Deliver the bus/ECU simulator, injection tests, and door-state evidence. 

### **Member 6 Telemetry integrity and monitoring** 

Build the status return path and shared event dashboard. Modify a door-state or battery-status value in a controlled test adapter. Implement authenticated telemetry with a sequence counter, validate it before updating the cloud view, and reject stale or modified records. Deliver telemetry tests, monitoring, and the consolidated results table. 

Members 1 and 2 share session interfaces; Members 3 and 4 share TCU validation; Members 5 and 6 share vehicle state and telemetry. All six contribute to integration, testing, and the final presentation. 

## **Attack and countermeasure tests** 

Each test uses the same input and starting state in vulnerable and secured modes. Record the API response, validation log, and actual ECU state or execution count. A warning in a dashboard alone does not count as preventing an attack. 

|**Attack and owner**|**Implemented countermeasure**|**Required secured result**|
|---|---|---|
|Expired or revoked<br>token<br>Member 1|Check expiration and server-side<br>revocation on protected requests.|Token is rejected and no command is<br>forwarded.|
|Unauthorized vehicle<br>access<br>Member 2|Authenticate the user and verify<br>ownership for the requested vehicle.|Cross-owner reads and commands are<br>rejected.|
|Cloud command replay<br>Member 3|Authenticate command fields; reject<br>duplicate IDs and expired timestamps.|A previously accepted command<br>executes only once.|
|SMS sender spoofing<br>Member 4|Authenticate message content; check<br>freshness and command ID.|A forged sender without the key<br>cannot unlock the door.|
|CAN command<br>injection<br>Member 5|ECU verifies message authentication and a<br>monotonic counter.|A forged message cannot change door<br>state.|
|Telemetry tampering<br>Member 6|Verify telemetry authentication and<br>sequence before accepting state.|Altered data is rejected and the last<br>verified state is retained.|
|API abuse<br>Member 2 supporting<br>test|Limit requests per authenticated user and<br>constrain invalid request bursts.|Excess requests are rejected under the<br>configured policy.|



## **Important implementation boundaries** 

A valid stolen bearer token may still work until it expires or is revoked. Do not claim ordinary authentication prevents all token theft. The required session test uses expired or explicitly revoked tokens; immediate detection of token theft is outside the core scope. 

HMAC authenticates message content using a shared secret; it does not encrypt content. Use separate secrets for each vehicle and purpose, keep them out of message payloads and logs, and use a cryptographic library. The test harness simulates interception or alteration at a defined test point. 

The CAN demonstration uses an application-level authenticated message envelope on a software bus. It is not a claim that standard CAN provides native authentication or that this payload fits a single classical CAN frame. 

## **Shared interfaces and integration plan** 

|**Interface**|**Fields to agree before implementation**|
|---|---|
|User API request|Authenticated user token, vehicle ID, action, and request ID. The server derives<br>identity from the token.|
|Cloud or SMS command|Vehicle ID, command ID, action, timestamp, source, and HMAC over the agreed<br>canonical representation.|
|CAN command envelope|Vehicle ID, action, monotonic counter, and authentication tag verified by the ECU.|
|Vehicle telemetry|Vehicle ID, sequence, timestamp, door state, optional battery level, and<br>authentication tag.|
|Security event|Time, component, test ID, vehicle ID, action, accepted/rejected outcome, and<br>reason. Exclude tokens and secrets.|



## **Work sequence** 

### **Stage 1 Agree on interfaces** 

Choose a common language and repository, define message formats and endpoints, assign names to roles, and create sample valid and invalid messages. 

### **Stage 2 Build normal operation** 

Connect the application, cloud, TCU, bus, and ECU. Confirm that lock/unlock and status work. Each member can use mock inputs until neighboring modules are ready. 

### **Stage 3 Demonstrate vulnerable behavior** 

Add the controlled attack scripts and capture baseline results. Count command executions because repeated unlock commands may leave the same visible door state. 

### **Stage 4 Implement countermeasures** 

Enable each defense and repeat the same attack. Validate authentication before trusting message fields, checking freshness, or updating vehicle state. 

### **Stage 5 Integrate and present** 

Run the complete suite, test normal operation again, collect evidence, and prepare the report and demonstration. Agree on deadlines after checking the course schedule. 

## **Completion criteria and final deliverables** 

The project is complete when the normal command and telemetry paths work, all six core attacks are demonstrated in vulnerable mode, each implemented countermeasure blocks its corresponding attack in secured mode, and legitimate requests still succeed. Describe results as observed test outcomes rather than universal guarantees. 

Deliver one runnable repository with setup instructions, an architecture figure, repeatable attack scripts, a before-and-after results table, supporting screenshots/logs, and a report explaining each member’s attack, defense, and limitations. Include the API-abuse test if integration time permits. 

