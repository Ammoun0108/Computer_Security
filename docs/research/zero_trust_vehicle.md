# From Owner Intent to Actuator: Vehicle-Anchored Authorization, Cross-Layer Command Provenance, and Tamper-Triggered Bus Guarding

*Research extension to the Connected Vehicle Cybersecurity testbed (Member 8).*
*Status: working draft and prototype. All results come from the simulation in this
repository; nothing has been tested on a real vehicle.*

---

## Abstract

Production connected vehicles apply strong cryptography inside the car (AUTOSAR SecOC on
newer VW, BMW, Mercedes-Benz and Stellantis platforms). The remote-command chain, however,
still treats the manufacturer's backend as the authority on who owns a car. It also gives
the telematics unit (TCU) the keys it needs to command in-vehicle ECUs. Large public
incidents in 2024–2026 exploited exactly these two trust assumptions: admin and dealer
portals that re-assigned ownership, telematics backends that did not bind identities to
vehicles, and CAN injection through a headlight harness. This work proposes and evaluates three
complementary mechanisms on an end-to-end testbed (phone app → cloud API → TCU →
segmented CAN → ECUs):

1. **Vehicle-anchored authorization.** The vehicle keeps its own set of trusted phone
   keys. Commands are signed on the phone and verified by an in-vehicle security module
   that alone holds the actuator SecOC keys. New owners need in-car fingerprint approval,
   plus a cooling-off period that an existing owner can veto.
2. **Cross-layer command provenance.** Every actuator frame on the bus must link, using only
   on-wire bytes, to a registered emission backed by an authenticated upstream intent.
3. **Tamper-triggered bus guarding.** The silence of a heartbeat ECU (an unplugged
   headlight) arms the gateway to destroy safety-critical frames it did not transmit. This
   needs no cryptography on the ECUs, so it can be retrofitted to the legacy fleet.

On 9 attack scenarios modelled on public incidents, the proposed configuration prevented
all 7 that run with every defence on. It detected the other 2, which run in a deliberately
weaker "provenance only" configuration. The industry baseline allowed all 9, undetected. Legitimate use was
unaffected: 0 false alerts over 300 commands, and the owner kept access during a tamper
lockdown. The cost is about 35 classical-CAN frames per remote command (≈9.5 ms at
500 kbit/s; about 5 frames on CAN FD) and under 0.1 ms per ECDSA verification on a
desktop CPU.

## 1. Motivation: where real attacks happened

| Incident (public) | What failed | Layer |
|---|---|---|
| Subaru STARLINK admin portal (reported Nov 2024, Curry & Shah) | Employee portal takeover allowed remote start, stop, lock and unlock of any connected Subaru | Cloud: who-owns-what |
| Dealer platform used by 1,000+ US dealers (2025, Zveare) | Ownership transfer to the attacker's account, then official app used to unlock and start | Cloud: ownership binding |
| Kia web portal (2024, Curry et al.) | Remote commands from a license plate number | Cloud API |
| "Cloud-Native Carjacking", USENIX Security '26 | Backends at three OEMs accepted a valid vehicle identity without binding it to the target object or command | Cloud: authorization scoping |
| Toyota RAV4 headlight CAN injection (2022–23, Tabor & Tindell) | Injector on the headlight harness impersonated the smart-key ECU; lighting ECU DTCs preceded the theft | In-vehicle CAN |
| Cloud-controlled EV charging study (ACM) | None of the EVs analysed protects commands if the cloud is compromised | Architecture |

Observation: **the more cryptography is added inside the car, the more the attacks move
to the components that are trusted to talk to it.** SecOC authenticates *which ECU* sent a
frame, not *whether the owner asked for it*. A hijacked backend or TCU produces perfectly
authenticated frames.

## 2. Threat model

| Adversary | Capability | In scope |
|---|---|---|
| A1 Remote account attacker | Any user account; can call every public API | ✓ |
| A2 Malicious or compromised backend (insider, hijacked admin/dealer portal) | Can change ownership records, issue TCU commands with valid backend MACs, read all cloud data | ✓ |
| A3 Compromised TCU firmware | Can send arbitrary frames on the telematics bus; holds whatever keys the TCU holds | ✓ |
| A4 Physical thief | Can unplug modules, splice into any wiring harness, sit in the cabin | ✓ |
| A5 Compromised owner phone | Holds a valid owner key | ✗ (out of scope; mitigated only by revocation) |
| A6 Compromised gateway/VSM hardware | Holds the actuator keys | ✗ (trust anchor; assumed HSM-backed) |

Security goal: a safety-critical actuation (unlock, trunk, engine start) happens only if a
key that **the vehicle itself** trusts asked for it. Any break in the chain from intent to
actuation must be visible.

## 3. Design

### 3.1 Vehicle-anchored authorization (Idea 1)
Code: `vehicle_trust/vault.py`, `vsm.py`, `phone.py`, `crypto.py`, `cantp.py`; app: `cloud_api/static/index.html`.

* **Device keys.** Each phone creates a non-extractable ECDSA P-256 key with WebCrypto.
  P-256 is the curve used by CCC Digital Key and is available in every browser.
* **Signed intents.** Each intent is `{vehicle_id, action, device_key_id, counter,
  issued_at}`, signed over a domain-separated canonical encoding. The vehicle enforces a
  strictly increasing per-device counter and an issue time within ±300 s.
* **The cloud is a courier.** It still authenticates sessions and rate-limits, but it
  cannot create a valid intent. The TCU forwards the signed message over CAN-TP (`0x6A0`)
  to the **Vehicle Security Module (VSM)** on the body bus. The zero-trust routing policy
  removes every TCU→actuator route, and the TCU holds no SecOC keys.
* **VSM.** Verifies the signature and checks the signer's role, permitted actions, expiry
  and tamper lockdown. It then emits the actuator frame with SecOC keys only it holds, and
  registers the frame's fingerprint with the provenance monitor.
* **Ownership changes need physical presence.** A `pair_request` (self-signed, which proves
  possession of the key) only shows the phone's fingerprint on the in-car screen. Someone in
  the cabin must approve it, and comparing the fingerprint against the phone defeats
  key substitution by the courier.
  * First owner: active immediately.
  * Every later owner: **cooling-off** (default 72 h), during which existing owners are
    shown the request and can `cancel_pending`, or can `approve_owner` early.
* **Sharing.** An owner signs a `delegate` for another person's public key, with an action
  list and an expiry. Revocation is signed; the last owner cannot be revoked.
* **Tamper-evident history.** Each vault change is appended to a SHA-256 hash chain
  (`verify_log()`).

### 3.2 Cross-layer command provenance (Idea 2)
Code: `vehicle_trust/provenance.py`.

The monitor joins the records of four layers:

* the cloud intent (user, action, owner-signed or not),
* TCU acceptance,
* emission: the component about to transmit registers `SHA-256(CAN-ID ‖ data)[:8]` of the
  exact bytes,
* a passive tap on the actuator bus.

Matching uses only on-wire content, never simulation metadata.

| Alert | Meaning | Catches |
|---|---|---|
| `orphan_actuation` | actuator frame no one registered, or a second copy of one | CAN injection, compromised TCU firmware, frame replay |
| `unbacked_actuation` | registered emission with no cloud intent | insider/backend-forged command |
| `unsigned_intent` | (zero-trust) cloud accepted a command without an owner signature | cloud policy bypass |
| `suppressed_actuation` | authorised and emitted, never reached the bus | DoS, tampered gateway |

The phone app's Activity tab shows each command's chain: cloud → TCU → VSM → CAN → ECU.

### 3.3 Tamper-triggered bus guarding (Idea 3)
Code: `vehicle_trust/tamper.py`, `vehicle_net/segment.py` (guard hook), `vehicle_net/actuators.py` (`LightingECU`).

1. **Precursor.** Heartbeat ECUs are watched. Three missed periods mean `ecu_silent`, and
   that bus is **armed**.
2. **Active guard.** While armed, the gateway (a node on every segment) destroys
   safety-critical actuator frames it did not transmit itself, as a CAN error frame would.
   The gateway knows its own transmissions, so no ECU change and no cryptography is needed.
3. **Sticky lockdown.** The first blocked frame triggers `physical_tamper_suspected` and a
   lockdown that persists after the module is reconnected. Only an owner-signed
   `clear_lockdown` (zero-trust) or the cloud admin (otherwise) can clear it. During
   lockdown, delegated drivers cannot perform safety-critical actions; owners can.

## 4. Evaluation

Run: `python run_member8_suite.py`, which writes `results/member8.csv` and
`results/research_metrics.json`. The suite is also part of `run_all.py`.

* **Baseline** is today's secured architecture: the cloud is authoritative on ownership,
  the TCU holds SecOC keys, and there is no tamper guard or provenance monitor. Rows
  8.7–8.8 use the legacy fleet (no SecOC).
* **Proposed** enables all three ideas. Rows 8.10–8.11 enable only provenance, to isolate
  Idea 2.

| ID | Attack (incident class) | Baseline | Proposed | Stopped by |
|---|---|---|---|---|
| 8.1 | Legitimate owner unlock | works | works | n/a |
| 8.2 | Portal ownership takeover (Subaru/dealer portal) | **unlocked** | blocked | VSM: `unknown_device` |
| 8.3 | Compromised backend command | **unlocked** | blocked | VSM: `missing_owner_intent` |
| 8.4 | Compromised TCU firmware (holds SecOC keys) | **unlocked** | blocked | zero-trust routing: `no_route` |
| 8.5 | Thief enrols phone in cabin (owner cancels) | **unlocked** | blocked | cooling-off + owner veto |
| 8.6 | Shared key over-reach (engine start) | **started** | blocked | delegation scope |
| 8.7 | RAV4 headlight injection, legacy car | **unlocked** | blocked | tamper guard |
| 8.8 | Hacked TCU, legacy car | **unlocked** | blocked | zero-trust routing |
| 8.9 | Owner unlock during lockdown | works | works | n/a |
| 8.10 | Hacked TCU, provenance-only | unlocked, unseen | unlocked, **detected** | `orphan_actuation` |
| 8.11 | Insider command, provenance-only | unlocked, unseen | unlocked, **detected** | `unbacked_actuation` |

Measurements (`results/research_metrics.json`, this machine):

| Metric | Value |
|---|---|
| CAN frames per remote command | 1 (baseline), 35 (proposed: 34 CAN-TP + 1 actuator) |
| Signed intent size | ~231 bytes (JSON) |
| Bus time per command at 500 kbit/s | 0.27 ms → ~9.5 ms |
| Same on CAN FD (64-byte frames) | ~5 frames |
| ECDSA P-256 verify | < 0.1 ms (desktop CPU; an automotive HSM is slower) |
| False alerts over 300 legitimate commands (all monitors on) | 0 |
| Unplug → guard armed | 0.31 s (3 × 100 ms heartbeats) |

Each defence has a mutation test (`tests/test_member8_suite.py`): disabling it turns its
row into a FAIL. The results therefore come from the mechanism, not from how the scenario
was set up.

## 5. Discussion and limitations

* **Trust anchor.** The VSM and gateway are trusted. A compromised VSM defeats Idea 1, so
  in a real vehicle it belongs in the gateway's HSM.
* **Phone compromise and loss.** Out of scope. Recovery after losing every owner phone
  needs an in-cabin path, which a thief also has. The cooling-off period is the
  compromise: it slows the legitimate new owner of a used car too, and this
  usability cost needs a user study.
* **Bus cost.** 35 frames of JSON is wasteful. A CBOR or binary encoding (~110 bytes),
  CAN FD, or a session-key scheme (verify the signature once, then use MACs) would cut it.
  None of these is implemented.
* **Guard availability.** While a bus is armed, legitimate local frames from other ECUs on
  it (e.g. a smart-key ECU) are also destroyed. The owner relies on the app or the
  mechanical key until the module is repaired.
* **Heartbeat coverage.** The precursor only covers ECUs that send heartbeats. An attacker
  who splices in *without* disconnecting anything bypasses Idea 3. SecOC and provenance
  still apply.
* **Simulation fidelity.** The bus is synchronous and ideal (no arbitration, errors or real
  timing). Error-frame destruction is modelled, not electrically emulated. Validation on
  real hardware (CAN transceivers, an HSM-backed gateway) is future work.
* **Novelty.** The positioning below comes from a preliminary search. A systematic
  literature review, with your advisor, is needed before claiming novelty in a thesis.

## 6. Related work (preliminary)

* **CAN authentication:** AUTOSAR SecOC and many academic schemes, surveyed by Lotto &
  Marchiori (IEEE COMST). Adoption is still limited, and they authenticate ECUs, not owner
  intent.
* **End-to-end integrity for EV cloud commands:** "Cloud Controlled EV Charging – A Threat to
  the Power Grid and a Countermeasure" (ACM). The phone signs commands, but the
  cloud still decides which phone keys are valid. This work moves that decision into the
  vehicle, adds physical-presence enrolment with a cooling-off veto, and extends
  verification past the TCU to an in-vehicle module that holds the actuator keys.
* **CCC Digital Key:** owner-anchored phone keys for *local* BLE/NFC/UWB access. This work
  applies the vehicle-anchored model to *remote, cloud-relayed* commands.
* **Telematics authorization failures:** Liu et al., "Cloud-Native Carjacking" (USENIX
  Security '26), and Curry et al. (Kia, Subaru) motivate the threat model.
* **Cross-layer security:** a 2026 survey of 77 telematics-security studies identifies
  security across intra-vehicle, V2X and cloud boundaries as a gap. Existing cloud–vehicle
  "collaborative IDS" work aggregates anomaly signals. It does not check *end-to-end
  command provenance* on wire bytes.
* **Physical CAN injection:** Tindell's analysis of the RAV4 theft. Error-frame counter-attacks
  and voltage/clock fingerprinting exist; triggering an active guard from a *physical
  precursor* (heartbeat loss) is the angle explored here.

## 7. Reproduce

```bash
pip install -r requirements.txt
python -m pytest tests/ -q                  # 238 tests
python run_member8_suite.py                 # research table + metrics
python attacks/research.py --mode both      # same, as a before/after attack report
python run_server.py --mode secured --zero-trust          # app with phone keys
python run_server.py --mode secured --legacy-can          # legacy fleet + tamper guard
```

In the app: Security → *Pair with car*, then approve on the lab bench's in-car screen. The
bench's *Thief at the car* buttons recreate the headlight attack.

## Sources

* Curry, S. "Hacking Subaru: Tracking and Controlling Cars via the STARLINK Admin Panel" (2025). https://samcurry.net/hacking-subaru
* SecurityWeek, "Flaws in Major Automaker's Dealership Systems Allowed Car Hacking" (2025). https://www.securityweek.com/flaws-in-major-automakers-dealership-systems-allowed-car-hacking-personal-data-theft/
* Dark Reading, "Millions of Kia Vehicles Open to Remote Hacks via License Plate" (2024). https://darkreading.com/endpoint-security/millions-kia-vehicles-remote-hacks-license-plate
* Liu et al., "Cloud-Native Carjacking: Fleet-wide Compromise via Telematics Authorization Failures", USENIX Security '26. https://www.usenix.org/conference/usenixsecurity26/presentation/liu-yangyang
* "Cloud Controlled EV Charging – A Threat to the Power Grid and a Countermeasure". https://doi.org/10.1145/3765611.3815144
* The Register, "How thieves steal cars using network bus" (2023). https://www.theregister.com/2023/04/06/can_injection_attack_car_theft
* Lotto & Marchiori, "A Survey and Comparative Analysis of Security Properties of CAN Authentication Protocols", IEEE COMST. https://arxiv.org/abs/2401.10736
* ADS-Pro, "Security Gateway (SGW) and SecOC Modules Stellantis/FCA". https://ads-pro.it/en/security-gateway-sgw-and-secoc-modules-stellantis-fca-technical-guide-2018-2026/
* "Securing automotive data flow: A survey of telematics security across intra-vehicle, V2X, and cloud layers", Vehicular Communications (2026). https://dmas.lab.mcgill.ca/fung/pub/WFSKY26vehcom.pdf
