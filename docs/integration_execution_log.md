# Integration Execution Log

Tracks step-by-step execution on branch `integration`, including plan-vs-code differences discovered before edits and approved branch deviations (`D-INT-1` through `D-INT-9`).

## Plan-vs-Code Differences

*(Recorded during execution whenever actual file lines or symbols differ from `docs/integration_plan.md` before editing.)*

- **Step 2:** `pip install -e .` required `--no-build-isolation` inside `.venv` after pre-installing `setuptools==84.2.1` offline (`results/integration_step2_pip_setuptools.txt`, `results/integration_step2_pip_editable.txt`); `git rm -r --cached -q api/node_modules` untracked the tracked `node_modules` tree.
- **Step 3:** Added `GATEWAY=gw` to `app.config` in `cloud_api/app.py` so `tests/test_tcu_mode_wiring.py` can directly inspect the real `Gateway.secure` setting without probing private internals.
- **Step 4:** Defaulted empty `action` values on rejected `Gateway._result` (`'tcu_command'`) and `SMS._done` (`'sms_command'`) events so all 7 standard `SecurityEvent` fields are non-empty.
- **Step 5:** Retained `tcu-gateway/docs/INTEGRATION.md` aligned on M6 `VehicleTelemetryBridge` `0x2A0` handoff (no CAN MAC), and added `skip_next_speed_broadcast(vehicle_id)` alongside `set_speed(...)` in `monitoring/vehicle_bridge.py` so staleness tests can suppress the current-speed rebroadcast explicitly without sleeping past 1.0s.
- **Step 7a:** Added `rate_limit_max` and `rate_limit_window_s` keyword defaults to `cloud_api/app.py::create_app`, exposed `RATE_LIMITER` in `app.config`, and included `door` and `execution_count` in `POST /vehicle/<vid>/command` responses alongside `POST /vehicle/<vid>/speed` (`invalid_speed` `400` check).
- **Step 8:** Exposed `SMS_ADAPTER`, `SMS_EMULATOR`, `SMS_KEYS`, and `CLOUD_KEYS` in `app.config` so suites/tests can sign live SMS payloads with provisioned ephemeral runtime keys; `/sms/send` returns `200` on accepted, `400` on malformed (`invalid_json`, `invalid_sms_format`), and `403` on auth/replay rejection.
- **Step 9:** Added `__test__ = False` on `TestbedConfig` in `config.py` to avoid `PytestCollectionWarning`; defaulted `db=None` in `create_app` to `TestbedConfig.resolve_db_path()` (fresh `TemporaryDirectory` stored in `app.config["_TEMP_DIR"]`) so live runs never persist stale root `state.sqlite`.

## Approved Branch Deviations (`D-INT-1` – `D-INT-9`)

All `D-INT-1` through `D-INT-9` entries in `docs/integration_plan.md` Section 4 were set to:
`approved on branch by integration lead; teammate review pending` prior to Step 1.

## Step Execution Record

| Step | Commit | Key Verification Notes |
|---|---|---|
| Pre-execution Authorization | `6a73658` | Approved `D-INT-1..9`, added Step 17, initialized `docs/integration_execution_log.md`. |
| Step 1 (`Store.__init__`) | `683a874` | `pytest tests/ -v` (`119 passed, 4 subtests passed in 0.35s`, `PYTHONPATH=".;tcu-gateway"`); `unittest discover -s tcu-gateway/tests -v` (`Ran 45 tests in 0.503s`, `OK`); `tcu_gateway.demo.run` exited 0. |
| Step 2 (`pyproject.toml`, pins, `node_modules`) | `6bceaf8` | Installed `setuptools-84.2.1` and editable package cleanly; `git ls-files api/node_modules` empty; NO `PYTHONPATH`; `pytest tests/ -v` (`121 passed, 4 subtests passed in 0.44s`); `unittest discover -s tcu-gateway/tests -v` (`Ran 45 tests in 0.771s`, `OK`). |
| Step 3 (Delete stub, `Gateway.secure`, `lab_fixtures`) | `7de58fe` | Deleted `cloud_api/gateway_stub.py`, propagated `secure=secure` to `Gateway`, moved credentials to `testing/lab_fixtures.py`; `pytest` (`123 passed, 4 subtests passed in 0.46s`), `unittest` (`Ran 45 tests in 0.648s`, `OK`). |
| Step 4 (7-field events, `_verify_hmac`, `SimClock` helper) | `06902ad` | Added 7-field event emission + `test_id` propagation in `tcu_gateway/gateway.py` & `sms.py`, extracted `_verify_hmac` seam (`D-INT-8`), created `testing/clock_utils.py::epoch_sim_clock`; `pytest` (`127 passed, 4 subtests passed in 0.49s`), `unittest` (`Ran 45 tests in 0.543s`, `OK`). |
| Step 5 (M6 bridge `0x2A0` handoff, rebroadcast, `test_id`) | `ef76d21` | Wired `ORIGIN_SMS`/`ORIGIN_CLOUD`, `set_speed`, `skip_next_speed_broadcast`, `test_id` propagation, and current-speed rebroadcast in `monitoring/vehicle_bridge.py`; updated `tcu-gateway/docs/INTEGRATION.md`; `pytest` (`131 passed, 4 subtests passed in 0.53s`), `unittest` (`Ran 45 tests in 0.508s`, `OK`). |
| Step 6 (Align M5 scenarios & tests to `veh01`/`veh02`) | `2bcdbe7` | Replaced `"V001"` with `"veh01"` across M5 scenarios/tests/docs (`D-INT-5`) and added `test_two_vehicles_veh01_and_veh02_isolated`; `pytest` (`132 passed, 4 subtests passed in 0.59s`), `unittest` (`Ran 45 tests in 0.560s`, `OK`), `run_member5_suite.py` (`ALL PASSED`). |
| Step 7a (Rate limiter, `/vehicles`, `/speed`, deprecate `api/`) | `95bf942` | Created `cloud_api/rate_limiter.py` & `api/DEPRECATED.md`, updated `cloud_api/app.py` (`RateLimiter`, `GET /vehicles`, `POST /vehicle/<vid>/speed`, `door`/`execution_count` command payload), added `tests/test_cloud_authorization.py`; `pytest` (`136 passed, 4 subtests passed in 0.64s`), `unittest` (`Ran 45 tests in 0.656s`, `OK`). |
| Step 7b (Driver App multi-vehicle UI & IDOR override field) | `f62da06` | Updated `cloud_api/static/index.html` to fetch `/vehicles`, populate `#vehicleSelect`, add `#targetVehicle`, and show door/speed/battery; added `tests/test_cloud_ui.py`; `pytest` (`137 passed, 4 subtests passed in 0.66s`), `unittest` (`Ran 45 tests in 0.512s`, `OK`). |
| Step 7c (`CommandTap` replay boundary & `X-Test-Id` HTTP trace) | `411b44e` | Added `CommandTap` + `X-Test-Id` trace propagation in `cloud_api/app.py` (`D-INT-3`, `D-INT-6`) and `tests/test_command_tap_and_trace.py`; `pytest` (`139 passed, 4 subtests passed in 0.69s`), `unittest` (`Ran 45 tests in 0.577s`, `OK`). |
| Step 8 (Live Member 4 SMS integration `POST /sms/send`) | `aa478b3` | Provisioned `sms` keys and wired `SMSAdapter`/`SMSEmulator` to shared `Gateway`/`Store`/`EventJournal` with `POST /sms/send` in `cloud_api/app.py`, added `tests/test_sms_integration.py`; `pytest` (`142 passed, 4 subtests passed in 0.73s`), `unittest` (`Ran 45 tests in 0.610s`, `OK`). |
| Step 9 (Unified `config.py` & `run_server.py`) | `c8f7c50` | Created `config.py` (`TestbedConfig`) & `tests/test_mode_switch.py`, updated `cloud_api/app.py` and `run_server.py` (`--mode`, `--ttl`, `--host`, `--port`, `--db`, `--rate-limit-max`); `pytest` (`144 passed, 4 subtests passed in 0.75s`), `unittest` (`Ran 45 tests in 0.579s`, `OK`). |
| Step 10 (`run_member1_suite.py` & `testing/suite_utils.py`) | `2d6f05e` | Created `testing/suite_utils.py`, `run_member1_suite.py` (`1.1`–`1.5`, `TokenAuth`), and `tests/test_member_suites_schema.py`; `run_member1_suite.py` (`ALL PASSED`), `pytest` (`145 passed, 4 subtests passed in 0.94s`), `unittest` (`Ran 45 tests in 0.591s`, `OK`). |
| Step 11 (`run_member2_suite.py`) | `bd1e52d` | Created `run_member2_suite.py` (`2.1`–`2.6`, `Ownership` & `Rate Limiter`) and added `test_member2_suite_pass_and_layer_mismatch_fails`; `run_member2_suite.py` (`ALL PASSED`), `pytest` (`146 passed, 4 subtests passed in 1.21s`), `unittest` (`Ran 45 tests in 0.535s`, `OK`). |
| Step 12 (`run_member3_suite.py`) | `3a9b7a9` | Created `run_member3_suite.py` (`3.1`–`3.5`, `CommandTap` + real M5 `execution_count`, `TCU Replay Store` & `TCU Validator`) and added `test_member3_suite_pass_and_layer_mismatch_fails`; `run_member3_suite.py` (`ALL PASSED`), `pytest` (`147 passed, 4 subtests passed in 1.48s`), `unittest` (`Ran 45 tests in 0.659s`, `OK`). |
| Step 13 (`run_member4_suite.py`) | `036619f` | Created `run_member4_suite.py` (`4.1`–`4.4`, splitting `SMS Parser` `4.2` vs `TCU Validator` `4.3` vs `TCU Replay Store` `4.4`) and added `test_member4_suite_pass_and_layer_mismatch_fails`; `run_member4_suite.py` (`ALL PASSED`), `pytest` (`148 passed, 4 subtests passed in 1.52s`), `unittest` (`Ran 45 tests in 0.764s`, `OK`). |
| Step 14 (`run_member6_suite.py` & M6 tests) | Pending | Created `tests/test_member6_telemetry.py`, `tests/test_member6_api.py`, `run_member6_suite.py` (`6.1`–`6.4`, `Telemetry Validator`), and `test_member6_suite_pass_and_layer_mismatch_fails`; `run_member6_suite.py` (`ALL PASSED`), `pytest` (`151 passed, 4 subtests passed in 1.72s`), `unittest` (`Ran 45 tests in 0.553s`, `OK`). |
