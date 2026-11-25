# Integration Execution Log

Tracks step-by-step execution on branch `integration`, including plan-vs-code differences discovered before edits and approved branch deviations (`D-INT-1` through `D-INT-9`).

## Plan-vs-Code Differences

*(Recorded during execution whenever actual file lines or symbols differ from `docs/integration_plan.md` before editing.)*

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
| Step 4 (7-field events, `_verify_hmac`, `SimClock` helper) | Pending | Added 7-field event emission + `test_id` propagation in `tcu_gateway/gateway.py` & `sms.py`, extracted `_verify_hmac` seam (`D-INT-8`), created `testing/clock_utils.py::epoch_sim_clock`; `pytest` (`127 passed, 4 subtests passed in 0.49s`), `unittest` (`Ran 45 tests in 0.543s`, `OK`). |
