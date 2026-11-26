# DEPRECATED: Express Cloud API (`api/`)

Per Integration Decision **D-INT-1**, this Node.js/Express directory (`api/`) is deprecated and is no longer part of the live connected-vehicle runtime.

- **Replacement:** All Cloud API endpoints (`/login`, `/logout`, `/vehicles`, `/vehicle/<vid>/status`, `/vehicle/<vid>/command`, `/vehicle/<vid>/speed`, `/sms/send`), ownership checks, per-user rate limiting (`10 req/60s` on `/vehicle/*`, `/login` excluded), and authorization tests live in [`cloud_api/app.py`](../cloud_api/app.py), [`cloud_api/rate_limiter.py`](../cloud_api/rate_limiter.py), and [`tests/test_cloud_authorization.py`](../tests/test_cloud_authorization.py).
- **Start the unified server:** `.\.venv\Scripts\python.exe run_server.py --mode secured`
