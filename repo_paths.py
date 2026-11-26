"""Make the repo importable no matter how a script is started.

`tcu_gateway` lives in the hyphenated `tcu-gateway/` folder, which Python cannot
import directly. Before this helper existed, every script and most tests only
worked after `pip install -e .` or with PYTHONPATH set by hand. Importing this
module (the `cloud_api` and `monitoring` packages do it automatically) adds the
repo root and `tcu-gateway/` to sys.path once.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TCU_DIR = ROOT / "tcu-gateway"


def ensure() -> None:
    for p in (str(ROOT), str(TCU_DIR)):
        if p not in sys.path:
            sys.path.append(p)


ensure()
