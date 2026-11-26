import importlib
import importlib.metadata
import os
import subprocess
import sys
import tempfile

import pytest


def test_all_packages_importable():
    for pkg in (
        "flask",
        "pytest",
        "shared",
        "vehicle_net",
        "attacks",
        "testing",
        "cloud_api",
        "monitoring",
        "tcu_gateway",
    ):
        mod = importlib.import_module(pkg)
        assert mod is not None


def _testbed_installed() -> bool:
    try:
        importlib.metadata.distribution("connected-vehicle-testbed")
        return True
    except importlib.metadata.PackageNotFoundError:
        return False


@pytest.mark.skipif(
    not _testbed_installed(),
    reason="checks the installed package; run `pip install --no-build-isolation -e .` first",
)
def test_tcu_gateway_imports_from_different_cwd_without_pythonpath():
    env = {k: v for k, v in os.environ.items() if k.upper() != "PYTHONPATH"}
    proc = subprocess.run(
        [sys.executable, "-c", "import tcu_gateway; from tcu_gateway import Gateway, Store, make_command"],
        cwd=tempfile.gettempdir(),
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}"
