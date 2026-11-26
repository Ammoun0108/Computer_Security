import tempfile
from pathlib import Path

from cloud_api.app import create_app


def test_create_app_propagates_secure_to_gateway():
    with tempfile.TemporaryDirectory() as tmp:
        app_vuln = create_app(secure=False, db=str(Path(tmp) / "vuln.sqlite"))
        app_sec = create_app(secure=True, db=str(Path(tmp) / "sec.sqlite"))
        assert app_vuln.config["GATEWAY"].secure is False
        assert app_sec.config["GATEWAY"].secure is True
