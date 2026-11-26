import tempfile
from pathlib import Path

from cloud_api.app import create_app


def test_index_html_served_with_vehicle_selector_hooks():
    with tempfile.TemporaryDirectory() as tmp:
        app = create_app(secure=True, db=str(Path(tmp) / "ui.sqlite"))
        c = app.test_client()
        r = c.get("/")
        assert r.status_code == 200
        html = r.get_data(as_text=True)

        assert "/vehicles" in html
        assert "vehicleSelect" in html
        assert "targetVehicle" in html
        assert "speed" in html and "battery" in html
        assert "const VEHICLE = 'veh01'" not in html
