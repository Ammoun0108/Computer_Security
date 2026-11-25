import sys
import tempfile
from pathlib import Path

TCU_ROOT = str(Path(__file__).resolve().parent.parent / "tcu-gateway")
if TCU_ROOT not in sys.path:
    sys.path.insert(0, TCU_ROOT)

from tcu_gateway.gateway import Store  # noqa: E402


def test_store_tempdir_cleanup_closes_handle():
    """Store.__init__ must close its SQLite connection so TemporaryDirectory cleanup succeeds on Windows."""
    with tempfile.TemporaryDirectory() as tmp:
        Store(Path(tmp) / "state.sqlite")
