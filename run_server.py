import argparse
from pathlib import Path

from cloud_api.app import create_app
from config import TestbedConfig


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Start the connected-vehicle lab Flask server")
    p.add_argument("--mode", choices=["vulnerable", "secured"], default="secured")
    p.add_argument("--ttl", type=int, default=900, help="token lifetime in seconds")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5001)
    p.add_argument("--db", type=Path, default=None, help="optional SQLite path (defaults to fresh temp dir)")
    p.add_argument("--rate-limit-max", type=int, default=10)
    return p


def main() -> None:
    a = build_parser().parse_args()
    cfg = TestbedConfig.from_mode(
        a.mode,
        host=a.host,
        port=a.port,
        token_ttl_s=a.ttl,
        rate_limit_max=a.rate_limit_max,
        db_path=a.db,
    )
    app = create_app(config=cfg)
    print(
        f"Running in {a.mode.upper()} mode on http://{cfg.host}:{cfg.port}/ "
        f"(token TTL {cfg.token_ttl_s}s, DB {app.config['DB_PATH']})"
    )
    tmp_dir = app.config.get("_TEMP_DIR")
    try:
        app.run(host=cfg.host, port=cfg.port)
    finally:
        if tmp_dir is not None:
            tmp_dir.cleanup()


if __name__ == "__main__":
    main()
