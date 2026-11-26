import argparse
import ssl
from pathlib import Path

import repo_paths  # noqa: F401  (makes tcu_gateway importable)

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
    r = p.add_argument_group("research defences (secured mode)")
    r.add_argument("--zero-trust", action="store_true",
                   help="vehicle-anchored ownership: phone-signed commands verified in the car")
    r.add_argument("--no-tamper-guard", action="store_true", help="disable the physical-tamper bus guard")
    r.add_argument("--no-provenance", action="store_true", help="disable the cross-layer provenance monitor")
    r.add_argument("--legacy-can", action="store_true",
                   help="no SecOC on the CAN bus (models the existing fleet)")
    tls = p.add_argument_group("HTTPS (protects tokens and passwords on the network)")
    tls.add_argument("--tls-cert", type=Path, help="PEM certificate file")
    tls.add_argument("--tls-key", type=Path, help="PEM private key file")
    tls.add_argument("--tls-adhoc", action="store_true",
                     help="generate a throwaway self-signed certificate (needs the 'cryptography' package)")
    return p


def build_ssl_context(cert: Path | None, key: Path | None, adhoc: bool):
    """Return what Flask's ssl_context expects: None (plain HTTP), 'adhoc', or an SSLContext."""
    if adhoc:
        if cert or key:
            raise SystemExit("use either --tls-adhoc or --tls-cert/--tls-key, not both")
        return "adhoc"
    if bool(cert) != bool(key):
        raise SystemExit("--tls-cert and --tls-key must be given together")
    if not cert:
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert), str(key))
    return ctx


def main() -> None:
    a = build_parser().parse_args()
    cfg = TestbedConfig.from_mode(
        a.mode,
        host=a.host,
        port=a.port,
        token_ttl_s=a.ttl,
        rate_limit_max=a.rate_limit_max,
        db_path=a.db,
        zero_trust=a.zero_trust,
        tamper_guard=not a.no_tamper_guard,
        provenance=not a.no_provenance,
        can_auth=not a.legacy_can,
    )
    app = create_app(config=cfg)
    ssl_context = build_ssl_context(a.tls_cert, a.tls_key, a.tls_adhoc)
    scheme = "https" if ssl_context else "http"
    print(
        f"Running in {a.mode.upper()} mode on {scheme}://{cfg.host}:{cfg.port}/ "
        f"(token TTL {cfg.token_ttl_s}s, DB {app.config['DB_PATH']})"
    )
    if cfg.secure:
        print(f"  zero-trust={cfg.zero_trust} tamper-guard={cfg.tamper_guard} "
              f"provenance={cfg.provenance} CAN-auth={cfg.can_auth}")
    tmp_dir = app.config.get("_TEMP_DIR")
    try:
        app.run(host=cfg.host, port=cfg.port, ssl_context=ssl_context)
    finally:
        if tmp_dir is not None:
            tmp_dir.cleanup()


if __name__ == "__main__":
    main()
