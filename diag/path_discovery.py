"""
Module A (python side): discover the route the process takes to Dremio.

Pure standard library. Covers the parts that are easier/more precise from Python:
  - DNS: resolve host to all addresses (a load balancer shows multiple) + reverse DNS
  - TCP connect timing: repeated handshakes to host:port, min/avg/max RTT
  - TLS inspection (when DREMIO_TLS=true): peer cert chain, SAN, cipher, protocol —
    a cert whose SAN does not match the host is a sign an intermediate terminates TLS
  - local egress: which source IP / interface the kernel picks for the Dremio IP

The external-tool path tracing (traceroute/mtr/tracepath) lives in
scripts/path_discovery.sh, which this module does not shell out to.

Run standalone:  python -m diag.path_discovery
"""
from __future__ import annotations

import json
import socket
import ssl
import time

from diag.common import Config, get_logger, load_config, out_dir


def resolve(host: str, port: int, log) -> list[str]:
    """Return all resolved IPs for host:port and log forward + reverse DNS."""
    ips: list[str] = []
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        log.error("DNS resolution FAILED for %s: %s", host, e)
        return ips

    seen = set()
    for family, _type, _proto, _canon, sockaddr in infos:
        ip = sockaddr[0]
        if ip in seen:
            continue
        seen.add(ip)
        ips.append(ip)
        fam = "IPv6" if family == socket.AF_INET6 else "IPv4"
        log.info("resolved %s -> %s (%s)", host, ip, fam)

    if len(ips) > 1:
        log.warning("host resolves to %d addresses -> likely load-balanced; "
                    "the process may hit a different backend each run", len(ips))

    for ip in ips:
        try:
            name, _, _ = socket.gethostbyaddr(ip)
            log.info("reverse DNS %s -> %s", ip, name)
        except OSError:
            log.info("reverse DNS %s -> (none)", ip)
    return ips


def tcp_connect_timing(ip: str, port: int, log, attempts: int = 5) -> dict:
    """Repeatedly open and close a TCP connection; report handshake RTTs."""
    rtts: list[float] = []
    failures = 0
    for i in range(attempts):
        s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET,
                          socket.SOCK_STREAM)
        s.settimeout(10)
        t0 = time.monotonic()
        try:
            s.connect((ip, port))
            dt = (time.monotonic() - t0) * 1000
            rtts.append(dt)
            log.info("TCP connect #%d to %s:%d ok in %.1f ms", i + 1, ip, port, dt)
        except OSError as e:
            failures += 1
            log.error("TCP connect #%d to %s:%d FAILED: %s", i + 1, ip, port, e)
        finally:
            s.close()
        time.sleep(0.3)

    result = {
        "ip": ip, "port": port, "attempts": attempts, "failures": failures,
        "rtt_ms_min": min(rtts) if rtts else None,
        "rtt_ms_avg": sum(rtts) / len(rtts) if rtts else None,
        "rtt_ms_max": max(rtts) if rtts else None,
    }
    if failures:
        log.warning("%d/%d TCP connects failed to %s:%d — intermittent reachability",
                    failures, attempts, ip, port)
    return result


def inspect_tls(cfg: Config, log) -> dict:
    """Open a TLS connection and report the negotiated params and peer cert."""
    ctx = ssl.create_default_context()
    if cfg.tls_insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        log.warning("TLS verification DISABLED (DREMIO_TLS_INSECURE=true) — "
                    "inspection only, do not run the real workload like this")

    info: dict = {}
    try:
        raw = socket.create_connection((cfg.host, cfg.port), timeout=10)
        with ctx.wrap_socket(raw, server_hostname=cfg.host) as ss:
            info["protocol"] = ss.version()
            info["cipher"] = ss.cipher()
            cert = ss.getpeercert()
            if cert:
                info["subject"] = dict(x[0] for x in cert.get("subject", []))
                info["issuer"] = dict(x[0] for x in cert.get("issuer", []))
                info["subjectAltName"] = cert.get("subjectAltName", [])
                info["notAfter"] = cert.get("notAfter")
            log.info("TLS %s / %s", ss.version(), ss.cipher())
            sans = [v for (k, v) in info.get("subjectAltName", []) if k == "DNS"]
            log.info("peer cert subject=%s SAN=%s", info.get("subject"), sans)
            if sans and cfg.host not in sans and not any(
                s.startswith("*.") and cfg.host.endswith(s[1:]) for s in sans
            ):
                log.warning("host %s not in cert SAN %s — an intermediate may be "
                            "terminating TLS (a middlebox tell)", cfg.host, sans)
    except ssl.SSLError as e:
        info["error"] = f"SSLError: {e}"
        log.error("TLS handshake FAILED: %s", e)
    except OSError as e:
        info["error"] = f"OSError: {e}"
        log.error("TLS connect FAILED: %s", e)
    return info


def local_egress(ip: str, port: int, log) -> dict:
    """Discover the source IP the kernel uses to reach the Dremio IP (no packets sent)."""
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    try:
        s.connect((ip, port))  # UDP connect assigns a route but sends nothing
        src_ip, src_port = s.getsockname()[0], s.getsockname()[1]
        log.info("kernel egress to %s uses source IP %s", ip, src_ip)
        return {"dest_ip": ip, "source_ip": src_ip, "source_port": src_port}
    except OSError as e:
        log.error("could not determine egress for %s: %s", ip, e)
        return {"dest_ip": ip, "error": str(e)}
    finally:
        s.close()


def run(cfg: Config, log) -> dict:
    log.info("=== path discovery (python) for %s:%d tls=%s ===",
             cfg.host, cfg.port, cfg.tls)
    report: dict = {"host": cfg.host, "port": cfg.port, "tls": cfg.tls}

    if cfg.port in (443, 8443) and not cfg.tls:
        log.warning("port %d usually means TLS but DREMIO_TLS=false — the probes are "
                    "running PLAINTEXT against a likely-TLS endpoint. If the real client "
                    "uses TLS, set DREMIO_TLS=true so results are representative (a "
                    "plaintext client to a TLS port can itself trigger odd closes).",
                    cfg.port)
        report["tls_port_mismatch"] = True

    ips = resolve(cfg.host, cfg.port, log)
    report["resolved_ips"] = ips

    report["tcp_timing"] = [tcp_connect_timing(ip, cfg.port, log) for ip in ips]
    report["egress"] = [local_egress(ip, cfg.port, log) for ip in ips]

    if cfg.tls:
        report["tls"] = inspect_tls(cfg, log)

    return report


def main() -> None:
    cfg = load_config()
    run_dir = out_dir()
    log = get_logger("path_discovery", run_dir)
    report = run(cfg, log)
    (run_dir / "path_discovery.json").write_text(json.dumps(report, indent=2, default=str))
    log.info("wrote path_discovery.json")


if __name__ == "__main__":
    main()
