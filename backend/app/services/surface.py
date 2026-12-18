"""Authorized attack surface assessment. Safe, non-intrusive checks only: DNS resolution, TCP connect to a CLOSED allowlist of
ports, and a TLS handshake. No banner grabbing payloads, no fuzzing, no credential attempts, no exploitation."""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ..scanners.base import NormalizedFinding, ScanResult

# Closed allowlist: (port -> service label, risk class). Users may choose a subset, never add ports.
PORTS: dict[int, tuple[str, str]] = {
    21: ("ftp", "risky"), 22: ("ssh", "admin"), 25: ("smtp", "info"), 80: ("http", "web"), 443: ("https", "web"),
    3306: ("mysql", "database"), 3389: ("rdp", "remote-admin"), 5432: ("postgresql", "database"),
    6379: ("redis", "database"), 8080: ("http-alt", "web"), 8443: ("https-alt", "web"),
}
TLS_PORTS = (443, 8443)
CONNECT_TIMEOUT = 1.5
SCANNER = "sentinelx-surface"
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class ScopeViolation(ValueError):
    pass


def validate_domain(domain: str) -> str:
    d = domain.strip().lower().rstrip(".")
    if not d or len(d) > 253 or "*" in d or "/" in d or ":" in d or " " in d:
        raise ValueError("Enter a plain host name such as app.example.com (no wildcards, URLs, ports or IP addresses)")
    labels = d.split(".")
    if not all(_LABEL.match(l) for l in labels):
        raise ValueError("Invalid host name")
    try:
        ipaddress.ip_address(d)
        raise ValueError("IP addresses are not accepted; register a host name")
    except ValueError as e:
        if "IP addresses" in str(e):
            raise
    return d


def is_public(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified)


def resolve_checked(domain: str, allow_private: bool, resolver=socket.getaddrinfo) -> list[str]:
    """Resolve once; the checked addresses are the ONLY ones later connected to (prevents DNS-rebinding between check and use)."""
    try:
        infos = resolver(domain, None, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise ScopeViolation(f"Domain does not resolve: {e}") from e
    ips = sorted({i[4][0] for i in infos})
    if not ips:
        raise ScopeViolation("Domain does not resolve")
    if not allow_private:
        bad = [ip for ip in ips if not is_public(ip)]
        if bad:
            raise ScopeViolation(f"Resolves to a non-public address ({bad[0]}); refused. Register the scope with allow_private only for your own internal hosts")
    return ips


def tcp_open(ip: str, port: int) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT):
            return True
    except OSError:
        return False


def tls_info(ip: str, port: int, hostname: str) -> dict:
    info: dict = {"port": port, "verified": False, "error": None}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT * 2) as raw, ctx.wrap_socket(raw, server_hostname=hostname) as s:
            info.update(verified=True, tls_version=s.version(), cipher=(s.cipher() or [None])[0])
            der = s.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as e:
        info["error"] = (e.verify_message or str(e))[:200]
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # fetch the cert only to describe it; nothing is sent
        try:
            with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT * 2) as raw, ctx.wrap_socket(raw, server_hostname=hostname) as s:
                info.update(tls_version=s.version(), cipher=(s.cipher() or [None])[0])
                der = s.getpeercert(binary_form=True)
        except (ssl.SSLError, OSError) as e2:
            info["error"] = f"{info['error']}; {type(e2).__name__}"
            return info
    except (ssl.SSLError, OSError) as e:
        info["error"] = f"{type(e).__name__}: {str(e)[:120]}"
        return info
    cert = x509.load_der_x509_certificate(der)
    na = cert.not_valid_after_utc
    key = cert.public_key()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    info.update(subject=cert.subject.rfc4514_string()[:200], issuer=cert.issuer.rfc4514_string()[:200], not_after=na.isoformat(),
                days_remaining=(na - datetime.now(timezone.utc)).days, san=san[:20],
                key=(f"RSA-{key.key_size}" if isinstance(key, rsa.RSAPublicKey) else f"EC-{key.curve.name}" if isinstance(key, ec.EllipticCurvePublicKey) else type(key).__name__),
                signature_algorithm=cert.signature_algorithm_oid._name)
    return info


def assess(domain: str, allow_private: bool, ports: list[int] | None = None, resolver=socket.getaddrinfo, port_map: dict | None = None) -> dict:
    pmap = port_map or PORTS
    chosen = ports or list(pmap)
    if any(p not in pmap for p in chosen):
        raise ValueError("Only allowlisted ports can be checked")
    ips = resolve_checked(domain, allow_private, resolver)
    ip = ips[0]
    open_ports = [{"port": p, "service": pmap[p][0], "class": pmap[p][1]} for p in chosen if tcp_open(ip, p)]
    tls = [tls_info(ip, p, domain) for p in (q["port"] for q in open_ports) if p in TLS_PORTS or pmap[p][0].startswith("https")]
    return {"domain": domain, "addresses": ips, "dns": {"resolved": True, "count": len(ips)}, "open_ports": open_ports, "tls": tls,
            "assessed_at": datetime.now(timezone.utc).isoformat()}


def exposure_diff(prev: dict | None, cur: dict) -> dict:
    now = {p["port"] for p in cur["open_ports"]}
    if not prev:
        return {"baseline": True, "opened": sorted(now), "closed": []}
    before = {p["port"] for p in prev["open_ports"]}
    return {"baseline": False, "opened": sorted(now - before), "closed": sorted(before - now),
            "addresses_changed": sorted(set(cur["addresses"]) ^ set(prev["addresses"]))}


def derive_findings(res: dict) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    d = res["domain"]

    def add(rule, title, sev, remediation, **evidence):
        out.append(NormalizedFinding(scanner=SCANNER, category="surface", rule_id=rule, title=f"{title} ({d})", severity=sev, confidence="high",
                                     remediation=remediation, evidence=evidence, file_path=d))
    for p in res["open_ports"]:
        if p["class"] in ("database", "remote-admin", "risky"):
            add(f"exposed-{p['service']}-{p['port']}", f"{p['service'].upper()} service reachable from the assessment network on port {p['port']}", "high",
                "Restrict the port with a firewall or security group to trusted addresses, or place the service behind a VPN.", port=p["port"], service=p["service"])
        elif p["service"] == "ssh":
            add("exposed-ssh-22", "SSH reachable on port 22", "low", "Limit SSH to trusted networks and enforce key-based authentication.", port=22)
    ports = {p["port"] for p in res["open_ports"]}
    if 80 in ports and 443 not in ports:
        add("no-https", "HTTP is served without HTTPS", "medium", "Serve the site over HTTPS and redirect HTTP to it.", port=80)
    for t in res["tls"]:
        if t.get("error") and "not_after" not in t:
            continue
        p = t["port"]
        if "days_remaining" in t:
            if t["days_remaining"] < 0:
                add(f"tls-expired-{p}", f"TLS certificate expired on port {p}", "high", "Renew the certificate immediately.", not_after=t["not_after"])
            elif t["days_remaining"] < 30:
                add(f"tls-expiring-{p}", f"TLS certificate expires in {t['days_remaining']} days on port {p}", "medium", "Renew the certificate and automate renewal.", not_after=t["not_after"])
        if not t["verified"]:
            add(f"tls-untrusted-{p}", f"TLS certificate not trusted on port {p}", "medium", "Use a certificate from a trusted CA that matches the host name.", reason=t.get("error"))
        if t.get("tls_version") in ("TLSv1", "TLSv1.1", "SSLv3"):
            add(f"tls-old-version-{p}", f"Deprecated {t['tls_version']} accepted on port {p}", "high", "Disable TLS versions below 1.2.", version=t["tls_version"])
    return out


def to_scan_result(findings: list[NormalizedFinding], duration_ms: int) -> ScanResult:
    return ScanResult(SCANNER, "1.0", "success", duration_ms, findings)
