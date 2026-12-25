#!/usr/bin/env python3
"""
headeraudit - HTTP security header, cookie and TLS auditor.

Makes one ordinary GET request to a URL you own or are authorized to test and
reports how the response is configured for defence: security headers, cookie
flags, TLS version and certificate state. No crawling, no payloads, no
authentication attempts.

Standard library only.

Author: Amr Sherif
License: MIT
"""
from __future__ import annotations

import argparse
import http.client
import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

__version__ = "1.0.0"
UA = f"headeraudit/{__version__} (authorized security header check)"
MAX_REDIRECTS = 5

WEIGHTS = {
    "HTTPS": 20,
    "HSTS": 10,
    "CSP": 15,
    "X-Content-Type-Options": 8,
    "Clickjacking": 8,
    "Referrer-Policy": 5,
    "Permissions-Policy": 3,
    "Server header": 3,
    "X-Powered-By": 3,
    "Cookie Secure": 5,
    "Cookie HttpOnly": 4,
    "Cookie SameSite": 4,
    "TLS version": 12,
    "Certificate": 10,
    "Redirect chain": 5,
}


class Check:
    __slots__ = ("name", "status", "detail")

    def __init__(self, name, status, detail):
        self.name = name
        self.status = status      # pass | warn | fail
        self.detail = detail


def fetch(url, timeout=10):
    """One GET request, following redirects. Returns (final_url, status, headers, chain)."""
    chain = []
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        parts = urlsplit(current)
        if parts.scheme not in ("http", "https"):
            raise ValueError(f"unsupported scheme: {parts.scheme}")
        conn_cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
        kwargs = {"timeout": timeout}
        if parts.scheme == "https":
            kwargs["context"] = ssl.create_default_context()
        conn = conn_cls(parts.hostname, parts.port, **kwargs)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        try:
            conn.request("GET", path, headers={"User-Agent": UA, "Accept": "*/*"})
            resp = conn.getresponse()
            headers = resp.getheaders()
            status = resp.status
            resp.read(0)
        finally:
            conn.close()
        chain.append((current, status))
        if status in (301, 302, 303, 307, 308):
            location = dict((k.lower(), v) for k, v in headers).get("location")
            if not location:
                return current, status, headers, chain
            current = urljoin(current, location)
            continue
        return current, status, headers, chain
    return current, 0, [], chain


def tls_info(host, port=443, timeout=10):
    """Inspect the negotiated TLS version, cipher and certificate."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                cipher = tls.cipher()
                return {
                    "version": tls.version(),
                    "cipher": cipher[0] if cipher else None,
                    "subject": dict(x[0] for x in cert.get("subject", ())),
                    "issuer": dict(x[0] for x in cert.get("issuer", ())),
                    "not_after": cert.get("notAfter"),
                    "not_before": cert.get("notBefore"),
                    "sans": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:10],
                }
    except (ssl.SSLError, OSError) as exc:
        return {"error": str(exc)}


def days_until(date_str):
    if not date_str:
        return None
    try:
        expires = datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return (expires - datetime.now(timezone.utc)).days


def header_map(headers):
    out = {}
    for key, value in headers:
        out.setdefault(key.lower(), []).append(value)
    return out


def parse_cookies(headers):
    cookies = []
    for key, value in headers:
        if key.lower() != "set-cookie":
            continue
        parts = [p.strip() for p in value.split(";")]
        name = parts[0].split("=", 1)[0]
        attrs = {}
        for part in parts[1:]:
            if "=" in part:
                k, v = part.split("=", 1)
                attrs[k.strip().lower()] = v.strip()
            else:
                attrs[part.strip().lower()] = True
        cookies.append({"name": name,
                        "secure": "secure" in attrs,
                        "httponly": "httponly" in attrs,
                        "samesite": attrs.get("samesite")})
    return cookies


def run_checks(url, status, headers, chain, tls):
    h = header_map(headers)
    checks = []

    def get(name):
        return h.get(name, [""])[0]

    is_https = url.startswith("https://")
    checks.append(Check("HTTPS", "pass" if is_https else "fail",
                        "served over TLS" if is_https else "plain HTTP; traffic is readable in transit"))

    hsts = get("strict-transport-security")
    if not hsts:
        checks.append(Check("HSTS", "fail", "Strict-Transport-Security missing"))
    else:
        max_age = 0
        for token in hsts.split(";"):
            token = token.strip().lower()
            if token.startswith("max-age="):
                digits = "".join(ch for ch in token.split("=", 1)[1] if ch.isdigit())
                max_age = int(digits) if digits else 0
        if max_age < 15552000:
            checks.append(Check("HSTS", "warn", f"max-age={max_age} (< 180 days)"))
        elif "includesubdomains" not in hsts.lower():
            checks.append(Check("HSTS", "warn", f"max-age={max_age}, no includeSubDomains"))
        else:
            checks.append(Check("HSTS", "pass", f"max-age={max_age}, includeSubDomains"))

    csp = get("content-security-policy")
    if not csp:
        checks.append(Check("CSP", "fail", "Content-Security-Policy missing"))
    else:
        weak = [w for w in ("unsafe-inline", "unsafe-eval") if w in csp]
        if weak:
            checks.append(Check("CSP", "warn", "present but allows " + ", ".join(weak)))
        else:
            checks.append(Check("CSP", "pass", "present, no unsafe-inline/unsafe-eval"))

    xcto = get("x-content-type-options").lower()
    checks.append(Check("X-Content-Type-Options", "pass" if xcto == "nosniff" else "fail",
                        "nosniff" if xcto == "nosniff" else f"missing or '{xcto or 'absent'}'"))

    xfo = get("x-frame-options").lower()
    frame_ancestors = "frame-ancestors" in (csp or "").lower()
    if xfo in ("deny", "sameorigin") or frame_ancestors:
        checks.append(Check("Clickjacking", "pass",
                            f"X-Frame-Options: {xfo}" if xfo else "CSP frame-ancestors"))
    else:
        checks.append(Check("Clickjacking", "fail", "no X-Frame-Options and no frame-ancestors"))

    referrer = get("referrer-policy").lower()
    if not referrer:
        checks.append(Check("Referrer-Policy", "fail", "missing"))
    elif "unsafe-url" in referrer:
        checks.append(Check("Referrer-Policy", "warn", f"'{referrer}' leaks full URLs"))
    else:
        checks.append(Check("Referrer-Policy", "pass", referrer))

    perms = get("permissions-policy")
    checks.append(Check("Permissions-Policy", "pass" if perms else "warn",
                        "present" if perms else "missing"))

    server = get("server")
    leaks_version = bool(server) and any(ch.isdigit() for ch in server)
    checks.append(Check("Server header", "warn" if leaks_version else "pass",
                        f"reveals version: {server}" if leaks_version else (server or "not disclosed")))

    powered = get("x-powered-by")
    checks.append(Check("X-Powered-By", "warn" if powered else "pass",
                        f"reveals: {powered}" if powered else "not set"))

    cookies = parse_cookies(headers)
    if cookies:
        missing = [c["name"] for c in cookies if not c["secure"]]
        checks.append(Check("Cookie Secure", "fail" if missing else "pass",
                            "missing on: " + ", ".join(missing) if missing else "all cookies Secure"))
        no_httponly = [c["name"] for c in cookies if not c["httponly"]]
        checks.append(Check("Cookie HttpOnly", "warn" if no_httponly else "pass",
                            "missing on: " + ", ".join(no_httponly) if no_httponly else "all cookies HttpOnly"))
        no_samesite = [c["name"] for c in cookies if not c["samesite"]]
        checks.append(Check("Cookie SameSite", "warn" if no_samesite else "pass",
                            "missing on: " + ", ".join(no_samesite) if no_samesite else "set on all cookies"))

    if tls.get("version"):
        version = tls["version"]
        if version == "TLSv1.3":
            checks.append(Check("TLS version", "pass", version))
        elif version == "TLSv1.2":
            checks.append(Check("TLS version", "pass", f"{version} (TLS 1.3 preferred)"))
        else:
            checks.append(Check("TLS version", "fail", f"{version} is deprecated"))
    elif tls.get("error"):
        checks.append(Check("TLS version", "fail", f"TLS handshake failed: {tls['error']}"))

    remaining = days_until(tls.get("not_after"))
    if remaining is not None:
        if remaining < 0:
            checks.append(Check("Certificate", "fail", f"expired {abs(remaining)} days ago"))
        elif remaining < 14:
            checks.append(Check("Certificate", "warn", f"expires in {remaining} days"))
        else:
            checks.append(Check("Certificate", "pass", f"valid for {remaining} more days"))

    return checks


def redirect_check(url):
    """Probe the plain-HTTP origin once to see whether it upgrades to HTTPS."""
    if not url.startswith("https://"):
        return "fail", "served over plain HTTP"
    netloc = urlsplit(url).netloc
    try:
        plain_url, plain_status, _, _ = fetch(f"http://{netloc}/", timeout=8)
    except (OSError, ValueError, http.client.HTTPException, ssl.SSLError) as exc:
        return "warn", f"could not probe http://{netloc}/ ({exc})"
    if plain_url.startswith("https://"):
        return "pass", f"http:// redirects to {plain_url}"
    return "fail", f"http:// answers with HTTP {plain_status} instead of redirecting to HTTPS"


def score_checks(checks):
    total = sum(WEIGHTS.get(c.name, 5) for c in checks)
    lost = sum(WEIGHTS.get(c.name, 5) for c in checks if c.status == "fail") + \
           0.5 * sum(WEIGHTS.get(c.name, 5) for c in checks if c.status == "warn")
    score = max(0, min(100, round(100 * (1 - lost / total)))) if total else 0
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else \
            "D" if score >= 40 else "F"
    return score, grade


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="headeraudit",
        description="Audit HTTP security headers, cookies and TLS of a site you are authorized to test.",
    )
    parser.add_argument("url", help="URL to audit (one GET request)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--verbose", action="store_true", help="also print the raw response headers")
    parser.add_argument("--timeout", type=int, default=10, help="socket timeout in seconds")
    parser.add_argument("--version", action="version", version=f"headeraudit {__version__}")
    args = parser.parse_args(argv)

    if not args.url.startswith(("http://", "https://")):
        args.url = "https://" + args.url

    try:
        final_url, status, headers, chain = fetch(args.url, args.timeout)
    except (OSError, ValueError, http.client.HTTPException, ssl.SSLError) as exc:
        print(f"headeraudit: request failed: {exc}", file=sys.stderr)
        return 2

    parts = urlsplit(final_url)
    tls = tls_info(parts.hostname, parts.port or 443, args.timeout) \
        if final_url.startswith("https://") else {}
    checks = run_checks(final_url, status, headers, chain, tls)
    checks.append(Check("Redirect chain", *redirect_check(final_url)))
    score, grade = score_checks(checks)

    if args.json:
        print(json.dumps({
            "tool": "headeraudit", "version": __version__,
            "url": args.url, "final_url": final_url, "status": status,
            "score": score, "grade": grade, "tls": tls,
            "headers": header_map(headers),
            "checks": [{"name": c.name, "status": c.status, "detail": c.detail} for c in checks],
        }, indent=2, ensure_ascii=False))
        return 0

    print(f"headeraudit {__version__} - {final_url} (HTTP {status})")
    if tls.get("version"):
        print(f"TLS {tls['version']}  cipher {tls.get('cipher')}")
        print(f"certificate valid until {tls.get('not_after')}")
    print("")
    print(f"{'CHECK':<24} {'RESULT':<6} DETAIL")
    for check in checks:
        print(f"{check.name:<24} {check.status.upper():<6} {check.detail}")
    print("")
    print(f"score {score}/100  grade {grade}")
    fails = [c.name for c in checks if c.status == "fail"]
    if fails:
        print("fix first: " + ", ".join(fails))
    if args.verbose:
        print("")
        print("RESPONSE HEADERS")
        for key, value in headers:
            print(f"  {key}: {value}")
    print("")
    print("Authorized use only: audit systems you own or have written permission to test.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
