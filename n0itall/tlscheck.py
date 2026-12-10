"""TLS certificate check: who a certificate is for, who issued it and when it expires."""

import hashlib
import os
import socket
import ssl
import tempfile
import time

from . import store
from .ui import BOLD, DIM, GREEN, RED, YELLOW, ask, c


def decode_der(der):
    """Certificate details for an untrusted cert (ssl only parses verified ones)."""
    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
            path = f.name
        return ssl._ssl._test_decode_cert(path)  # stdlib's own (private) parser
    except Exception:  # noqa: BLE001 - any failure just means "details unavailable"
        return {}
    finally:
        if path:
            os.unlink(path)


def fetch(host, port, timeout=5):
    """Returns dict(cert, der, version, cipher, trusted, problem) or {"error": text}."""
    result = {}
    for verify in (True, False):
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as s:
                    der = s.getpeercert(True)
                    result.update(der=der, version=s.version(), cipher=s.cipher()[0],
                                  cert=s.getpeercert() or decode_der(der))
                    result.setdefault("trusted", verify)
                    return result
        except ssl.SSLCertVerificationError as e:
            result.update(trusted=False, problem=e.verify_message or str(e))
        except (ssl.SSLError, OSError) as e:
            return {"error": str(e) or type(e).__name__}
    return {"error": "could not complete a TLS handshake"}


def _name(parts):
    flat = {k: v for rdn in parts or () for k, v in rdn}
    main = flat.get("commonName") or flat.get("organizationName") or "-"
    org = flat.get("organizationName")
    return main + (f" ({org})" if org and org != main else "")


def tls_check():
    host = store.pick_host("Host, optionally host:port")
    if not host:
        return
    target, _, port = host["ip"].partition(":")
    port = int(port) if port.isdigit() else int(ask("Port", "443") or 443)
    print(f"\nConnecting to {c(f'{target}:{port}', BOLD)} ...")
    info = fetch(target, port)
    if "error" in info:
        print(c(f"  TLS connection failed: {info['error']}", RED))
        return
    cert = info["cert"]
    print(f"\n{c('Certificate', BOLD)}")
    if cert:
        sans = [v for k, v in cert.get("subjectAltName", ())]
        print(f"   Subject      {_name(cert.get('subject'))}")
        if sans:
            shown = ", ".join(sans[:8]) + (f" (+{len(sans) - 8} more)" if len(sans) > 8 else "")
            print(f"   Valid for    {shown}")
        print(f"   Issuer       {_name(cert.get('issuer'))}")
        try:
            start = ssl.cert_time_to_seconds(cert["notBefore"])
            end = ssl.cert_time_to_seconds(cert["notAfter"])
            days = int((end - time.time()) // 86400)
            day = lambda t: time.strftime("%Y-%m-%d", time.gmtime(t))  # noqa: E731
            if days < 0:
                left = c(f"EXPIRED {-days} day(s) ago", RED)
            elif start > time.time():
                left = c("not valid yet", RED)
            else:
                left = c(f"{days} day(s) left", RED if days < 14 else YELLOW if days < 30 else GREEN)
            print(f"   Valid        {day(start)} to {day(end)}  {left}")
        except (KeyError, ValueError):
            pass
    else:
        print(c("   Details could not be decoded on this Python version.", YELLOW))
    print(f"   SHA-256      {hashlib.sha256(info['der']).hexdigest()}")

    print(f"\n{c('Connection', BOLD)}")
    print(f"   Protocol     {info['version']}, {info['cipher']}")
    if info["trusted"]:
        print(f"   Trust        {c('trusted', GREEN)} (chain and hostname verified against this system's CA store)")
    else:
        print(f"   Trust        {c('NOT trusted', RED)}: {info.get('problem', 'verification failed')}")
        print(c("                Expected for self-signed or internal-CA certificates on LAN devices.", DIM))
