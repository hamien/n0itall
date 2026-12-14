"""Port scanner with banner grabbing."""

import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor

from . import store
from .net import PORTS, connect_fanout, resolve_target, tcp_connect_many
from .ui import BOLD, DIM, RED, YELLOW, ask, c, clear_line, fit, progress, zebra

BATCH = 200
COLS = " {:>5}  {:<14}  {}"
RULE = "─" * 100


def parse_ports(text):
    """'all', '1-1024', '22,80,8000-8100' -> sorted list of ports, or None."""
    text = text.strip().lower()
    if text == "all":
        return list(range(1, 65536))
    ports = set()
    try:
        for part in text.split(","):
            lo, _, hi = part.strip().partition("-")
            lo, hi = int(lo), int(hi or lo)
            if not 1 <= lo <= hi <= 65535:
                return None
            ports.update(range(lo, hi + 1))
    except ValueError:
        return None
    return sorted(ports)


def service_name(port):
    if port in PORTS:
        return PORTS[port]
    try:
        return socket.getservbyport(port, "tcp")
    except (OSError, OverflowError):
        return "-"


def _clean(data):
    text = data.decode("utf-8", "replace").strip()
    return " ".join("".join(ch if ch.isprintable() else " " for ch in text).split())


def _http_summary(sock):
    """Send a HEAD request; return 'HTTP 200 OK | Server: x' or None."""
    try:
        sock.sendall(b"HEAD / HTTP/1.0\r\nUser-Agent: n0itall\r\n\r\n")
        data = sock.recv(2048)
    except OSError:
        return None
    if not data.startswith(b"HTTP/"):
        return _clean(data[:80]) or None
    lines = data.decode("latin-1").split("\r\n")
    summary = lines[0]
    for line in lines[1:]:
        if line.lower().startswith("server:"):
            summary += " | " + line.strip()
    return summary


def banner(ip, port, timeout=2.0):
    """Best-effort description of what is listening on an open port."""
    # 1. Services that speak first (ssh, ftp, smtp, ...), then plain HTTP.
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(1.0)
            try:
                if data := s.recv(256):
                    return _clean(data[:120])
            except socket.timeout:
                pass
            except OSError:
                return ""
            s.settimeout(timeout)
            if (text := _http_summary(s)) and text.startswith("HTTP/"):
                return text
    except OSError:
        pass
    # 2. TLS, then HTTP inside it.
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw) as s:
                text = _http_summary(s)
                return f"{s.version()}" + (f" | {text}" if text else "")
    except (OSError, ValueError):
        return ""


def port_scanner():
    host = store.pick_host()
    if not host:
        return
    ip = resolve_target(host["ip"])
    if not ip:
        print(c(f"  Could not resolve '{host['ip']}'.", RED))
        return
    while True:
        ports = parse_ports(ask("Ports (e.g. 22,80,8000-8100 or 'all')", "1-1024"))
        if ports:
            break
        print(c("  Use numbers 1-65535, ranges and commas, or 'all'.", RED))

    label = ip if host["ip"] == ip else f"{host['ip']} ({ip})"
    print(f"\nScanning {c(label, BOLD)}, {len(ports)} port(s) ... Ctrl-C to stop\n")
    batch_size, workers = connect_fanout(len(ports), BATCH)
    batches = [ports[i:i + batch_size] for i in range(0, len(ports), batch_size)]
    open_ports, refused, done = [], 0, 0
    started = time.monotonic()
    pool = ThreadPoolExecutor(max_workers=workers)
    try:
        for batch, (opened, closed) in zip(
                batches, pool.map(lambda b: tcp_connect_many(ip, b, 1.0), batches)):
            done += len(batch)
            open_ports += opened
            refused += len(closed)
            progress(f"checked {done}/{len(ports)} ports, {len(open_ports)} open ...")
        progress(f"identifying {len(open_ports)} open port(s) ...")
        banners = list(pool.map(lambda p: banner(ip, p), open_ports))
    except KeyboardInterrupt:
        clear_line()
        print(c("Scan interrupted.", YELLOW))
        return
    except OSError as exc:
        clear_line()
        print(c(f"Scan stopped: {exc.strerror or exc}.", RED))
        return
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    clear_line()

    print(c(COLS.format("PORT", "SERVICE", "BANNER"), BOLD))
    print(c(RULE, DIM))
    for n, (port, text) in enumerate(zip(open_ports, banners), 1):
        print(zebra(f"{COLS.format(port, service_name(port), fit(text or '-', 76)):<100}", n))
    print(c(RULE, DIM))
    filtered = len(ports) - len(open_ports) - refused
    print(c(f"{len(open_ports)} open, {refused} closed, {filtered} no response (filtered), "
            f"{time.monotonic() - started:.1f}s", BOLD))
