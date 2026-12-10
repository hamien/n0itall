"""Traceroute: wraps the system tool and shows a uniform hop table."""

import re
import shutil
import subprocess

from . import store
from .net import nameservers, ptr_query, resolve_target
from .ui import BOLD, DIM, RED, SYSTEM, YELLOW, ask, c, fit, zebra

COLS = " {:>3}  {:<15}  {:<44}  {}"
RULE = "─" * 100
HOP_RE = re.compile(r"^\s*(\d+)[:\s]")
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
RTT_RE = re.compile(r"(<?\d+(?:\.\d+)?)\s*ms")
MAX_HOPS = 30
SILENT_LIMIT = 5  # give up after this many silent hops in a row


def command(ip):
    if SYSTEM == "Windows":
        return ["tracert", "-d", "-h", str(MAX_HOPS), "-w", "1000", ip]
    if shutil.which("traceroute"):
        return ["traceroute", "-n", "-m", str(MAX_HOPS), "-w", "1", "-q", "3", ip]
    if shutil.which("tracepath"):
        return ["tracepath", "-n", "-m", str(MAX_HOPS), ip]
    return None


def traceroute():
    host = store.pick_host()
    if not host:
        return
    ip = resolve_target(host["ip"])
    if not ip:
        print(c(f"  Could not resolve '{host['ip']}'.", RED))
        return
    cmd = command(ip)
    if not cmd:
        print(c("  No traceroute or tracepath command found. Install 'traceroute' and try again.", RED))
        return
    servers = nameservers()
    label = ip if host["ip"] == ip else f"{host['ip']} ({ip})"
    print(f"\nTracing route to {c(label, BOLD)} using {cmd[0]}, max {MAX_HOPS} hops ... Ctrl-C to stop\n")
    print(c(COLS.format("HOP", "IP", "NAME", "RTT"), BOLD))
    print(c(RULE, DIM))

    seen, rows, reached, silent = set(), 0, False, 0
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                stdin=subprocess.DEVNULL, text=True, errors="replace")
    except OSError as e:
        print(c(f"  Could not start {cmd[0]}: {e}", RED))
        return
    try:
        for line in proc.stdout:
            m = HOP_RE.match(line)
            if not m or "?:" in line[:6]:  # tracepath's "1?: [LOCALHOST]" line
                continue
            hop = int(m.group(1))
            rest = line[m.end():]
            ips = list(dict.fromkeys(IP_RE.findall(rest)))
            if (hop, tuple(ips)) in seen or (not ips and any(h == hop for h, _ in seen)):
                continue  # tracepath repeats hops while probing the path MTU
            seen.add((hop, tuple(ips)))
            rows += 1
            if not ips:
                print(zebra(f"{COLS.format(hop, '*', 'no reply', '-'):<100}", rows))
                silent += 1
                if silent >= SILENT_LIMIT:
                    break
                continue
            silent = 0
            rtts = " / ".join(r.lstrip("<") for r in RTT_RE.findall(rest)) or "-"
            name = next((n for s in servers[:1] if (n := ptr_query(ips[0], s, 53))), None)
            extra = f"  (+{len(ips) - 1} more)" if len(ips) > 1 else ""
            print(zebra(f"{COLS.format(hop, ips[0], fit(name or '-', 44), rtts + ' ms' + extra):<100}", rows))
            reached = reached or ip in ips
    except KeyboardInterrupt:
        print(c("\nTrace interrupted.", YELLOW))
    finally:
        proc.terminate()  # our own child process
        proc.wait()
    print(c(RULE, DIM))
    if reached:
        print(c(f"Destination reached in {max(h for h, _ in seen)} hop(s).", BOLD))
    elif silent >= SILENT_LIMIT:
        print(c(f"Stopped after {SILENT_LIMIT} silent hops in a row: the destination or the routers "
                "near it do not answer these probes.", BOLD))
        if cmd[0] == "tracepath":
            print(c("tracepath only sends UDP probes; installing 'traceroute' usually gets further.", DIM))
    else:
        print(c("Destination did not answer (it may block traceroute probes).", BOLD))
