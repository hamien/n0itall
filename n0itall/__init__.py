#!/usr/bin/env python3
"""n0it@ll - a simple terminal networking toolkit (stdlib only, no root needed)."""

import errno
import gzip
import ipaddress
import json
import os
import platform
import re
import selectors
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

# ───────────────────────────── terminal helpers ─────────────────────────────

__version__ = "0.1.0"

SYSTEM = platform.system()  # "Linux", "Darwin" (macOS) or "Windows"

if SYSTEM == "Windows":
    os.system("")  # switches the legacy console into ANSI escape-code mode
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


RED, YELLOW, CYAN, DIM, BOLD = "31", "33", "36", "2", "1"

BANNER = r"""
         ___  _ _    ____  _ _
  _ __  / _ \(_) |_ / __ \| | |
 | '_ \| | | | | __/ / _` | | |
 | | | | |_| | | || | (_| | | |
 |_| |_|\___/|_|\__\ \__,_|_|_|
                    \____/
"""


def ask(prompt, default=None):
    suffix = f" [{default}]" if default not in (None, "") else ""
    answer = input(f"{c('?', CYAN)} {prompt}{suffix}: ").strip()
    return answer or (default or "")


def choose(title, options):
    """Numbered menu. options = [(label, value)]. Returns the chosen value."""
    print(f"\n{c(title, BOLD)}")
    for i, (label, _) in enumerate(options, 1):
        print(f"  {c(str(i), CYAN)}) {label}")
    while True:
        answer = ask("Select", "1")
        if answer.isdigit() and 1 <= int(answer) <= len(options):
            return options[int(answer) - 1][1]
        print(c("  Invalid choice.", RED))


def run(cmd, timeout=10):
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
            stdin=subprocess.DEVNULL,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


# ───────────────────────────── local network info ───────────────────────────


def norm_mac(text):
    """Normalise aa-bb-.. / a:b:.. style MACs to aa:bb:cc:dd:ee:ff, else None."""
    parts = re.split(r"[:-]", text.strip())
    if len(parts) != 6:
        return None
    try:
        mac = ":".join(f"{int(p, 16):02x}" for p in parts)
    except ValueError:
        return None
    return None if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") else mac


def _iface(name, ip, prefix, mac):
    iface = ipaddress.ip_interface(f"{ip}/{prefix}")
    return {"name": name, "ip": iface.ip, "network": iface.network, "mac": mac}


def _linux_interfaces():
    try:
        addrs = json.loads(run(["ip", "-j", "-4", "addr", "show", "scope", "global"]) or "[]")
        routes = json.loads(run(["ip", "-j", "-4", "route", "show", "default"]) or "[]")
    except json.JSONDecodeError:
        return [], None
    out = []
    for a in addrs:
        try:
            with open(f"/sys/class/net/{a['ifname']}/address") as f:
                mac = norm_mac(f.read())
        except OSError:
            mac = None
        for info in a.get("addr_info", []):
            if info.get("family") == "inet":
                out.append(_iface(a["ifname"], info["local"], info["prefixlen"], mac))
    return out, (routes[0].get("dev") if routes else None)


def _mac_interfaces():
    out, name, mac, pending = [], None, None, []

    def flush():
        out.extend(_iface(name, ip, prefix, mac) for ip, prefix in pending)

    for line in run(["ifconfig"]).splitlines():
        if line and not line[0].isspace():
            flush()
            name, mac, pending = line.split(":")[0], None, []
        elif m := re.match(r"\s+ether\s+(\S+)", line):
            mac = norm_mac(m.group(1))
        elif m := re.match(r"\s+inet\s+(\S+)\s+netmask\s+0x([0-9a-fA-F]{8})", line):
            if not m.group(1).startswith("127."):
                pending.append((m.group(1), bin(int(m.group(2), 16)).count("1")))
    flush()
    m = re.search(r"interface:\s*(\S+)", run(["route", "-n", "get", "default"]))
    return out, (m.group(1) if m else None)


_WIN_SCRIPT = (
    "$ErrorActionPreference='SilentlyContinue';"
    "@{addrs=@(Get-NetIPAddress -AddressFamily IPv4 | Select-Object IPAddress,PrefixLength,InterfaceAlias,InterfaceIndex);"
    "adapters=@(Get-NetAdapter | Select-Object MacAddress,ifIndex);"
    "routes=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object ifIndex);"
    "dns=@(Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses })}"
    " | ConvertTo-Json -Depth 4 -Compress"
)
_win_cache = None


def _windows_info():
    global _win_cache
    if _win_cache is None:
        try:
            _win_cache = json.loads(run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", _WIN_SCRIPT],
                timeout=30) or "{}")
        except json.JSONDecodeError:
            _win_cache = {}
    return _win_cache


def _windows_interfaces():
    info = _windows_info()
    macs = {a.get("ifIndex"): norm_mac(a.get("MacAddress") or "")
            for a in info.get("adapters") or []}
    out = []
    for a in info.get("addrs") or []:
        ip = a.get("IPAddress", "")
        if ip.startswith(("127.", "169.254.")):
            continue
        out.append(dict(_iface(a.get("InterfaceAlias", "?"), ip, a.get("PrefixLength", 24),
                               macs.get(a.get("InterfaceIndex"))),
                        index=a.get("InterfaceIndex")))
    routes = info.get("routes") or []
    default_index = routes[0].get("ifIndex") if routes else None
    default = next((i["name"] for i in out if i["index"] == default_index), None)
    return out, default


def local_interfaces():
    """IPv4 interfaces: [{name, ip, network, mac}] with the default-route one first."""
    finder = {"Linux": _linux_interfaces, "Darwin": _mac_interfaces,
              "Windows": _windows_interfaces}.get(SYSTEM, _linux_interfaces)
    try:
        out, default = finder()
    except (ValueError, KeyError, TypeError, AttributeError):
        out, default = [], None
    if not out:
        # Last resort: ask the OS which source address it would route from
        # (no packet is sent) and assume a /24 around it.
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("192.0.2.1", 9))
                out = [_iface("default (assumed /24)", s.getsockname()[0], 24, None)]
        except OSError:
            pass
    out.sort(key=lambda i: i["name"] != default)
    return out


# ───────────────────────────── probes ───────────────────────────────────────

TTL_RE = re.compile(r"ttl[=:](\d+)", re.I)
TIME_RE = re.compile(r"time[=<]([\d.]+)", re.I)
PING_CMD = {
    "Windows": ["ping", "-n", "1", "-w", "1000"],
    "Darwin": ["ping", "-n", "-c", "1", "-W", "1000"],
}.get(SYSTEM, ["ping", "-n", "-c", "2", "-i", "0.3", "-W", "1"])


def ping(ip):
    """Returns (rtt_ms, ttl) or (None, None)."""
    out = run(PING_CMD + [str(ip)], timeout=5)
    ttl = TTL_RE.search(out)  # only real echo replies carry a TTL
    if not ttl:
        return None, None
    rtt = TIME_RE.search(out)
    return (float(rtt.group(1)) if rtt else 0.0), int(ttl.group(1))


def neighbor(ip):
    """ARP table lookup. Returns (mac, state)."""
    if SYSTEM == "Linux":
        tokens = run(["ip", "neigh", "show", "to", str(ip)]).split()
        if not tokens:
            return None, None
        mac = norm_mac(tokens[tokens.index("lladdr") + 1]) if "lladdr" in tokens else None
        return mac, tokens[-1]
    # macOS: "? (10.0.0.1) at a:b:c:d:e:f on en0"; Windows: "10.0.0.1  aa-bb-cc-dd-ee-ff  dynamic"
    out = run(["arp", "-a", str(ip)] if SYSTEM == "Windows" else ["arp", "-n", str(ip)])
    for line in out.splitlines():
        tokens = line.replace("(", " ").replace(")", " ").split()
        if str(ip) in tokens:
            for token in tokens:
                if mac := norm_mac(token):
                    return mac, "REACHABLE"
    return None, None


PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 53: "dns", 80: "http", 139: "netbios",
    443: "https", 445: "smb", 554: "rtsp", 631: "ipp", 1883: "mqtt",
    3389: "rdp", 5000: "upnp", 5900: "vnc", 8009: "cast", 8080: "http-alt",
    9100: "printer", 62078: "iphone",
}


REFUSED = {errno.ECONNREFUSED, getattr(errno, "WSAECONNREFUSED", errno.ECONNREFUSED)}


def tcp_probe(ip, timeout=0.6):
    """Non-blocking connect to common ports. Returns (open_ports, host_responded)."""
    sel = selectors.DefaultSelector()
    open_ports, responded = [], False
    for port in PORTS:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setblocking(False)
        try:
            s.connect_ex((str(ip), port))
            sel.register(s, selectors.EVENT_WRITE, port)
        except OSError:
            s.close()
    deadline = time.monotonic() + timeout
    while sel.get_map() and (left := deadline - time.monotonic()) > 0:
        for key, _ in sel.select(left):
            err = key.fileobj.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if err == 0:
                open_ports.append(key.data)
                responded = True
            elif err in REFUSED:  # ECONNREFUSED: closed port, but a live host answered
                responded = True
            sel.unregister(key.fileobj)
            key.fileobj.close()
    for key in list(sel.get_map().values()):
        key.fileobj.close()
    sel.close()
    return sorted(open_ports), responded


# ───────────────────────────── name resolution ──────────────────────────────


def _read_name(data, pos):
    """Decode a (possibly compressed) DNS name. Returns (name, next_pos)."""
    labels, end, hops = [], None, 0
    while True:
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = ((length & 0x3F) << 8) | data[pos + 1]
            hops += 1
            if hops > 20:
                raise ValueError("compression loop")
            continue
        labels.append(data[pos + 1:pos + 1 + length].decode("utf-8", "replace"))
        pos += 1 + length
    return ".".join(labels), (end if end is not None else pos)


def ptr_query(ip, server, port, timeout=1.0, mdns=False):
    """Reverse (PTR) lookup of ip against a DNS server or an mDNS responder."""
    qname = b"".join(
        bytes([len(p)]) + p.encode()
        for p in ipaddress.ip_address(ip).reverse_pointer.split(".")
    ) + b"\0"
    txid = os.urandom(2)
    flags = b"\x00\x00" if mdns else b"\x01\x00"
    qclass = 0x8001 if mdns else 0x0001  # mDNS: ask for a unicast reply
    packet = txid + flags + struct.pack(">HHHH", 1, 0, 0, 0) + qname + struct.pack(">HH", 12, qclass)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(packet, (server, port))
            data, _ = s.recvfrom(4096)
        qd, an, ns, ar = struct.unpack(">HHHH", data[4:12])
        pos = 12
        for _ in range(qd):
            _, pos = _read_name(data, pos)
            pos += 4
        for _ in range(an + ns + ar):
            _, pos = _read_name(data, pos)
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            if rtype == 12:
                return _read_name(data, pos)[0].rstrip(".") or None
            pos += rdlen
    except (OSError, ValueError, IndexError, struct.error):
        pass
    return None


def netbios_name(ip, timeout=1.0):
    """NetBIOS node-status query (Windows / Samba machine names)."""
    packet = os.urandom(2) + struct.pack(">HHHHH", 0, 1, 0, 0, 0) \
        + b"\x20CK" + b"A" * 30 + b"\0" + struct.pack(">HH", 0x21, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(packet, (str(ip), 137))
            data, _ = s.recvfrom(4096)
        count = data[56]
        for i in range(count):
            entry = data[57 + i * 18:57 + (i + 1) * 18]
            flags = struct.unpack(">H", entry[16:18])[0]
            if entry[15] == 0x00 and not flags & 0x8000:  # unique workstation name
                return entry[:15].decode("ascii", "replace").strip() or None
    except (OSError, IndexError, struct.error):
        pass
    return None


def nameservers():
    if SYSTEM == "Windows":
        return [s for s in _windows_info().get("dns") or [] if isinstance(s, str) and ":" not in s]
    servers = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver" and ":" not in parts[1]:
                    servers.append(parts[1])
    except OSError:
        pass
    return servers


def resolve_name(ip, servers):
    """Returns (name, source) trying DNS, then mDNS, then NetBIOS."""
    for server in servers[:2]:
        if name := ptr_query(ip, server, 53):
            return name, "dns"
    if name := ptr_query(ip, str(ip), 5353, mdns=True):
        return name, "mdns"
    if name := netbios_name(ip):
        return name, "netbios"
    return None, None


# ───────────────────────────── MAC vendor lookup ────────────────────────────

OUI_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "oui.tsv.gz")
_oui = None


def vendor(mac):
    global _oui
    if not mac:
        return ""
    if _oui is None:
        _oui = {}
        try:
            with gzip.open(OUI_FILE, "rt", encoding="utf-8") as f:
                for line in f:
                    prefix, _, name = line.rstrip("\n").partition("\t")
                    _oui[prefix] = name
        except OSError:
            pass
    name = _oui.get(mac.replace(":", "").upper()[:6])
    if name:
        return name
    # locally-administered bit set => randomized / virtual MAC
    return "(private/randomized MAC)" if int(mac[:2], 16) & 0x02 else ""


# ───────────────────────────── network scanner ──────────────────────────────


class Scanner:
    def __init__(self, interfaces):
        self.interfaces = interfaces
        self.self_ips = {i["ip"]: i for i in interfaces}
        self.servers = nameservers()

    def on_link(self, ip):
        return any(ip in i["network"] for i in self.interfaces)

    def probe(self, ip):
        """Probe one address. Returns a dict for a live host, or None."""
        if ip in self.self_ips:
            return {
                "ip": ip, "mac": self.self_ips[ip]["mac"], "name": socket.gethostname(),
                "src": "local", "rtt": 0.0, "ttl": None, "ports": [],
            }
        rtt, ttl = ping(ip)
        up, mac = rtt is not None, None
        local = self.on_link(ip)
        if local:
            mac, state = neighbor(ip)
            # Host may drop ICMP but still answer ARP; wait out pending ARP probes.
            deadline = time.monotonic() + 7
            while not up and state in ("DELAY", "PROBE") and time.monotonic() < deadline:
                time.sleep(0.5)
                mac, state = neighbor(ip)
            if not up and mac and state == "REACHABLE":
                up = True
            if not up:
                return None  # on-link and no ARP answer: nothing there
        ports, responded = tcp_probe(ip)
        if not up:
            if not responded:
                return None
            up = True
        name, src = resolve_name(ip, self.servers)
        return {"ip": ip, "mac": mac, "name": name, "src": src, "rtt": rtt,
                "ttl": ttl, "ports": ports}


def parse_ip(text):
    try:
        return ipaddress.IPv4Address(text.strip())
    except ValueError:
        return None


def ask_range(default_start=None, default_stop=None):
    while True:
        start = parse_ip(ask("Starting IP", str(default_start) if default_start else None))
        stop = parse_ip(ask("Stopping IP", str(default_stop) if default_stop else None))
        if start and stop and start <= stop:
            return start, stop
        print(c("  Enter two valid IPv4 addresses, start <= stop.", RED))


def hosts_of(network):
    hosts = list(network.hosts())
    return hosts[0], hosts[-1]


MAX_HOSTS = 65536
COLS = " {:<15}  {:<17}  {:<24}  {:<30}  {:<26}  {:>8}  {:>3} "
RULE = "─" * 137
ZEBRA = "48;5;236"  # background for every other row


def fit(text, width):
    return text if len(text) <= width else text[:width - 1] + "…"


def network_scanner():
    interfaces = local_interfaces()
    scope = choose("Scanning range", [
        ("Current device LAN", "local"),
        ("Remote LAN / other", "remote"),
    ])

    if scope == "local":
        if not interfaces:
            print(c("No active IPv4 network interface found.", RED))
            return
        iface = interfaces[0]
        if len(interfaces) > 1:
            iface = choose("Interface", [
                (f"{i['name']:<12} {i['ip']}  ({i['network']})", i) for i in interfaces
            ])
        network = iface["network"]
        print(f"\n  {c(iface['name'], CYAN)}  {iface['ip']}  network {network}"
              f"  ({network.num_addresses} addresses)")
        first, last = hosts_of(network)
        if choose("Range", [("Full range", "full"), ("Partial", "partial")]) == "partial":
            first, last = ask_range(first, last)
    else:
        if choose("Range", [("Full range (whole subnet)", "full"),
                            ("Partial (start / stop IP)", "partial")]) == "full":
            while True:
                try:
                    network = ipaddress.IPv4Network(
                        ask("Network in CIDR form (e.g. 10.0.20.0/24)"), strict=False)
                    first, last = hosts_of(network)
                    break
                except (ValueError, IndexError):
                    print(c("  Not a valid IPv4 network.", RED))
        else:
            first, last = ask_range()

    total = int(last) - int(first) + 1
    if total > MAX_HOSTS:
        print(c(f"Range too large ({total} addresses, max {MAX_HOSTS}).", RED))
        return

    search = ask("Only show rows whose name or vendor contains (optional, Enter for all)").lower()

    scanner = Scanner(interfaces)
    targets = (ipaddress.IPv4Address(n) for n in range(int(first), int(last) + 1))
    print(f"\nScanning {c(f'{first} - {last}', BOLD)} ({total} addresses) ... Ctrl-C to stop\n")
    print(c(COLS.format("IP", "MAC", "OPEN", "NAME", "VENDOR", "RTT", "TTL"), BOLD))
    print(c(RULE, DIM))

    found = matches = done = 0
    started = time.monotonic()
    pool = ThreadPoolExecutor(max_workers=min(96, total))
    try:
        # map() yields in submission order, so rows stream out sorted by IP.
        for ip, host in zip(range(int(first), int(last) + 1), pool.map(scanner.probe, targets)):
            done += 1
            ip = ipaddress.IPv4Address(ip)
            name = maker = ""
            if host is not None:
                found += 1
                name = host["name"] or ""
                maker = vendor(host["mac"])
            hit = search in name.lower() or search in maker.lower()  # "" matches all
            if host is None or not hit:
                # Empty or filtered-out addresses get no row, just a transient progress line.
                if USE_COLOR:
                    print(c(f"\r\033[K  checked {done}/{total} ...", DIM), end="", flush=True)
                continue
            if USE_COLOR:
                print("\r\033[K", end="")
            matches += 1
            row = COLS.format(
                str(ip),
                host["mac"] or "-",
                fit(", ".join(map(str, host["ports"])) or "-", 24),
                fit(name or "-", 30),
                fit(maker or "-", 26),
                f"{host['rtt']:.1f} ms" if host["rtt"] is not None else "-",
                host["ttl"] if host["ttl"] is not None else "-",
            )
            print(c(row, ZEBRA) if matches % 2 == 0 else row)
    except KeyboardInterrupt:
        print(c("\nScan interrupted.", YELLOW))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
        if USE_COLOR:
            print("\r\033[K", end="")

    print(c(RULE, DIM))
    summary = f"{found} host(s) found in {done}/{total} addresses, {time.monotonic() - started:.1f}s"
    if search:
        summary += f", {matches} shown matching '{search}'"
    print(c(summary, BOLD))


# ───────────────────────────── main menu ────────────────────────────────────

TOOLS = [
    ("Local network scanner", network_scanner),
]


def main():
    print(c(BANNER, CYAN))
    print(c("  networking toolkit\n", DIM))
    while True:
        tool = choose("Tools", TOOLS + [("Quit", None)])
        if tool is None:
            break
        tool()
        input(c("\nPress Enter to return to the menu...", DIM))
        print()


def cli():
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print()


if __name__ == "__main__":
    cli()
