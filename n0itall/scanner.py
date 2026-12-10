"""Local network scanner."""

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor

from .net import local_interfaces, nameservers, neighbor, ping, resolve_name, tcp_probe, vendor
from .ui import BOLD, CYAN, DIM, RED, USE_COLOR, YELLOW, ask, c, choose, fit, zebra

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
            print(zebra(row, matches))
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
