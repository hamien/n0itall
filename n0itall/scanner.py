"""Local network scanner."""

import ipaddress
import shutil
import socket
import time
from concurrent.futures import ThreadPoolExecutor

from .net import local_interfaces, nameservers, neighbor, ping, resolve_name, scan_workers, tcp_probe, vendor
from . import store
from .ui import BOLD, CYAN, DIM, GREEN, RED, YELLOW, ask, c, choose, clear_line, fit, progress, zebra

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
TTL_KEY = " TTL key:  64 or less = Linux/macOS/phones/embedded  |  65-128 = Windows  |  above 128 = network gear"


def layout():
    """Column widths that fit the terminal: (format_string, open_w, name_w, vendor_w, total)."""
    width = shutil.get_terminal_size((138, 24)).columns
    flexible = width - 1 - 57  # 57 = IP, MAC, RTT, TTL and the spacing; 1 spare avoids wrapping
    open_w = max(10, min(24, flexible * 26 // 100))
    vendor_w = max(10, min(26, flexible * 34 // 100))
    name_w = max(14, min(30, flexible - open_w - vendor_w))
    cols = f" {{:<15}}  {{:<17}}  {{:<{open_w}}}  {{:<{name_w}}}  {{:<{vendor_w}}}  {{:>8}}  {{:>3}} "
    return cols, open_w, name_w, vendor_w, 57 + open_w + name_w + vendor_w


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
    cols, open_w, name_w, vendor_w, table_w = layout()
    rule = "─" * table_w
    print(c(TTL_KEY, DIM) + "\n")
    print(c(cols.format("IP", "MAC", "OPEN", "NAME", "VENDOR", "RTT", "TTL"), BOLD))
    print(c(rule, DIM))

    found = matches = done = 0
    results, complete = [], False
    started = time.monotonic()
    # Sized from the open-file limit: each probe holds one socket per common port.
    pool = ThreadPoolExecutor(max_workers=scan_workers(total))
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
                results.append({
                    "ip": str(ip), "mac": host["mac"], "ports": host["ports"],
                    "name": host["name"], "vendor": maker,
                    "rtt": host["rtt"], "ttl": host["ttl"],
                })
            hit = search in name.lower() or search in maker.lower()  # "" matches all
            if host is None or not hit:
                # Empty or filtered-out addresses get no row, just a transient progress line.
                progress(f"checked {done}/{total} ...")
                continue
            clear_line()
            matches += 1
            row = cols.format(
                str(ip),
                host["mac"] or "-",
                fit(", ".join(map(str, host["ports"])) or "-", open_w),
                fit(name or "-", name_w),
                fit(maker or "-", vendor_w),
                f"{host['rtt']:.1f} ms" if host["rtt"] is not None else "-",
                host["ttl"] if host["ttl"] is not None else "-",
            )
            print(zebra(row, matches))
        complete = True
    except KeyboardInterrupt:
        print(c("\nScan interrupted.", YELLOW))
    except OSError as exc:
        print(c(f"\nScan stopped: {exc.strerror or exc}.", RED))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
        clear_line()

    print(c(rule, DIM))
    summary = f"{found} host(s) found in {done}/{total} addresses, {time.monotonic() - started:.1f}s"
    if search:
        summary += f", {matches} shown matching '{search}'"
    print(c(summary, BOLD))

    record = store.make_record(f"{first} - {last}", results, complete)
    store.save_last(record)
    if complete:
        show_changes(record)
    after_scan_menu(record)


def show_changes(record):
    """New-device detection: compare against the saved baseline for this range."""
    baseline = store.load_baseline(record["range"])
    if not baseline:
        return
    new, gone, moved = store.diff(baseline, record)
    print(f"\n{c('Changes since baseline', BOLD)} "
          f"{c(baseline['time'] + ', ' + str(len(baseline['hosts'])) + ' device(s)', DIM)}")
    if not (new or gone or moved):
        print("  No changes.")
        return

    def line(mark, colour, h, extra=""):
        print(c(f"  {mark:<7} {h['ip']:<15}  {h.get('mac') or '-':<17}  "
                f"{fit(h.get('name') or '-', 30):<30}  {fit(h.get('vendor') or '-', 26)}{extra}",
                colour))

    for h in new:
        line("+ NEW", GREEN, h)
    for h in gone:
        line("- GONE", RED, h)
    for old, h in moved:
        line("~ MOVED", YELLOW, h, f"  (was {old['ip']})")


def after_scan_menu(record):
    if not record["hosts"]:
        return
    while True:
        options = [("Done", None), ("Export to CSV", "csv"), ("Export to JSON", "json")]
        if record["complete"]:
            options.append(("Save as baseline for new-device detection", "baseline"))
        action = choose("Scan saved as last scan. Next", options)
        if action is None:
            return
        if action == "baseline":
            if store.save_baseline(record):
                print(f"  Baseline saved for {record['range']} ({len(record['hosts'])} devices).")
        elif path := store.export(record, action):
            print(f"  Wrote {path}")
