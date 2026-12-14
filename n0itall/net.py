"""Network primitives shared by the tools: interfaces, ping, ARP, TCP, DNS, vendors."""

import errno
import gzip
import ipaddress
import json
import os
import re
import selectors
import socket
import struct
import threading
import time

from .ui import SYSTEM, run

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
    "routes=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object ifIndex,NextHop);"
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


def default_gateway():
    """IPv4 address of the default router as text, or None."""
    try:
        if SYSTEM == "Linux":
            routes = json.loads(run(["ip", "-j", "-4", "route", "show", "default"]) or "[]")
            return routes[0].get("gateway") if routes else None
        if SYSTEM == "Darwin":
            m = re.search(r"gateway:\s*(\S+)", run(["route", "-n", "get", "default"]))
            return m.group(1) if m else None
        routes = _windows_info().get("routes") or []
        return (routes[0].get("NextHop") if routes else None) or None
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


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


PING_ONCE = {
    "Windows": ["ping", "-n", "1", "-w", "1000"],
    "Darwin": ["ping", "-n", "-c", "1", "-W", "1000"],
}.get(SYSTEM, ["ping", "-n", "-c", "1", "-W", "1"])


def ping(ip, once=False):
    """Returns (rtt_ms, ttl) or (None, None). once=True sends a single probe."""
    out = run((PING_ONCE if once else PING_CMD) + [str(ip)], timeout=5)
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
    # Single-address lookups vary between OS versions; fall back to the whole table.
    mac = _arp_table().get(str(ip))
    return (mac, "REACHABLE") if mac else (None, None)


_ARP_LINE = re.compile(r"\(?(\d{1,3}(?:\.\d{1,3}){3})\)?\s+(?:at\s+)?([0-9A-Fa-f]{1,2}(?:[:-][0-9A-Fa-f]{1,2}){5})")
_arp_cache = {"at": 0.0, "table": {}}
_arp_lock = threading.Lock()


def _arp_table():
    """Whole ARP table as {ip: mac}, re-read at most every 2 seconds."""
    with _arp_lock:
        if time.monotonic() - _arp_cache["at"] > 2:
            table = {}
            for ip, mac in _ARP_LINE.findall(run(["arp", "-a"])):
                if mac := norm_mac(mac):
                    table[ip] = mac
            _arp_cache.update(at=time.monotonic(), table=table)
        return _arp_cache["table"]


PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 53: "dns", 80: "http", 139: "netbios",
    443: "https", 445: "smb", 554: "rtsp", 631: "ipp", 1883: "mqtt",
    3389: "rdp", 5000: "upnp", 5900: "vnc", 8009: "cast", 8080: "http-alt",
    9100: "printer", 62078: "iphone",
}


REFUSED = {errno.ECONNREFUSED, getattr(errno, "WSAECONNREFUSED", errno.ECONNREFUSED)}
# stdio, the interpreter, and a ping or arp subprocess still need descriptors
_FD_RESERVE = 64


def file_limit():
    """Soft open-file limit for this process."""
    try:
        import resource
        soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (ImportError, OSError, ValueError):
        return 512  # no rlimit here (Windows); stay under the C runtime default
    if soft == resource.RLIM_INFINITY:
        return 8192
    return max(64, int(soft))


def _fd_room(limit=None):
    limit = file_limit() if limit is None else limit
    return max(8, limit - _FD_RESERVE)


def parallel_budget(per_task, cap, limit=None):
    """How many tasks that each hold `per_task` descriptors may run at once."""
    per_task = max(1, per_task)
    return max(1, min(cap, _fd_room(limit) // per_task))


def scan_workers(hosts, limit=None):
    """Host probes that can run together without exhausting the open-file limit.

    Each probe holds one socket per common port plus a selector. A pool of 96
    on a Mac (default soft limit 256) opens around 1,800 sockets and dies with
    "Too many open files".
    """
    return parallel_budget(len(PORTS) + 1, min(96, max(1, hosts)), limit)


def connect_fanout(n_ports, batch_cap=200, worker_cap=8, limit=None):
    """(batch size, workers) so parallel connects stay under the open-file limit.

    batch_cap stays at 200 because Windows select() cannot wait on more.
    """
    n_ports = max(1, n_ports)
    room = _fd_room(limit)
    workers = min(worker_cap, n_ports)
    batch = min(batch_cap, n_ports, max(1, room // workers - 1))
    while workers > 1 and workers * (batch + 1) > room:
        workers -= 1
        batch = min(batch_cap, n_ports, max(1, room // workers - 1))
    return batch, workers


def _too_many_files(exc):
    if exc.errno in (errno.EMFILE, getattr(errno, "ENFILE", errno.EMFILE)):
        return True
    return getattr(exc, "winerror", None) == 10024  # WSAEMFILE


def tcp_connect_many(ip, ports, timeout=0.6):
    """Non-blocking connect to many ports at once.

    Returns (open_ports, refused_ports); anything in neither list timed out
    (filtered). Keep batches under ~200 ports (Windows select() limit).
    Stops opening sockets if the process is out of file descriptors and
    returns whatever it already learned, instead of raising.
    """
    try:
        sel = selectors.DefaultSelector()
    except OSError:
        return [], []
    open_ports, refused = [], []
    try:
        for port in ports:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            except OSError as exc:
                if _too_many_files(exc):
                    break
                continue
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
                elif err in REFUSED:  # closed port, but a live host answered
                    refused.append(key.data)
                sel.unregister(key.fileobj)
                key.fileobj.close()
    finally:
        for key in list(sel.get_map().values()):
            key.fileobj.close()
        sel.close()
    return sorted(open_ports), sorted(refused)


def tcp_probe(ip, timeout=0.6):
    """Quick check of the common PORTS. Returns (open_ports, host_responded)."""
    open_ports, refused = tcp_connect_many(ip, PORTS, timeout)
    return open_ports, bool(open_ports or refused)


def resolve_target(text):
    """Hostname or IP text -> IPv4 address string, or None."""
    try:
        return socket.gethostbyname(text.strip())
    except (OSError, UnicodeError):
        return None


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


RTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16,
          "AAAA": 28, "SRV": 33, "CAA": 257}
RTYPE_NAMES = {v: k for k, v in RTYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def encode_name(name):
    return b"".join(
        bytes([len(p)]) + p for p in name.rstrip(".").encode("idna" if name.isascii() else "utf-8").split(b".") if p
    ) + b"\0"


def build_query(questions, mdns=False, unicast=True):
    """questions = [(name, rtype_number)]. Returns the raw DNS packet."""
    qclass = 0x8001 if mdns and unicast else 0x0001  # mDNS: ask for a unicast reply
    packet = os.urandom(2) + (b"\x00\x00" if mdns else b"\x01\x00")
    packet += struct.pack(">HHHH", len(questions), 0, 0, 0)
    for name, rtype in questions:
        packet += encode_name(name) + struct.pack(">HH", rtype, qclass)
    return packet


def _rdata(data, pos, rtype, rdlen):
    """Decode record data into (display_text, extra_dict)."""
    raw = data[pos:pos + rdlen]
    if rtype == 1 and rdlen == 4:
        return socket.inet_ntoa(raw), {}
    if rtype == 28 and rdlen == 16:
        return str(ipaddress.IPv6Address(raw)), {}
    if rtype in (2, 5, 12):
        return _read_name(data, pos)[0], {}
    if rtype == 15:
        return f"{struct.unpack('>H', raw[:2])[0]} {_read_name(data, pos + 2)[0] or '.'}", {}
    if rtype == 16:
        parts, i = [], 0
        while i < rdlen:
            parts.append(raw[i + 1:i + 1 + raw[i]].decode("utf-8", "replace"))
            i += 1 + raw[i]
        return " ".join(f'"{p}"' for p in parts), {"txt": parts}
    if rtype == 6:
        mname, p = _read_name(data, pos)
        rname, p = _read_name(data, p)
        serial, refresh, retry, expire, minimum = struct.unpack(">IIIII", data[p:p + 20])
        return f"{mname} {rname} serial={serial} refresh={refresh} retry={retry} expire={expire} min={minimum}", {}
    if rtype == 33:
        prio, weight, port = struct.unpack(">HHH", raw[:6])
        target = _read_name(data, pos + 6)[0]
        return f"{prio} {weight} {port} {target}", {"target": target, "port": port}
    if rtype == 257 and rdlen > 2:
        tag = raw[2:2 + raw[1]].decode("ascii", "replace")
        return f'{raw[0]} {tag} "{raw[2 + raw[1]:].decode("utf-8", "replace")}"', {}
    return raw.hex(), {}


def parse_dns(data):
    """Parse a DNS/mDNS response. Returns (rcode, truncated, records)."""
    flags, qd, an, ns, ar = struct.unpack(">HHHHH", data[2:12])
    pos = 12
    for _ in range(qd):
        _, pos = _read_name(data, pos)
        pos += 4
    records = []
    for i in range(an + ns + ar):
        name, pos = _read_name(data, pos)
        rtype, _, ttl, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
        pos += 10
        text, extra = _rdata(data, pos, rtype, rdlen)
        records.append(dict(extra, name=name, type=RTYPE_NAMES.get(rtype, str(rtype)), ttl=ttl,
                            data=text, section="answer" if i < an else "extra"))
        pos += rdlen
    return flags & 0xF, bool(flags & 0x0200), records


def dns_query(name, rtype, server, port=53, timeout=2.0, mdns=False):
    """One DNS question. Returns {"rcode", "records", "ms"} or {"error": text}."""
    packet = build_query([(name, RTYPES[rtype])], mdns)
    started = time.monotonic()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(packet, (server, port))
            while True:
                data, _ = s.recvfrom(4096)
                if mdns or data[:2] == packet[:2]:
                    break
        rcode, truncated, records = parse_dns(data)
        if truncated and not mdns:  # answer too big for UDP: repeat over TCP
            with socket.create_connection((server, port), timeout=timeout) as s:
                s.sendall(struct.pack(">H", len(packet)) + packet)
                f = s.makefile("rb")
                size = struct.unpack(">H", f.read(2))[0]
                rcode, _, records = parse_dns(f.read(size))
        return {"rcode": RCODES.get(rcode, str(rcode)), "records": records,
                "ms": (time.monotonic() - started) * 1000}
    except socket.timeout:
        return {"error": "timed out"}
    except (OSError, ValueError, IndexError, struct.error) as e:
        return {"error": str(e) or type(e).__name__}


def ptr_query(ip, server, port, timeout=1.0, mdns=False):
    """Reverse (PTR) lookup of ip against a DNS server or an mDNS responder."""
    reply = dns_query(ipaddress.ip_address(ip).reverse_pointer, "PTR", server, port, timeout, mdns)
    for record in reply.get("records", []):
        if record["type"] == "PTR":
            return record["data"].rstrip(".") or None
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
