"""Service discovery: what devices advertise about themselves via mDNS and SSDP/UPnP."""

import ipaddress
import re
import socket
import struct
import threading
import time
import urllib.request
from urllib.parse import urlsplit

from .net import RTYPES, build_query, local_interfaces, neighbor, parse_dns, vendor
from .ui import BOLD, CYAN, DIM, RED, c, choose, clear_line, fit, progress

MDNS_GROUP, SSDP_GROUP = ("224.0.0.251", 5353), ("239.255.255.250", 1900)
META = "_services._dns-sd._udp.local"

FRIENDLY = {
    "_airplay": "AirPlay", "_raop": "AirPlay audio", "_googlecast": "Chromecast",
    "_spotify-connect": "Spotify Connect", "_ipp": "Printer (IPP)", "_ipps": "Printer (IPP)",
    "_printer": "Printer (LPD)", "_pdl-datastream": "Printer (raw)", "_scanner": "Scanner",
    "_uscan": "Scanner", "_uscans": "Scanner", "_smb": "File sharing (SMB)",
    "_afpovertcp": "File sharing (AFP)", "_nfs": "File sharing (NFS)", "_ssh": "SSH",
    "_sftp-ssh": "SFTP", "_http": "Web interface", "_https": "Web interface (HTTPS)",
    "_rfb": "VNC", "_hap": "HomeKit", "_homekit": "HomeKit", "_matter": "Matter",
    "_matterc": "Matter", "_companion-link": "Apple device", "_sleep-proxy": "Sleep proxy",
    "_device-info": "Device info", "_workstation": "Workstation", "_sonos": "Sonos",
    "_esphomelib": "ESPHome", "_mqtt": "MQTT", "_daap": "Music sharing",
    "_amzn-wplay": "Amazon Fire", "_androidtvremote2": "Android TV", "_nvstream": "Game streaming",
    "_elg": "Elgato", "_hue": "Philips Hue", "_axis-video": "Axis camera", "_rtsp": "Camera stream",
}
TXT_KEYS = ("fn", "md", "ty", "model", "am", "product")


def _socket(local_ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
    if local_ip:
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(str(local_ip)))
        except OSError:
            pass
    return s


def _mdns_socket(local_ip):
    """Join the mDNS group on port 5353 so ordinary multicast replies are seen.

    Replies to an ephemeral port are often dropped by a host firewall, while
    port 5353 is normally allowed. Returns (socket, shared) - shared is False
    when the port could not be joined and unicast replies must be requested.
    """
    try:
        s = _socket(local_ip)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind(("", 5353))
        member = socket.inet_aton(MDNS_GROUP[0]) + socket.inet_aton(str(local_ip or "0.0.0.0"))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, member)
        return s, True
    except OSError:
        s.close()
        return _socket(local_ip), False


def _collect(sock, seconds):
    """Yield (data, source_ip) until the time is up."""
    deadline = time.monotonic() + seconds
    while (left := deadline - time.monotonic()) > 0:
        sock.settimeout(left)
        try:
            data, addr = sock.recvfrom(9000)
        except socket.timeout:
            return
        except OSError:
            continue
        yield data, addr[0]


def mdns_discover(local_ip, devices, lock):
    """Fill devices[ip]["mdns"] = {service_type: set(instance_names)} etc."""
    def ask_types(types):
        for i in range(0, len(types), 8):
            sock.sendto(build_query([(t, RTYPES["PTR"]) for t in types[i:i + 8]],
                                    mdns=True, unicast=not shared), MDNS_GROUP)

    def absorb(data, ip):
        try:
            _, _, records = parse_dns(data)
        except (ValueError, IndexError, struct.error):
            return
        with lock:
            dev = devices.setdefault(ip, {})
            services = dev.setdefault("mdns", {})
            for r in records:
                if r["type"] == "PTR" and r["name"] == META:
                    services.setdefault(r["data"], set())
                    found_types.add(r["data"])
                elif r["type"] == "PTR" and r["name"].startswith("_"):
                    instance = r["data"][:-len(r["name"]) - 1] if r["data"].endswith(r["name"]) else r["data"]
                    services.setdefault(r["name"], set()).add(instance)
                elif r["type"] == "SRV":
                    dev.setdefault("host", r["target"])
                elif r["type"] == "A" and r["data"] == ip:
                    dev["host"] = r["name"]
                elif r["type"] == "TXT":
                    for item in r.get("txt", []):
                        key, _, value = item.partition("=")
                        if key.lower() in TXT_KEYS and value:
                            dev.setdefault("models", set()).add(value)

    found_types, asked = set(), set()
    try:
        sock, shared = _mdns_socket(local_ip)
        with sock:
            ask_types([META])
            for data, ip in _collect(sock, 2.0):
                absorb(data, ip)
            for _ in range(2):  # second pass picks up types learned late
                todo = sorted(found_types - asked)
                if not todo:
                    break
                asked.update(todo)
                ask_types(todo)
                for data, ip in _collect(sock, 2.0):
                    absorb(data, ip)
    except OSError:
        pass


def _upnp_description(url, ip):
    """Fetch a device description, only from the device that announced it."""
    try:
        parts = urlsplit(url)
        if parts.scheme != "http" or parts.hostname != ip:
            return None
        with urllib.request.urlopen(url, timeout=2) as f:
            xml = f.read(200_000).decode("utf-8", "replace")
    except (OSError, ValueError):
        return None
    info = {}
    for tag in ("friendlyName", "manufacturer", "modelName", "modelNumber", "deviceType"):
        if m := re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", xml, re.S):
            info[tag] = m.group(1)
    return info or None


def ssdp_discover(local_ip, devices, lock):
    """Fill devices[ip]["ssdp"] = {"servers": set, "info": dict}."""
    request = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
               'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n').encode()
    locations = {}
    try:
        with _socket(local_ip) as sock:
            sock.sendto(request, SSDP_GROUP)
            sock.sendto(request, SSDP_GROUP)
            for data, ip in _collect(sock, 3.5):
                headers = {}
                for line in data.decode("utf-8", "replace").split("\r\n")[1:]:
                    key, _, value = line.partition(":")
                    headers[key.strip().lower()] = value.strip()
                with lock:
                    ssdp = devices.setdefault(ip, {}).setdefault("ssdp", {"servers": set(), "info": None})
                    if headers.get("server"):
                        ssdp["servers"].add(headers["server"])
                if headers.get("location"):
                    locations.setdefault(ip, headers["location"])
    except OSError:
        pass
    for ip, url in locations.items():
        if info := _upnp_description(url, ip):
            with lock:
                devices[ip]["ssdp"]["info"] = info


def _distinct(values, limit=2):
    """Tidy a pile of near-duplicate labels: unwrap (x), drop longer variants, keep a few."""
    cleaned = set()
    for v in values:
        v = v.strip()
        if v.startswith("(") and v.endswith(")"):
            v = v[1:-1].strip()
        if any(ch.isalpha() for ch in v):
            cleaned.add(v)
    kept = []
    for v in sorted(cleaned, key=lambda v: (len(v), v)):
        if not any(k.lower() in v.lower() for k in kept):
            kept.append(v)
    return kept[:limit]


def friendly(service_type):
    label = service_type.split(".")[0]
    return FRIENDLY.get(label, label.lstrip("_"))


def service_discovery():
    interfaces = local_interfaces()
    if not interfaces:
        print(c("No active IPv4 network interface found.", RED))
        return
    iface = interfaces[0]
    if len(interfaces) > 1:
        iface = choose("Interface", [
            (f"{i['name']:<12} {i['ip']}  ({i['network']})", i) for i in interfaces
        ])
    print()
    progress(f"listening on {iface['name']} for mDNS and UPnP announcements (about 6 seconds) ...")
    devices, lock = {}, threading.Lock()
    workers = [threading.Thread(target=fn, args=(iface["ip"], devices, lock), daemon=True)
               for fn in (mdns_discover, ssdp_discover)]
    try:
        for w in workers:
            w.start()
        for w in workers:
            while w.is_alive():
                w.join(0.2)
    except KeyboardInterrupt:
        pass
    clear_line()

    shown = 0
    for ip in sorted(devices, key=ipaddress.ip_address):
        dev = devices[ip]
        services, ssdp = dev.get("mdns") or {}, dev.get("ssdp")
        if not services and not ssdp:
            continue
        shown += 1
        mac = iface["mac"] if ip == str(iface["ip"]) else neighbor(ip)[0]
        host = (dev.get("host") or "").rstrip(".")
        print(f" {c(f'{ip:<15}', BOLD)}  {mac or '-':<17}  {c(fit(host or '-', 34), CYAN):<34}  {vendor(mac)}")
        if models := _distinct(dev.get("models") or ()):
            print(f"     {c('model', DIM)}  {', '.join(models)}")
        if services:
            names = _distinct(n for v in services.values() for n in v)
            if names:
                print(f"     {c('name ', DIM)}  {', '.join(fit(n, 60) for n in names)}")
            kinds = dict.fromkeys(friendly(t) for t in sorted(services, key=friendly))
            print(f"     {c('mDNS ', DIM)}  {', '.join(kinds)}")
        if ssdp:
            info = ssdp["info"] or {}
            desc = " ".join(filter(None, [info.get("manufacturer"), info.get("modelName"),
                                          info.get("modelNumber")]))
            if info.get("friendlyName"):
                desc = f'"{info["friendlyName"]}" {desc}'.strip()
            if kind := re.search(r"device:([^:]+)", info.get("deviceType", "")):
                desc += f" [{kind.group(1)}]"
            print(f"     {c('UPnP ', DIM)}  {desc or '; '.join(sorted(ssdp['servers'])) or 'responded'}")
    if shown:
        print(c(f"\n{shown} device(s) advertising services.", BOLD))
    else:
        print("No devices answered.")
    if not any(d.get("ssdp") for d in devices.values()):
        print(c("No UPnP replies. Either nothing here speaks UPnP, or this machine's firewall is "
                "dropping them\n(they arrive as unsolicited UDP from LAN devices).", DIM))
