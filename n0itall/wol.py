"""Wake-on-LAN: send a magic packet to a MAC address."""

import ipaddress
import socket

from . import store
from .net import local_interfaces, norm_mac
from .ui import BOLD, RED, ask, c


def magic_packet(mac):
    return b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16


def wake_on_lan():
    host = store.pick_host("MAC address to wake", need_mac=True)
    if not host:
        return
    mac = norm_mac(host["ip"]) if host.get("typed") else host.get("mac")
    if not mac:
        print(c("  Not a valid MAC address (expected aa:bb:cc:dd:ee:ff).", RED))
        return

    # Broadcast on the network the device was last seen on, else the default LAN.
    interfaces = local_interfaces()
    broadcast = "255.255.255.255"
    seen_ip = None if host.get("typed") else host.get("ip")
    for i in interfaces:
        try:
            if i["network"].prefixlen < 31 and (
                    seen_ip is None or ipaddress.ip_address(seen_ip) in i["network"]):
                broadcast = str(i["network"].broadcast_address)
                break
        except ValueError:
            pass
    broadcast = ask("Broadcast address", broadcast)

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            for port in (9, 7, 9):
                s.sendto(magic_packet(mac), (broadcast, port))
    except OSError as e:
        print(c(f"  Could not send: {e}", RED))
        return
    name = f" ({host['name']})" if host.get("name") else ""
    print(f"\n  Magic packet sent to {c(mac, BOLD)}{name} via {broadcast}.")
    print("  The device only wakes if Wake-on-LAN is enabled in its firmware/OS and it is on this LAN.")
