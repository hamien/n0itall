"""My network info: interfaces, gateway, DNS and (on request) internet / public IP."""

import ipaddress
import platform
import socket
import urllib.request

from .net import default_gateway, local_interfaces, nameservers, neighbor, ping, vendor
from .ui import BOLD, DIM, GREEN, RED, c, confirm, fit

PUBLIC_IP_URL = "https://api.ipify.org"


def network_info():
    interfaces = local_interfaces()
    gateway = default_gateway()
    print(f"\n{c('This device', BOLD)}")
    print(f"   Hostname   {socket.gethostname()}")
    print(f"   System     {platform.system()} {platform.release()}")

    print(f"\n{c('Interfaces', BOLD)}")
    if not interfaces:
        print(c("   No active IPv4 interface found.", RED))
    for n, i in enumerate(interfaces):
        gw_here = gateway and _in(gateway, i["network"])
        print(f"   {fit(i['name'], 16):<16} {str(i['ip']):<15}  {str(i['network']):<18}  "
              f"{i['mac'] or '-':<17}  {fit(vendor(i['mac']) or '-', 28)}"
              + (c("  default route", DIM) if n == 0 and gw_here else ""))

    print(f"\n{c('Gateway', BOLD)}")
    if gateway:
        rtt, _ = ping(gateway, once=True)
        mac = neighbor(gateway)[0]
        reach = c(f"reachable, {rtt:.1f} ms", GREEN) if rtt is not None else (
            "no ping reply (answers ARP)" if mac else c("not reachable", RED))
        print(f"   {gateway:<15}  {mac or '-':<17}  {fit(vendor(mac) or '-', 28):<28}  {reach}")
    else:
        print(c("   No default gateway.", RED))

    print(f"\n{c('DNS servers', BOLD)}")
    servers = nameservers()
    print("   " + (", ".join(servers) if servers else "none found"))
    if servers == ["127.0.0.53"]:
        print(c("   (local systemd-resolved stub; run 'resolvectl status' for the upstream servers)", DIM))

    print()
    if not confirm(f"Check internet access and public IP? This contacts 1.1.1.1 and {PUBLIC_IP_URL}"):
        return
    print(f"\n{c('Internet', BOLD)}")
    try:
        with socket.create_connection(("1.1.1.1", 443), timeout=3):
            print(f"   Reachability  {c('online', GREEN)} (connected to 1.1.1.1:443)")
    except OSError as e:
        print(f"   Reachability  {c('no connection', RED)} ({e})")
    try:
        with urllib.request.urlopen(PUBLIC_IP_URL, timeout=5) as f:
            print(f"   Public IP     {f.read(64).decode('ascii', 'replace').strip()}")
    except (OSError, ValueError) as e:
        print(f"   Public IP     {c('lookup failed', RED)} ({e})")


def _in(ip_text, network):
    try:
        return ipaddress.ip_address(ip_text) in network
    except ValueError:
        return False
