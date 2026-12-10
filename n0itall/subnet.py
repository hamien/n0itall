"""Subnet calculator (fully offline)."""

import ipaddress

from .ui import BOLD, DIM, RED, ask, c


def parse_network(text):
    """Accepts '10.0.5.20/22', '10.0.5.20 255.255.252.0' or a bare IP (/32)."""
    text = "/".join(text.split())
    try:
        return ipaddress.IPv4Interface(text)
    except ValueError:
        return None


def describe(net):
    if net.is_loopback:
        return "loopback"
    if net.is_link_local:
        return "link-local (self-assigned)"
    if net.is_multicast:
        return "multicast"
    if net.subnet_of(ipaddress.IPv4Network("100.64.0.0/10")):
        return "carrier-grade NAT (shared address space)"
    if net.is_private:
        return "private (RFC 1918)" if not net.is_reserved else "reserved"
    return "public"


def subnet_calculator():
    while True:
        iface = parse_network(ask("Network (e.g. 192.168.10.37/22 or 192.168.10.37 255.255.252.0)"))
        if iface:
            break
        print(c("  Not a valid IPv4 network.", RED))
    net = iface.network
    usable = max(net.num_addresses - 2, 0) if net.prefixlen < 31 else net.num_addresses
    first = net.network_address + (1 if net.prefixlen < 31 else 0)
    last = net.broadcast_address - (1 if net.prefixlen < 31 else 0)
    bits = f"{int(net.netmask):032b}"
    rows = [
        ("Address", iface.ip),
        ("Network", f"{net.network_address}/{net.prefixlen}"),
        ("Netmask", f"{net.netmask}  ({'.'.join(bits[i:i + 8] for i in range(0, 32, 8))})"),
        ("Wildcard", net.hostmask),
        ("Broadcast", net.broadcast_address if net.prefixlen < 31 else "none"),
        ("Usable range", f"{first} - {last}"),
        ("Usable hosts", f"{usable:,}  (of {net.num_addresses:,} addresses)"),
        ("Type", describe(net)),
    ]
    print()
    for label, value in rows:
        print(f"   {c(f'{label:<13}', BOLD)} {value}")

    if net.prefixlen == 32:
        return
    print()
    answer = ask("Split into smaller subnets of prefix length (e.g. 26, Enter to skip)").lstrip("/")
    if not answer:
        return
    if not answer.isdigit() or not net.prefixlen < int(answer) <= 32:
        print(c(f"  Enter a prefix length between {net.prefixlen + 1} and 32.", RED))
        return
    count = 2 ** (int(answer) - net.prefixlen)
    print(f"\n   {count:,} subnets of /{answer}" + (c("  (showing first 64)", DIM) if count > 64 else ""))
    for n, sub in enumerate(net.subnets(new_prefix=int(answer))):
        if n == 64:
            break
        hosts = (f"{sub.network_address + 1} - {sub.broadcast_address - 1}"
                 if sub.prefixlen < 31 else f"{sub.network_address} - {sub.broadcast_address}")
        print(f"   {str(sub):<20} {hosts}")
