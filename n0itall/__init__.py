"""n0it@ll - a simple terminal networking toolkit (stdlib only, no root needed)."""

from .discovery import service_discovery
from .dnstool import dns_lookup
from .netinfo import network_info
from .pingmon import ping_monitor
from .portscan import port_scanner
from .scanner import network_scanner
from .subnet import subnet_calculator
from .tlscheck import tls_check
from .trace import traceroute
from .update import check_now, startup_check
from .whois import whois_lookup
from .wol import wake_on_lan
from .ui import BANNER, CYAN, DIM, c, choose

__version__ = "0.4.0"

# ───────────────────────────── main menu ────────────────────────────────────

TOOLS = [
    ("Local network scanner", network_scanner),
    ("Port scanner", port_scanner),
    ("Service discovery (mDNS / UPnP)", service_discovery),
    ("Ping monitor", ping_monitor),
    ("Traceroute", traceroute),
    ("DNS lookup", dns_lookup),
    ("WHOIS lookup", whois_lookup),
    ("My network info", network_info),
    ("TLS certificate check", tls_check),
    ("Wake-on-LAN", wake_on_lan),
    ("Subnet calculator", subnet_calculator),
    ("Check for updates", check_now),
]


def main():
    print(c(BANNER, CYAN))
    print(c(f"  networking toolkit v{__version__}\n", DIM))
    try:
        startup_check()
    except Exception:  # noqa: BLE001 - an update problem must never stop the app starting
        pass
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
