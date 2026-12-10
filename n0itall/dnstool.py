"""DNS lookup: query record types against chosen servers and compare resolvers."""

import ipaddress

from .net import RTYPES, dns_query, nameservers
from .ui import BOLD, CYAN, DIM, GREEN, RED, YELLOW, ask, c, choose

PUBLIC = [("Cloudflare", "1.1.1.1"), ("Google", "8.8.8.8"), ("Quad9", "9.9.9.9")]
COMMON = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"]


def dns_lookup():
    name = ask("Name or IP address to look up")
    if not name:
        return
    try:
        name = ipaddress.ip_address(name).reverse_pointer
        types = ["PTR"]
        print(c(f"  IP address given: doing a reverse (PTR) lookup of {name}", DIM))
    except ValueError:
        while True:
            rtype = ask(f"Record type ({', '.join(RTYPES)} or ALL)", "A").upper()
            if rtype == "ALL" or rtype in RTYPES:
                break
            print(c("  Unknown record type.", RED))
        types = COMMON if rtype == "ALL" else [rtype]

    system = [("System resolver", s) for s in nameservers()[:2]]
    mode = choose("DNS server", [
        ("System resolver" + (f" ({', '.join(s for _, s in system)})" if system else " (none found)"), "system"),
        ("A specific server", "one"),
        ("Compare system resolver with public ones (sends the name to 1.1.1.1, 8.8.8.8, 9.9.9.9)", "compare"),
    ])
    if mode == "one":
        server = ask("Server IP address")
        try:
            servers = [("Server", str(ipaddress.IPv4Address(server)))]
        except ValueError:
            print(c("  Not a valid IPv4 address.", RED))
            return
    else:
        servers = system + (PUBLIC if mode == "compare" else [])
    if not servers:
        print(c("  No DNS server available.", RED))
        return

    answers = {}  # server -> set of answer strings, for the comparison
    for label, server in servers:
        print(f"\n{c(f'{label} {server}', BOLD)}")
        answers[server] = set()
        for rtype in types:
            reply = dns_query(name, rtype, server)
            if "error" in reply:
                print(c(f"   {rtype:<6} {reply['error']}", RED))
                answers[server].add(f"error:{rtype}")
                continue
            found = [r for r in reply["records"] if r["section"] == "answer"]
            status = c(f"{reply['rcode']}, {reply['ms']:.0f} ms", DIM)
            if not found:
                note = "no records" if reply["rcode"] == "NOERROR" else reply["rcode"]
                timing = c(f"{reply['ms']:.0f} ms", DIM)
                print(f"   {c(f'{rtype:<6}', CYAN)} {c(note, YELLOW)}  {timing}")
                answers[server].add(f"{rtype}:{note}")
            for i, r in enumerate(found):
                print(f"   {c(format(r['type'], '<6'), CYAN)} {r['ttl']:>6}  {r['data']}"
                      + (f"  {status}" if i == 0 else ""))
                answers[server].add(f"{r['type']}:{r['data'].lower()}")

    if len(servers) > 1:
        print()
        if len({frozenset(a) for a in answers.values()}) == 1:
            print(c("All servers returned the same answers.", GREEN))
        else:
            print(c("Answers differ between servers.", YELLOW))
            print(c("  Normal for large sites that hand out different addresses per resolver; for an "
                    "internal\n  name it usually means split DNS (the name only exists on your own "
                    "resolver) or a stale record.", DIM))
