"""WHOIS lookup: who registered a domain, or which organisation owns an IP."""

import datetime
import ipaddress
import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request

from .net import dns_query, nameservers, ptr_query
from .ui import BOLD, DIM, RED, YELLOW, ask, c, progress, clear_line

RDAP = "https://rdap.org"
HEADERS = {"User-Agent": "n0itall", "Accept": "application/rdap+json, application/json"}
REDACTED = re.compile(r"redacted|privacy|withheld|not disclosed|data protected|gdpr|whoisguard|proxy", re.I)
REGISTRIES = {"arin": "ARIN (North America)", "ripe": "RIPE NCC (Europe / Middle East)",
              "apnic": "APNIC (Asia-Pacific)", "lacnic": "LACNIC (Latin America)",
              "afrinic": "AFRINIC (Africa)"}


def row(label, value, colour=None):
    if value in (None, "", []):
        return
    lines = value if isinstance(value, list) else [value]
    for i, text in enumerate(map(str, lines)):
        print(f"   {c(f'{label if i == 0 else str():<14}', BOLD)} {c(text, colour) if colour else text}")


# ─────────────────────────────── fetching ───────────────────────────────────

def rdap(path, timeout=8):
    """GET an RDAP object. Returns (json, final_host) or (None, reason)."""
    url = path if path.startswith("http") else f"{RDAP}/{path}"
    reason = None
    for _ in range(2):  # one retry: registries are sometimes slow to answer
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=HEADERS), timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8", "replace")), urllib.parse.urlsplit(r.geturl()).hostname
        except urllib.error.HTTPError as e:
            if e.code in (400, 404):
                return None, "not found"
            reason = f"HTTP {e.code}"
        except (OSError, ValueError) as e:
            reason = str(getattr(e, "reason", e)) or type(e).__name__
    return None, reason


def whois_raw(server, query, timeout=8):
    """Classic WHOIS: one line out, text back, on TCP port 43."""
    try:
        with socket.create_connection((server, 43), timeout=timeout) as s:
            s.sendall(query.encode("idna" if not query.isascii() else "ascii") + b"\r\n")
            chunks = []
            while len(chunks) < 400:
                data = s.recv(8192)
                if not data:
                    break
                chunks.append(data)
        return b"".join(chunks).decode("utf-8", "replace")
    except (OSError, UnicodeError):
        return None


def _field(text, *names):
    for line in text.splitlines():
        key, _, value = line.partition(":")
        if key.strip().lower() in names and value.strip():
            return value.strip()
    return None


def domain_whois(name):
    """IANA -> registry -> registrar. Returns (text, server) or (None, None)."""
    iana = whois_raw("whois.iana.org", name.rsplit(".", 1)[-1])
    server = _field(iana or "", "refer", "whois")
    if not server:
        return None, None
    query = f"-T dn,ace {name}" if server == "whois.denic.de" else name
    text = whois_raw(server, query)
    if not text:
        return None, server
    registrar = _field(text, "registrar whois server")
    if registrar and registrar.lower() != server.lower():
        registrar = registrar.split("//")[-1].strip("/")
        if more := whois_raw(registrar, name):
            if _field(more, "domain name", "registrar"):
                return more, registrar
    return text, server


# ──────────────────────────── RDAP helpers ──────────────────────────────────

def vcard(entity):
    """Pull the useful contact fields out of an RDAP entity."""
    out = {}
    items = (entity.get("vcardArray") or [None, []])[1]
    for item in items:
        if len(item) < 4:
            continue
        key, params, value = item[0], item[1] if isinstance(item[1], dict) else {}, item[3]
        if key in ("fn", "org", "email") and isinstance(value, str) and value.strip():
            out.setdefault("name" if key == "fn" else key, value.strip())
        elif key == "org" and isinstance(value, list) and value and value[0]:
            out.setdefault("org", str(value[0]).strip())
        elif key == "contact-uri" and isinstance(value, str):
            out.setdefault("form", value)
        elif key == "adr":
            if params.get("cc"):
                out.setdefault("country", params["cc"])
            if isinstance(value, list) and len(value) >= 7 and value[6]:
                out.setdefault("country", str(value[6]).strip())
            elif params.get("label"):
                last = str(params["label"]).strip().splitlines()[-1].strip()
                if "\n" in str(params["label"]).strip() and not re.search(r"\d", last):
                    out.setdefault("country", last)
    return out


def entities(obj, role, depth=0):
    """All entities carrying a role, searching nested entities too."""
    found = []
    for e in obj.get("entities") or []:
        if role in (e.get("roles") or []):
            found.append(e)
        if depth < 2:
            found += entities(e, role, depth + 1)
    return found


def contact(obj, role):
    for e in entities(obj, role):
        if info := vcard(e):
            return info
    return {}


def event(obj, *actions):
    for ev in obj.get("events") or []:
        if ev.get("eventAction") in actions and ev.get("eventDate"):
            return parse_date(ev["eventDate"])
    return None


def parse_date(text):
    text = str(text).strip()
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", text) or re.match(r"(\d{4})\.(\d{2})\.(\d{2})", text) \
        or re.match(r"(\d{4})(\d{2})(\d{2})", text)
    if m:
        try:
            return datetime.date(*map(int, m.groups()))
        except ValueError:
            return None
    for fmt in ("%d-%b-%Y", "%d/%m/%Y", "%d.%m.%Y"):
        try:
            return datetime.datetime.strptime(text.split()[0], fmt).date()
        except (ValueError, IndexError):
            pass
    return None


def span(days):
    days = abs(days)
    if days < 60:
        return f"{days} day{'s' if days != 1 else ''}"
    years, months = divmod(round(days / 30.44), 12)
    parts = [f"{years} year{'s' if years != 1 else ''}"] if years else []
    if months and years < 5:
        parts.append(f"{months} month{'s' if months != 1 else ''}")
    return " ".join(parts)


def date_row(label, date, expiry=False):
    if not date:
        return
    days = (date - datetime.date.today()).days
    note = f"in {span(days)}" if days > 0 else ("today" if days == 0 else f"{span(days)} ago")
    colour = None
    if expiry:
        colour = RED if days < 30 else YELLOW if days < 90 else None
        if days < 0:
            note = f"EXPIRED {span(days)} ago"
    row(label, f"{date.isoformat()}   ({note})", colour)


def person(info):
    """One line for a contact, or None if it is hidden / empty."""
    names = [v for v in dict.fromkeys([info.get("org"), info.get("name")]) if v and not REDACTED.search(v)]
    if not names:
        return None
    text = ", ".join(names)
    if info.get("country") and not REDACTED.search(info["country"]):
        text += f"  ({info['country']})"
    return text


def wrap(items, width=60):
    """Join items with commas into lines no wider than width."""
    lines = []
    for item in items:
        if lines and len(lines[-1]) + len(item) + 2 <= width:
            lines[-1] += ", " + item
        else:
            lines.append(item)
    return lines


WITHHELD = "withheld for privacy (hidden by the registrar)"


# ──────────────────────────────── domains ───────────────────────────────────

def clean_target(text):
    text = text.strip().strip("<>\"'")
    if "://" in text:
        text = urllib.parse.urlsplit(text).hostname or ""
    text = text.split("@")[-1].split("/")[0]
    if text.count(":") == 1:  # host:port
        text = text.split(":")[0]
    return text.strip(".").lower()


def lookup_domain(name):
    labels = name.split(".")
    data = host = reason = None
    for i in range(max(len(labels) - 1, 1)):
        candidate = ".".join(labels[i:])
        progress(f"asking the registry about {candidate} ...")
        data, host = rdap(f"domain/{urllib.parse.quote(candidate)}")
        if data:
            name = candidate
            break
        reason = host
    clear_line()
    if not data:
        return domain_fallback(labels, reason)

    registrant = contact(data, "registrant")
    source = host
    if not person(registrant):
        # "Thin" registries (.com, .net) keep only the registrar; ask the registrar too.
        for link in data.get("links") or []:
            if link.get("rel") == "related" and "rdap" in str(link.get("type", "")) and link.get("href"):
                progress("asking the registrar ...")
                more, more_host = rdap(link["href"], timeout=6)
                clear_line()
                if more and more.get("objectClassName") == "domain":
                    registrant = contact(more, "registrant") or registrant
                    data = {**data, "entities": (data.get("entities") or []) + (more.get("entities") or [])}
                    source = f"{host}, {more_host}"
                break

    print()
    row("Domain", (data.get("unicodeName") or data.get("ldhName") or name).lower())
    row("Registrar", person(contact(data, "registrar")))
    if person(registrant):
        row("Registrant", person(registrant))
    else:
        country = registrant.get("country") or ""
        row("Registrant", (WITHHELD if registrant else "not published by the registry") + (f"  ({country})" if re.fullmatch(r"[A-Za-z]{2}", country) else ""), DIM)
        row("Contact form", registrant.get("form"))
    if person(registrant) and registrant.get("email") and not REDACTED.search(registrant["email"]):
        row("Email", registrant["email"])
    date_row("Created", event(data, "registration"))
    date_row("Expires", event(data, "expiration"), expiry=True)
    date_row("Updated", event(data, "last changed"))
    row("Status", wrap(data.get("status") or []))
    servers = sorted({(n.get("ldhName") or "").lower().rstrip(".") for n in data.get("nameservers") or []} - {""})
    row("Name servers", wrap(servers))
    signed = (data.get("secureDNS") or {}).get("delegationSigned")
    row("DNSSEC", None if signed is None else "signed" if signed else "unsigned")
    row("Abuse contact", contact(data, "abuse").get("email"))
    row("Source", source, DIM)
    return True


WHOIS_LABELS = [
    ("Domain", ("domain name", "domain")),
    ("Registrar", ("registrar", "registrar name", "sponsoring registrar")),
    ("Registrant", ("registrant organization", "registrant name", "registrant", "org", "holder")),
    ("Country", ("registrant country", "country")),
    ("Created", ("creation date", "created", "registered on", "registered", "domain registered")),
    ("Expires", ("registry expiry date", "registrar registration expiration date", "expiry date",
                 "expires", "expire", "paid-till", "renewal date")),
    ("Updated", ("updated date", "last updated", "changed", "last modified", "modified")),
    ("Status", ("domain status", "status")),
]


def domain_fallback(labels, reason):
    """No RDAP answer: try classic WHOIS on port 43."""
    text = server = None
    for i in range(max(len(labels) - 1, 1)):
        candidate = ".".join(labels[i:])
        progress(f"asking WHOIS about {candidate} ...")
        text, server = domain_whois(candidate)
        if text and not re.search(r"no match|not found|no entries found|status:\s*(free|available)|no data found",
                                  text, re.I):
            break
        text = None if i < len(labels) - 2 else text
    clear_line()
    name = ".".join(labels)
    if not text:
        if reason == "not found":
            print(c(f"\n   {name} does not appear to be registered.", YELLOW))
        else:
            print(c(f"\n   No answer for {name} ({reason or 'no WHOIS server'}).", RED))
            if not server:
                print(c("   The fallback WHOIS service uses TCP port 43, which this network may block.", DIM))
        return
    if re.search(r"no match|not found|no entries found|status:\s*(free|available)|no data found", text, re.I):
        print(c(f"\n   {name} does not appear to be registered.", YELLOW))
        return
    print()
    shown = 0
    for label, keys in WHOIS_LABELS:
        value = _field(text, *keys)
        if not value:
            continue
        shown += 1
        date = parse_date(value) if label in ("Created", "Expires", "Updated") else None
        if date:
            date_row(label, date, expiry=label == "Expires")
        elif label == "Registrant" and REDACTED.search(value):
            row(label, WITHHELD, DIM)
        else:
            row(label, value.split(" http")[0])
    servers = sorted({m.lower().rstrip(".") for m in re.findall(
        r"^\s*(?:name server|nserver|nameserver)s?:\s*(\S+)", text, re.I | re.M)})
    row("Name servers", wrap(servers))
    row("Source", f"{server} (WHOIS)", DIM)
    if shown < 2:
        print(c("\n   This registry publishes very little. Its full reply:\n", DIM))
        for line in text.splitlines():
            if line.strip() and not line.lstrip().startswith(("%", "#")):
                print(f"   {line.rstrip()}")
    return True


# ────────────────────────────────── IPs ─────────────────────────────────────

def _txt(name, servers):
    for server in (servers[:2] or ["1.1.1.1"]) * 2:  # this service is slow at times: two rounds
        reply = dns_query(name, "TXT", server, timeout=2.0)
        for record in reply.get("records", []):
            if record.get("txt"):
                yield [p.strip() for p in " ".join(record["txt"]).split("|")]
        if reply.get("records") or reply.get("rcode") == "NXDOMAIN":
            return


def asn_info(ip, servers):
    """Which network announces this address. Returns dict (maybe empty)."""
    if ip.version == 4:
        name = ".".join(reversed(str(ip).split("."))) + ".origin.asn.cymru.com"
    else:
        name = ".".join(reversed(ip.exploded.replace(":", ""))) + ".origin6.asn.cymru.com"
    best = None
    for parts in _txt(name, servers):
        if len(parts) >= 4 and (best is None or int(parts[1].split("/")[-1]) > int(best[1].split("/")[-1])):
            best = parts  # most specific announced prefix
    if not best:
        return asn_whois(ip)
    info = {"asn": best[0].split()[0], "prefix": best[1], "country": best[2], "registry": best[3].lower()}
    for parts in _txt(f"AS{info['asn']}.asn.cymru.com", servers):
        if len(parts) >= 5:
            info["name"] = parts[4]
            break
    else:
        data, _ = rdap(f"autnum/{info['asn']}", timeout=6)
        if data:
            info["name"] = data.get("name")
            if owner := person(contact(data, "registrant")):
                info["name"] = f"{info['name']}, {owner}" if info["name"] else owner
    return info


def asn_whois(ip):
    """Same answer over classic WHOIS, for when the DNS route gives nothing."""
    text = whois_raw("whois.cymru.com", f" -v {ip}", timeout=5) or ""
    for line in text.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 7 and parts[0].isdigit():
            return {"asn": parts[0], "prefix": parts[2], "country": parts[3],
                    "registry": parts[4].lower(), "name": parts[6]}
    return {}


def special(ip):
    if ip.is_loopback:
        return "loopback address (this machine itself)"
    if ip.is_link_local:
        return "link-local address (self-assigned, never routed)"
    if ip.is_multicast:
        return "multicast address"
    if ip.version == 4 and ip in ipaddress.IPv4Network("100.64.0.0/10"):
        return "carrier-grade NAT / shared address space (used by ISPs and Tailscale)"
    if ip.is_private:
        return "private address (used inside local networks)"
    if ip.is_reserved or ip.is_unspecified:
        return "reserved address"
    return None


def lookup_ip(ip, gap=True):
    servers = nameservers()
    if kind := special(ip):
        if gap:
            print()
        row("Address", ip)
        row("Type", kind)
        print(c("\n   Not registered to anyone, so there is no owner to look up.", DIM))
        return
    progress(f"looking up {ip} ...")
    data, host = rdap(f"ip/{ip}")
    name = next((n for s in servers[:2] if (n := ptr_query(ip, s, 53, timeout=2.0))), None)
    asn = asn_info(ip, servers)
    clear_line()
    if not data and not asn:
        print(c(f"\n   No answer for {ip} ({host}).", RED))
        return
    data = data or {}
    if gap:
        print()
    row("Address", ip)
    row("Reverse DNS", name)
    registrant = contact(data, "registrant")
    owner = person({k: v for k, v in registrant.items() if k != "country"})
    row("Owner", owner or data.get("name"))
    cidrs = [f"{x.get('v4prefix') or x.get('v6prefix')}/{x.get('length')}"
             for x in data.get("cidr0_cidrs") or [] if x.get("length") is not None]
    cidrs = cidrs[0] if len(cidrs) == 1 else ""
    if data.get("startAddress"):
        block = f"{data['startAddress']} - {data['endAddress']}"
        row("Network", f"{data.get('name') or ''}  {block}" + (f"  ({cidrs})" if cidrs else ""))
    if asn:
        row("Operator", f"{asn.get('name') or 'unknown'}  (AS{asn['asn']})")
        row("Announced as", asn["prefix"])
    row("Country", data.get("country") or asn.get("country") or registrant.get("country"))
    registry = asn.get("registry") or next((k for k in REGISTRIES if k in (host or "")), None)
    row("Registry", REGISTRIES.get(registry, registry))
    date = event(data, "registration")
    row("Registered", date.isoformat() if date else None)
    row("Abuse contact", contact(data, "abuse").get("email"))
    row("Source", host if data else "Team Cymru (DNS)", DIM)


def hosting(name):
    """Where a name points: resolve it, then say who owns those addresses."""
    progress(f"resolving {name} ...")
    canonical, ips = name, []
    try:
        canonical, _, ips = socket.gethostbyname_ex(name)
    except (OSError, UnicodeError):
        pass
    if not ips:
        try:
            ips = list(dict.fromkeys(i[4][0] for i in socket.getaddrinfo(name, None)))
        except (OSError, UnicodeError):
            ips = []
    clear_line()
    print(c(f"\n Hosting: where {name} points", BOLD))
    if not ips:
        print(c("\n   This name does not resolve to an IP address (no website on the bare name,\n"
                "   or it is only used for email). Try it with www. in front.", DIM))
        return
    canonical = canonical.rstrip(".").lower()
    if canonical != name:
        print()
        row("Alias of", canonical)
    ips = list(dict.fromkeys(ips))
    lookup_ip(ipaddress.ip_address(ips[0]), gap=canonical == name)
    if len(ips) > 1:
        servers = nameservers()
        print(c(f"\n   It also resolves to {len(ips) - 1} more address{'es' if len(ips) > 2 else ''}:", DIM))
        for text in ips[1:6]:
            ip = ipaddress.ip_address(text)
            asn = {} if special(ip) else asn_info(ip, servers)
            who = f"{asn.get('name') or 'unknown'}  (AS{asn['asn']})" if asn else (special(ip) or "unknown")
            print(f"   {text:<15}  {who}")
        if len(ips) > 6:
            print(c(f"   ... and {len(ips) - 6} more", DIM))


def whois_lookup():
    while True:
        target = clean_target(ask("Domain name or IP address (e.g. example.com or 8.8.8.8)"))
        if target:
            break
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        if "." not in target or not re.fullmatch(r"[^\s/\\:]+", target):
            print(c("  Not a domain name or IP address.", RED))
            return
        if lookup_domain(target):
            hosting(target)
    else:
        lookup_ip(ip)
