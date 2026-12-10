"""Saved scan results: last scan, baselines for new-device detection, exports."""

import csv
import json
import os
import time

from .ui import BOLD, DIM, RED, SYSTEM, ask, c, fit

FIELDS = ["ip", "mac", "ports", "name", "vendor", "rtt", "ttl"]


def data_dir():
    if SYSTEM == "Windows":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
    elif SYSTEM == "Darwin":
        base = os.path.expanduser("~/Library/Application Support")
    else:
        base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    path = os.path.join(base, "n0itall")
    os.makedirs(path, exist_ok=True)
    return path


def _read(name, default):
    try:
        with open(os.path.join(data_dir(), name), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _write(name, data):
    try:
        path = os.path.join(data_dir(), name)
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
        os.replace(path + ".tmp", path)
        return True
    except OSError as e:
        print(c(f"  Could not save {name}: {e}", RED))
        return False


def make_record(scan_range, hosts, complete):
    return {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "range": scan_range,
        "complete": complete,
        "hosts": hosts,
    }


def save_last(record):
    return _write("last_scan.json", record)


def load_last():
    return _read("last_scan.json", None)


def save_baseline(record):
    baselines = _read("baselines.json", {})
    baselines[record["range"]] = record
    return _write("baselines.json", baselines)


def load_baseline(scan_range):
    return _read("baselines.json", {}).get(scan_range)


def device_key(host):
    """A device is identified by its MAC when known, otherwise by its IP."""
    return host.get("mac") or host["ip"]


def diff(baseline, record):
    """Returns (new, gone, moved) host lists; moved = [(old_host, new_host)]."""
    old = {device_key(h): h for h in baseline["hosts"]}
    now = {device_key(h): h for h in record["hosts"]}
    new = [h for k, h in now.items() if k not in old]
    gone = [h for k, h in old.items() if k not in now]
    moved = [(old[k], h) for k, h in now.items() if k in old and old[k]["ip"] != h["ip"]]
    return new, gone, moved


def export(record, kind):
    """Write the scan to the current folder as csv or json. Returns the path."""
    path = os.path.abspath(time.strftime(f"n0itall-scan-%Y%m%d-%H%M%S.{kind}"))
    try:
        with open(path, "w", encoding="utf-8", newline="") as f:
            if kind == "json":
                json.dump(record, f, indent=1)
            else:
                writer = csv.writer(f)
                writer.writerow(FIELDS)
                for h in record["hosts"]:
                    writer.writerow([
                        " ".join(map(str, h[k])) if k == "ports" else ("" if h.get(k) is None else h[k])
                        for k in FIELDS
                    ])
    except OSError as e:
        print(c(f"  Could not write {path}: {e}", RED))
        return None
    return path


def pick_host(prompt="Target IP or hostname", need_mac=False):
    """Ask for a target, or let the user pick one from the last scan.

    Returns a host dict (always has "ip" or, with need_mac, "mac") or None.
    A typed value comes back as {"ip": text, "typed": True}.
    """
    last = load_last()
    hosts = [h for h in (last or {}).get("hosts", []) if h.get("mac") or not need_mac]
    hint = " (Enter to pick from last scan)" if hosts else ""
    typed = ask(prompt + hint)
    if typed:
        return {"ip": typed, "typed": True}
    if not hosts:
        return None
    if len(hosts) > 25:
        text = ask(f"{len(hosts)} hosts in last scan - filter by text (Enter for all)").lower()
        hosts = [h for h in hosts
                 if text in f"{h['ip']} {h.get('name') or ''} {h.get('vendor') or ''}".lower()]
        if not hosts:
            print(c("  Nothing matched.", RED))
            return None
    print(f"\n{c('Last scan', BOLD)} {c(last['time'] + '  ' + last['range'], DIM)}")
    for i, h in enumerate(hosts, 1):
        print(f"  {i:>3}) {h['ip']:<15}  {h.get('mac') or '-':<17}  "
              f"{fit(h.get('name') or '-', 28):<28}  {fit(h.get('vendor') or '-', 26)}")
    while True:
        answer = ask("Select host number (Enter to cancel)")
        if not answer:
            return None
        if answer.isdigit() and 1 <= int(answer) <= len(hosts):
            return hosts[int(answer) - 1]
        print(c("  Invalid choice.", RED))
