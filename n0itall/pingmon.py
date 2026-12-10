"""Ping monitor: continuous ping of one or more hosts with live statistics."""

import time
from concurrent.futures import ThreadPoolExecutor

from . import store
from .net import ping, resolve_target
from .ui import BOLD, DIM, RED, USE_COLOR, ask, c, fit, zebra

COLS = " {:<28}  {:>5}  {:>6}  {:>8}  {:>8}  {:>8}  {:>8}  {:>8}  {:<24}"
RULE = "─" * 119
BARS = "▁▂▃▄▅▆▇█"


class Stats:
    def __init__(self, label, ip):
        self.label, self.ip = label, ip
        self.sent = self.lost = 0
        self.rtts, self.history, self.jitter_sum = [], [], 0.0

    def add(self, rtt):
        self.sent += 1
        self.history = (self.history + [rtt])[-24:]
        if rtt is None:
            self.lost += 1
            return
        if self.rtts:
            self.jitter_sum += abs(rtt - self.rtts[-1])
        self.rtts.append(rtt)

    def spark(self):
        seen = [r for r in self.history if r is not None]
        top = max(seen, default=0) or 1
        return "".join("×" if r is None else BARS[min(7, int(r / top * 7.999))] for r in self.history)

    def row(self):
        ms = lambda v: f"{v:.1f} ms"  # noqa: E731
        r = self.rtts
        return COLS.format(
            fit(self.label, 28), self.sent, f"{self.lost / self.sent * 100:.0f}%" if self.sent else "-",
            ms(self.history[-1]) if self.history and self.history[-1] is not None else "lost",
            ms(min(r)) if r else "-", ms(sum(r) / len(r)) if r else "-", ms(max(r)) if r else "-",
            ms(self.jitter_sum / (len(r) - 1)) if len(r) > 1 else "-", self.spark(),
        )


def ping_monitor():
    typed = ask("Hosts to monitor, comma separated (Enter to pick one from last scan)")
    if typed:
        names = [t.strip() for t in typed.split(",") if t.strip()]
    else:
        host = store.pick_host("Host")
        names = [host["ip"]] if host else []
    targets = []
    for name in names[:20]:
        ip = resolve_target(name)
        if ip:
            targets.append(Stats(name if name == ip else f"{name} ({ip})", ip))
        else:
            print(c(f"  Could not resolve '{name}', skipping.", RED))
    if not targets:
        return
    limit = ask("Number of pings (Enter = until Ctrl-C)")
    limit = int(limit) if limit.isdigit() and int(limit) > 0 else None

    header = c(COLS.format("HOST", "SENT", "LOSS", "LAST", "MIN", "AVG", "MAX", "JITTER", "HISTORY"), BOLD)
    print(f"\nPinging every second ... Ctrl-C to stop\n\n{header}\n{c(RULE, DIM)}")

    def draw(first):
        if not first:
            print(f"\033[{len(targets)}A", end="")
        for n, t in enumerate(targets, 1):
            print("\033[K" + zebra(t.row(), n))

    rounds = 0
    pool = ThreadPoolExecutor(max_workers=len(targets))
    try:
        while limit is None or rounds < limit:
            started = time.monotonic()
            for t, (rtt, _) in zip(targets, pool.map(lambda t: ping(t.ip, once=True), targets)):
                t.add(rtt)
            rounds += 1
            if USE_COLOR:
                draw(rounds == 1)
            if limit is None or rounds < limit:
                time.sleep(max(0.0, 1.0 - (time.monotonic() - started)))
    except KeyboardInterrupt:
        print()
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    if not USE_COLOR:  # no live redraw when output is piped: print the final table once
        for n, t in enumerate(targets, 1):
            print(zebra(t.row(), n))
    print(c(RULE, DIM))
    print(c(f"{rounds} round(s) completed.", BOLD))
