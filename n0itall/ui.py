"""Terminal helpers: colours, prompts, menus, subprocess wrapper."""

import os
import platform
import subprocess
import sys

# ───────────────────────────── terminal helpers ─────────────────────────────

SYSTEM = platform.system()  # "Linux", "Darwin" (macOS) or "Windows"

if SYSTEM == "Windows":
    os.system("")  # switches the legacy console into ANSI escape-code mode
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


RED, GREEN, YELLOW, CYAN, DIM, BOLD = "31", "32", "33", "36", "2", "1"
ZEBRA = "48;5;236"  # background for every other table row

BANNER = r"""
         ___  _ _    ____  _ _
  _ __  / _ \(_) |_ / __ \| | |
 | '_ \| | | | | __/ / _` | | |
 | | | | |_| | | || | (_| | | |
 |_| |_|\___/|_|\__\ \__,_|_|_|
                    \____/
"""


def ask(prompt, default=None):
    suffix = f" [{default}]" if default not in (None, "") else ""
    answer = input(f"{c('?', CYAN)} {prompt}{suffix}: ").strip()
    return answer or (default or "")


def choose(title, options):
    """Numbered menu. options = [(label, value)]. Returns the chosen value."""
    print(f"\n{c(title, BOLD)}")
    for i, (label, _) in enumerate(options, 1):
        print(f"  {c(f'{i:>{len(str(len(options)))}}', CYAN)}) {label}")
    while True:
        answer = ask("Select", "1")
        if answer.lower() in ("q", "quit") and options[-1][1] is None:
            return None
        if answer.isdigit() and 1 <= int(answer) <= len(options):
            return options[int(answer) - 1][1]
        print(c("  Invalid choice.", RED))


def run(cmd, timeout=10):
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
            stdin=subprocess.DEVNULL,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def fit(text, width):
    return text if len(text) <= width else text[:width - 1] + "…"


def zebra(row, n):
    """Shade every other table row (n = 1-based row number)."""
    return c(row, ZEBRA) if n % 2 == 0 else row


def confirm(prompt, default=False):
    answer = ask(f"{prompt} (y/n)", "y" if default else "n").lower()
    return answer.startswith("y")


def clear_line():
    if USE_COLOR:
        print("\r\033[K", end="", flush=True)


def progress(text):
    """Transient single-line status, only on a real terminal."""
    if USE_COLOR:
        print(c(f"\r\033[K  {text}", DIM), end="", flush=True)
