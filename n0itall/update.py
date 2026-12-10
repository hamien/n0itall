"""Update check: notice newer tagged releases on GitHub and offer to install them."""

import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request

from . import store
from .ui import BOLD, DIM, GREEN, RED, SYSTEM, YELLOW, c, confirm

REPO = "hamien/n0itall"
TAGS_URL = f"https://api.github.com/repos/{REPO}/tags?per_page=100"
ARCHIVE_URL = f"https://github.com/{REPO}/archive/refs/tags/{{tag}}.zip"
CHECK_EVERY = 24 * 3600
RETRY_AFTER = 3600  # after a failed check
TAG_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


def parse_version(text):
    """'0.3.0' or 'v0.3.0' -> (0, 3, 0); anything else -> None."""
    m = TAG_RE.match(text.strip())
    return tuple(map(int, m.groups())) if m else None


def current_version():
    from . import __version__
    return __version__


def is_newer(tag):
    latest, mine = parse_version(tag or ""), parse_version(current_version())
    return bool(latest and mine and latest > mine)


def latest_release(timeout=2.0):
    """Highest vX.Y.Z tag on GitHub. Returns (tag, None) or (None, error_text)."""
    try:
        request = urllib.request.Request(TAGS_URL, headers={
            "User-Agent": "n0itall-update-check", "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(request, timeout=timeout) as f:
            tags = [t.get("name", "") for t in json.load(f)]
    except (OSError, ValueError, AttributeError, TypeError) as e:
        return None, str(e) or type(e).__name__
    releases = [t for t in tags if parse_version(t)]
    if not releases:
        return None, "no releases published yet"
    return max(releases, key=parse_version), None


def install_method():
    """How this copy was installed: 'checkout', 'pipx', 'uv' or 'pip'."""
    package_dir = os.path.dirname(os.path.abspath(__file__))
    if os.path.exists(os.path.join(os.path.dirname(package_dir), ".git")):
        return "checkout"
    # pipx and uv each leave a marker file in the tool's own environment.
    if os.path.exists(os.path.join(sys.prefix, "pipx_metadata.json")) and shutil.which("pipx"):
        return "pipx"
    if os.path.exists(os.path.join(sys.prefix, "uv-receipt.toml")) and shutil.which("uv"):
        return "uv"
    return "pip"


def install_command(tag, method):
    url = ARCHIVE_URL.format(tag=tag)
    if method == "pipx":
        return ["pipx", "install", "--force", url]
    if method == "uv":
        return ["uv", "tool", "install", "--force", f"n0itall @ {url}"]
    return [sys.executable, "-m", "pip", "install", "--upgrade", url]


def _show(cmd):
    return " ".join(f'"{part}"' if " " in part else part for part in cmd)


def apply(tag):
    """Install the tagged release. Returns True if the new version was installed."""
    method = install_method()
    if method == "checkout":
        print("  This copy runs from a source checkout, so it is not updated automatically.")
        print(f"  Update it with:  {c('git pull', BOLD)}")
        return False
    cmd = install_command(tag, method)
    if SYSTEM == "Windows":
        # The running n0itall.exe is locked, so the installer cannot replace it from here.
        print("  Windows cannot replace the program while it is running.")
        print(f"  Quit n0it@ll, then run:\n\n    {_show(cmd)}\n")
        return False
    print(c(f"  Installing {tag} ({method}) ...\n", DIM))
    try:
        code = subprocess.call(cmd)
    except OSError as e:
        code = str(e)
    if code != 0:
        print(c(f"\n  Update failed ({code}). The current version is unchanged.", RED))
        print(f"  To try by hand:  {_show(cmd)}")
        return False
    print(c(f"\n  Updated to {tag}. Restarting ...\n", GREEN))
    restart()
    return True


def restart():
    """Replace this process with the freshly installed version."""
    sys.stdout.flush()
    launcher = sys.argv[0]
    try:
        if os.path.basename(launcher).startswith("n0itall") and os.access(launcher, os.X_OK):
            os.execv(launcher, [launcher])
        os.execv(sys.executable, [sys.executable, "-m", "n0itall"])
    except OSError:
        print("  Could not restart automatically; start n0itall again to use the new version.")
        raise SystemExit(0)


def offer(tag):
    print(f"  {c('Update available:', YELLOW)} {current_version()} -> {tag.lstrip('v')}")
    if confirm("Update now?"):
        apply(tag)
    print()


def startup_check():
    """At most one check a day at launch; never blocks or breaks startup."""
    if os.environ.get("N0ITALL_NO_UPDATE_CHECK") or not sys.stdin.isatty():
        return
    state = store._read("update.json", {})
    now = time.time()
    if now - state.get("checked", 0) < CHECK_EVERY:
        if is_newer(state.get("latest")):  # already offered today: just a reminder
            print(c(f"  Update {state['latest'].lstrip('v')} is available "
                    "(menu: Check for updates).\n", DIM))
        return
    tag, error = latest_release()
    if error:
        store._write("update.json", dict(state, checked=now - CHECK_EVERY + RETRY_AFTER))
        return
    store._write("update.json", {"checked": now, "latest": tag})
    if is_newer(tag):
        offer(tag)


def check_now():
    """Menu tool: check GitHub right now."""
    print(f"\n  Installed version {c(current_version(), BOLD)} ({install_method()} install)")
    print(c("  Checking github.com for releases ...", DIM))
    tag, error = latest_release(timeout=6)
    if error:
        print(c(f"  Could not check: {error}", RED))
        return
    store._write("update.json", {"checked": time.time(), "latest": tag})
    if is_newer(tag):
        offer(tag)
    else:
        print(c(f"  You are up to date (latest release is {tag.lstrip('v')}).", GREEN))
