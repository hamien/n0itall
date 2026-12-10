# n0it@ll

A simple terminal networking toolkit. Pure Python, no dependencies, no root/admin needed.

## Screenshots

<img src="docs/screenshots/menu.png" alt="Banner and tool menu" width="520">

The local network scanner (the devices shown are made-up sample data):

<img src="docs/screenshots/scan.png" alt="Local network scanner results" width="820">

WHOIS lookup of an IP address:

<img src="docs/screenshots/whois.png" alt="WHOIS lookup of an IP address" width="520">

The subnet calculator:

<img src="docs/screenshots/subnet.png" alt="Subnet calculator" width="520">

## Tools

1. **Local network scanner** – sweeps your current LAN or any other range and
   lists each live host's IP, MAC, open common ports, device name, vendor,
   ping time and TTL. An optional text filter shows only rows whose name or
   vendor contains the text. Every scan is kept as the "last scan"; afterwards
   it can be exported to CSV/JSON or saved as a **baseline**. Later scans of
   the same range then report new, gone and moved devices.
2. **Port scanner** – scans ports 1-1024 (or any list/range, or `all`) on one
   host and shows what is answering on each open port (SSH version, web server
   header, TLS).
3. **Service discovery** – lists what devices advertise about themselves over
   mDNS (printers, AirPlay, Chromecast, file shares…) and UPnP.
4. **Ping monitor** – continuous ping of one or more hosts with live loss,
   min/avg/max and jitter.
5. **Traceroute** – hop-by-hop route with names and latency (wraps the system
   `traceroute` / `tracepath` / `tracert`).
6. **DNS lookup** – A, AAAA, MX, TXT, PTR and other records against the system
   resolver, a chosen server, or a comparison with public resolvers.
7. **WHOIS lookup** – for a domain name: registrar, registrant (when the
   registrar publishes it), creation and expiry dates and name servers, then
   the address the name resolves to and who hosts it. For an
   IP address: the organisation that owns the block and the network (cloud or
   ISP) that operates it.
8. **My network info** – interfaces, gateway and DNS servers; on request also
   internet reachability and public IP.
9. **TLS certificate check** – subject, issuer, expiry and trust status of the
   certificate on any host and port.
10. **Wake-on-LAN** – sends a magic packet to a MAC address.
11. **Subnet calculator** – network, mask, range and host count for a CIDR,
    with optional splitting into smaller subnets.
12. **Check for updates** – see "Updating" below.

Tools that take a target accept a typed address or, on Enter, a pick from the
last scan.

### Saved data

The last scan and baselines are stored in the user data folder:
`~/.local/share/n0itall` (Linux), `~/Library/Application Support/n0itall`
(macOS) or `%APPDATA%\n0itall` (Windows). Exports are written to the current
folder.

### What contacts the outside world

Everything stays on your network except: DNS lookups in "compare" mode (sent
to 1.1.1.1, 8.8.8.8 and 9.9.9.9), the optional internet/public-IP check in
"My network info" (1.1.1.1 and api.ipify.org, asked each time), WHOIS lookups
(rdap.org and the registry or registrar it points to, WHOIS servers on port 43
as a fallback, and Team Cymru's IP-to-network service through your DNS
server; only the name or address you typed is sent), the update
check (api.github.com, at most once a day at startup; github.com when you
accept an update), and any target you point a tool at yourself.

## Requirements

- Python 3.8 or newer
- Linux, macOS or Windows

## Install

Pick your system below. Each ends with a `n0itall` command you can run from any
terminal (`@` is not usable in a command name on every platform, so the command
is spelled without it). All three use [pipx](https://pipx.pypa.io), which
installs the app in its own environment and puts the command on your PATH.

| System | Tested |
|---|---|
| Linux (Omarchy / Arch) | Yes |
| Windows | Not yet on a real machine |
| macOS | Not yet on a real machine |

### Linux (Omarchy / Arch)

Omarchy already includes Python and Git. Open a terminal and run:

1. **Install pipx:**

   ```
   sudo pacman -S --needed python-pipx
   pipx ensurepath
   ```

   Close and reopen the terminal so the PATH change takes effect.

2. **Install n0it@ll:**

   ```
   pipx install git+https://github.com/hamien/n0itall
   ```

3. **Run it:**

   ```
   n0itall
   ```

Notes for Linux:

- **Optional, better traceroute:** `sudo pacman -S --needed traceroute`.
  Without it the Traceroute tool falls back to `tracepath`, which often stops
  short of internet destinations.
- **Firewall:** if `ufw` is active, mDNS service discovery still works but UPnP
  replies are usually dropped.
- **Other distributions:** install pipx with your package manager instead
  (`sudo apt install pipx`, `sudo dnf install pipx`); steps 2 and 3 are the same.
- **Prefer uv?** `uv tool install git+https://github.com/hamien/n0itall` works
  the same way and self-updates too.
- **Uninstall:** `pipx uninstall n0itall`.

### Windows

The install steps below work in both Command Prompt and PowerShell. The tools
themselves have had little testing on Windows; please report anything that
does not work.

1. **Install Python 3.8 or newer.** Open PowerShell and run:

   ```
   winget install Python.Python.3.13
   ```

   Or download it from <https://www.python.org/downloads/windows/> and tick
   **"Add python.exe to PATH"** in the installer. Close and reopen PowerShell,
   then check it works:

   ```
   py --version
   ```

2. **Install pipx** (it puts the `n0itall` command on your PATH):

   ```
   py -m pip install --user pipx
   py -m pipx ensurepath
   ```

3. **Install n0it@ll.** This form needs no Git installed:

   ```
   py -m pipx install https://github.com/hamien/n0itall/archive/refs/heads/main.zip
   ```

4. **Close the window and open a new one.** The PATH change from step 2 only
   reaches windows opened after it, so `pipx` and `n0itall` are "not
   recognized" until you do this.

5. **Run it:**

   ```
   n0itall
   ```

Notes for Windows:

- Use **Windows Terminal** (the default on Windows 11) for correct colours and
  line-drawing characters.
- If Windows Defender Firewall asks whether to allow Python on the network,
  allow it for **private networks**; otherwise scans, service discovery and
  Wake-on-LAN may see nothing.
- No administrator rights are needed to install or run.
- **Updating:** when the app reports a new version it prints an install
  command instead of updating itself, because Windows cannot replace a running
  program. Quit n0it@ll, paste that command into PowerShell, then start it
  again.
- **Without pipx:** `py -m pip install --user https://github.com/hamien/n0itall/archive/refs/heads/main.zip`
  then run it with `py -m n0itall`.
- **Uninstall:** `pipx uninstall n0itall`.

### macOS

macOS support is written but has not yet been tested on a real Mac; please
report anything that does not work.

1. **Install Homebrew** if you do not have it (check with `brew --version`).
   Follow the one-line installer at <https://brew.sh>.

2. **Install pipx.** Open Terminal and run:

   ```
   brew install pipx
   pipx ensurepath
   ```

   Close and reopen Terminal so the PATH change takes effect.

3. **Install n0it@ll.** This form needs no Git installed:

   ```
   pipx install https://github.com/hamien/n0itall/archive/refs/heads/main.zip
   ```

4. **Run it:**

   ```
   n0itall
   ```

Notes for macOS:

- **Local Network permission:** the first scan may trigger a prompt asking
  whether your terminal app may find devices on the local network. Allow it,
  or scans and service discovery will find nothing. It can be changed later
  under System Settings > Privacy & Security > Local Network.
- **Without Homebrew:** run `xcode-select --install` to get Python, then
  `python3 -m pip install --user pipx` and `python3 -m pipx ensurepath`, and
  continue from step 3.
- **Updating:** the app updates itself when you accept a new version.
- **Uninstall:** `pipx uninstall n0itall`.

### From a wheel file (no GitHub access needed)

Build once on any machine, then copy the `.whl` from `dist/` to the target machine:

```
uv build            # or: python -m build
pipx install n0itall-0.3.1-py3-none-any.whl
```

Plain pip works too: `python -m pip install n0itall-0.3.1-py3-none-any.whl`
(on Windows: `py -m pip install ...`).

### Without installing

```
git clone https://github.com/hamien/n0itall
cd n0itall
python3 -m n0itall        # Windows: py -m n0itall
```

On Linux/macOS the checkout can also be run as `./n0it@ll`.

## Run

```
n0itall
```

## Updating

At startup, at most once every 24 hours, n0it@ll asks GitHub whether a newer
tagged release exists. If so it shows the new version and asks before
installing anything; on yes it reinstalls itself the same way it was installed
(pipx, uv or pip) and restarts. "Check for updates" in the menu does the same
on demand.

- Set `N0ITALL_NO_UPDATE_CHECK=1` to turn the startup check off. It is also
  skipped when input is piped in.
- Windows cannot replace a running program, so there the app prints the
  install command to run after quitting.
- A source checkout is never changed; update it with `git pull`.
- The check needs the GitHub repository to be publicly readable.

### Publishing a release

1. Bump the version in both `pyproject.toml` and `n0itall/__init__.py`.
2. Commit and push.
3. Tag it and push the tag: `git tag v0.4.0 && git push --tags`.

Only tags of the form `vX.Y.Z` are offered as updates; ordinary pushes to
`main` are not.

## Platform notes

- Host discovery uses the system `ping` plus the ARP table (`ip` on Linux,
  `ifconfig`/`arp` on macOS, PowerShell/`arp` on Windows).
- MAC addresses and vendors only appear for hosts on a network the machine is
  directly attached to.
- Service discovery: UPnP replies arrive as unsolicited UDP, so a host
  firewall may hide them; mDNS results are not affected.
- Linux: install `traceroute` for better results than the `tracepath` fallback.
- Windows: allow Python through the firewall prompt if one appears, and use
  Windows Terminal for the best colour rendering.
- Set `NO_COLOR=1` to disable colours.
