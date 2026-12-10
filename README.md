# n0it@ll

A simple terminal networking toolkit. Pure Python, no dependencies, no root/admin needed.

## Tools

- **Local network scanner** – sweeps your current LAN or any other range and
  lists each live host's IP, MAC, open common ports, device name, vendor,
  ping time and TTL. An optional text filter shows only rows whose name or
  vendor contains the text.

## Requirements

- Python 3.8 or newer
- Linux, macOS or Windows

## Install

The command installed is `n0itall` (`@` is not usable in a command name on every platform).

### From GitHub (needs access to this private repo)

With [pipx](https://pipx.pypa.io) (recommended) or [uv](https://docs.astral.sh/uv/):

```
pipx install git+https://github.com/hamien/n0itall
uv tool install git+https://github.com/hamien/n0itall
```

### From a wheel file (no GitHub access needed)

Build once on any machine, then copy the `.whl` from `dist/` to the target machine:

```
uv build            # or: python -m build
pipx install n0itall-0.1.0-py3-none-any.whl
```

Plain pip works too: `python -m pip install n0itall-0.1.0-py3-none-any.whl`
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

## Platform notes

- Host discovery uses the system `ping` plus the ARP table (`ip` on Linux,
  `ifconfig`/`arp` on macOS, PowerShell/`arp` on Windows).
- MAC addresses and vendors only appear for hosts on a network the machine is
  directly attached to.
- Windows: allow Python through the firewall prompt if one appears, and use
  Windows Terminal for the best colour rendering.
- Set `NO_COLOR=1` to disable colours.
