"""Full LAN host scanner (the Attack tab's "Scan network" button).

This is real reconnaissance, not a cheat: it does what nmap/arp-scan do — find which
hosts are alive on the network you're connected to. No root needed.

Method (no admin required):
  1. Ping every address in the local /24 (a quick sweep). Each reply makes the OS
     remember that host's hardware (MAC) address.
  2. Read the OS ARP table (`arp -a`) and list every IP -> MAC we learned.

The parsing helpers are pure and unit-tested; the sweep just calls the system `ping`.
Authorized / educational use only.
"""
from __future__ import annotations

import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

_ARP_LINE = re.compile(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+)")


def normalize_mac(mac: str) -> str:
    """macOS prints MACs without leading zeros (a:b:c:1:2:3) — pad to aa:bb:cc:01:02:03."""
    return ":".join(p.zfill(2) for p in mac.lower().split(":"))


def parse_arp_table(text: str) -> dict:
    """Parse `arp -a` output into {ip: mac}, dropping broadcast/incomplete entries."""
    out = {}
    for line in text.splitlines():
        m = _ARP_LINE.search(line)
        if not m:
            continue
        ip, mac = m.group(1), m.group(2).lower()
        if mac in ("ff:ff:ff:ff:ff:ff",) or "incomplete" in line:
            continue
        out[ip] = normalize_mac(mac)
    return out


def get_default_iface() -> str:
    """Best-effort name of the active network interface (usually en0 on a Mac)."""
    try:
        out = subprocess.run(["route", "-n", "get", "default"],
                             capture_output=True, text=True, timeout=3).stdout
        m = re.search(r"interface:\s*(\S+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return "en0"


def get_local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def subnet_hosts(local_ip: str):
    """Every host address in this /24 except the .0 and .255 ends."""
    prefix = ".".join(local_ip.split(".")[:3])
    return [f"{prefix}.{i}" for i in range(1, 255)]


def _ping(ip: str) -> None:
    try:
        # -c 1: one packet. -W 250: wait only 250ms for a reply (macOS flag is in
        # milliseconds), so a dead address returns almost instantly instead of hanging.
        # -t 1: hard 1s cap. -n: no reverse-DNS, so no slow name lookups.
        subprocess.run(["ping", "-c", "1", "-W", "250", "-t", "1", "-n", ip],
                       capture_output=True, timeout=1.5)
    except Exception:
        pass


def scan_network(local_ip: str = None, workers: int = 254) -> list:
    """Return [{'ip','mac'}] for every reachable host on this /24 (excluding us).

    All 254 addresses are pinged at once (one worker each), so the sweep finishes in
    roughly one reply-timeout (~0.3-0.5s) instead of several sequential waves.
    """
    local_ip = local_ip or get_local_ip()
    hosts = subnet_hosts(local_ip)
    with ThreadPoolExecutor(max_workers=min(workers, len(hosts) or 1)) as ex:
        list(ex.map(_ping, hosts))
    # -n: numeric only. Without it, `arp -a` does a slow reverse-DNS lookup on EVERY
    # entry, which can take 20+ seconds on a busy network — the real cause of slow scans.
    arp_out = subprocess.run(["arp", "-an"], capture_output=True, text=True).stdout
    table = parse_arp_table(arp_out)
    devices = [{"ip": ip, "mac": mac} for ip, mac in table.items()
               if ip != local_ip and not ip.endswith(".255")]
    devices.sort(key=lambda d: tuple(int(x) for x in d["ip"].split(".")))
    return devices
