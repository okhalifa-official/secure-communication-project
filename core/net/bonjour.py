"""
Bonjour / mDNS discovery -- cross-platform with the iOS/iPadOS app.

iOS cannot use raw UDP multicast without Apple's multicast entitlement, so all
three apps (iPhone, iPad, this macOS app) discover each other over standard
Bonjour (mDNS) instead. Shared contract (see ios/PROTOCOL.md):

    service type : _securecomm._tcp.local.
    port         : this device's control TCP port (used for call setup)
    TXT records  : id=<uuid hex>, name=<display name>
    a peer       : any resolved service whose TXT id != our own id

Implemented with the `zeroconf` package, which speaks the same mDNS as Apple
Bonjour, so Python and iOS see each other. If `zeroconf` isn't installed this
degrades to a no-op (peers() -> []), so the app still runs and the raw-multicast
discovery (core/net/discovery.py, Python<->Python) keeps working.
"""
from __future__ import annotations

import socket
import threading

SERVICE_TYPE = "_securecomm._tcp.local."

try:
    from zeroconf import ServiceBrowser, ServiceInfo, Zeroconf
    _ZC_OK = True
except Exception:   # not installed, or import failure in a frozen bundle
    ServiceBrowser = ServiceInfo = Zeroconf = None
    _ZC_OK = False


def _local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


class BonjourDiscovery:
    """Same interface as core.net.discovery.Discovery (start / advertise /
    stop_advertising / peers / close), backed by Bonjour. No-op if zeroconf
    is unavailable."""

    def __init__(self, instance_id: str):
        self.instance_id = instance_id
        self._zc = None
        self._browser = None
        self._info = None                 # our registered ServiceInfo
        self._lock = threading.Lock()
        self._seen = {}                   # service-name -> {id, name, ip, port}

    # -------------------------------------------------------------- lifecycle
    def start(self):
        if not _ZC_OK or self._zc is not None:
            return
        try:
            self._zc = Zeroconf()
            # the browser calls our listener methods on its own thread
            self._browser = ServiceBrowser(self._zc, SERVICE_TYPE, self)
        except Exception:
            self._zc = None

    def advertise(self, name: str, port: int):
        if not _ZC_OK:
            return
        if self._zc is None:
            self.start()
        if self._zc is None:
            return
        try:
            # instance name must be unique on the network; suffix with our id
            inst = f"{name} [{self.instance_id[:6]}].{SERVICE_TYPE}"
            info = ServiceInfo(
                SERVICE_TYPE,
                inst,
                addresses=[socket.inet_aton(_local_ip())],
                port=int(port),
                properties={b"id": self.instance_id.encode(), b"name": name.encode()},
            )
            if self._info is not None:
                try:
                    self._zc.unregister_service(self._info)
                except Exception:
                    pass
            self._zc.register_service(info, allow_name_change=True)
            self._info = info
        except Exception:
            pass

    def stop_advertising(self):
        if self._zc is not None and self._info is not None:
            try:
                self._zc.unregister_service(self._info)
            except Exception:
                pass
        self._info = None

    def peers(self):
        with self._lock:
            return sorted(self._seen.values(),
                          key=lambda p: (p["name"].lower(), p["ip"]))

    def close(self):
        self.stop_advertising()
        if self._zc is not None:
            try:
                self._zc.close()
            except Exception:
                pass
        self._zc = None
        self._browser = None

    # ------------------------------------------- ServiceBrowser listener hooks
    # (zeroconf calls add/update/remove_service on the browser thread)
    def add_service(self, zc, type_, name):
        self._resolve(zc, type_, name)

    def update_service(self, zc, type_, name):
        self._resolve(zc, type_, name)

    def remove_service(self, zc, type_, name):
        with self._lock:
            self._seen.pop(name, None)

    def _resolve(self, zc, type_, name):
        try:
            info = zc.get_service_info(type_, name, timeout=2000)
        except Exception:
            info = None
        if info is None:
            return
        props = info.properties or {}
        peer_id = props.get(b"id")
        peer_id = peer_id.decode("utf-8", "ignore") if peer_id else None
        if not peer_id or peer_id == self.instance_id:
            return            # not one of ours, or it's us
        disp = props.get(b"name")
        disp = disp.decode("utf-8", "ignore") if disp else name.split(".")[0]
        ips = []
        try:
            ips = info.parsed_addresses()      # IPv4/IPv6 strings
        except Exception:
            pass
        ip = next((a for a in ips if ":" not in a), ips[0] if ips else None)
        if not ip:
            return
        with self._lock:
            self._seen[name] = {"id": peer_id, "name": disp[:64],
                                "ip": ip, "port": int(info.port or 0)}
