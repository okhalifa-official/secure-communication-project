"""
Finding other devices on the local network (UDP multicast).

A device that is "ready to pair" sends a small announcement every second:

    {"app": "secure-voice", "type": "hello", "id": ..., "name": ..., "port": <control TCP port>}

Every running app listens for these and keeps a list of devices heard from
recently. When a device stops being visible it sends {"type": "leave"}.
"""

import json
import socket
import struct
import threading
import time

APP_ID = "secure-voice"
MCAST_GROUP = "239.255.42.99"
MCAST_PORT = 50000
BEACON_INTERVAL = 1.0   # seconds between announcements
EXPIRY = 4.0            # forget a device not heard from for this long


class Discovery:
    def __init__(self, instance_id):
        self.instance_id = instance_id
        self._advert = None     # {"name", "port"} while visible
        self._seen = {}         # id -> {"id", "name", "ip", "port", "last_seen"}
        self._lock = threading.Lock()
        self._running = threading.Event()

        self._rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        self._rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            # lets several copies of the app run on one machine
            self._rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        self._rx.bind(("", MCAST_PORT))
        mreq = struct.pack("4s4s", socket.inet_aton(MCAST_GROUP), socket.inet_aton("0.0.0.0"))
        self._rx.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        self._rx.settimeout(0.5)

        self._tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        self._tx.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        self._tx.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)

    def start(self):
        self._running.set()
        threading.Thread(target=self._listen_loop, daemon=True).start()
        threading.Thread(target=self._beacon_loop, daemon=True).start()

    def close(self):
        self.stop_advertising()
        self._running.clear()
        self._rx.close()
        self._tx.close()

    # ---- being visible ----

    def advertise(self, name, port):
        with self._lock:
            self._advert = {"name": name, "port": port}
        self._send_hello()

    def stop_advertising(self):
        with self._lock:
            was_visible = self._advert is not None
            self._advert = None
        if was_visible:
            self._send({"app": APP_ID, "type": "leave", "id": self.instance_id})

    def _beacon_loop(self):
        while self._running.is_set():
            self._send_hello()
            time.sleep(BEACON_INTERVAL)

    def _send_hello(self):
        with self._lock:
            advert = self._advert
        if advert is not None:
            self._send({"app": APP_ID, "type": "hello", "id": self.instance_id, **advert})

    def _send(self, msg):
        try:
            self._tx.sendto(json.dumps(msg).encode(), (MCAST_GROUP, MCAST_PORT))
        except OSError:
            pass  # no network right now

    # ---- seeing others ----

    def _listen_loop(self):
        while self._running.is_set():
            try:
                data, (ip, _) = self._rx.recvfrom(2048)
                msg = json.loads(data)
            except socket.timeout:
                continue
            except OSError:
                break
            except ValueError:
                continue

            if not isinstance(msg, dict) or msg.get("app") != APP_ID:
                continue
            peer_id = msg.get("id")
            if not peer_id or peer_id == self.instance_id:
                continue

            with self._lock:
                if msg.get("type") == "leave":
                    self._seen.pop(peer_id, None)
                elif msg.get("type") == "hello" and isinstance(msg.get("port"), int):
                    self._seen[peer_id] = {
                        "id": peer_id,
                        "name": str(msg.get("name", "Unknown"))[:64],
                        "ip": ip,
                        "port": msg["port"],
                        "last_seen": time.monotonic(),
                    }

    def peers(self):
        """Devices currently visible, sorted by name."""
        now = time.monotonic()
        with self._lock:
            for peer_id in [p for p, info in self._seen.items() if now - info["last_seen"] > EXPIRY]:
                del self._seen[peer_id]
            return sorted(self._seen.values(), key=lambda p: (p["name"].lower(), p["ip"]))


class CombinedDiscovery:
    """Discovery that runs BOTH transports at once and merges their peers:

      * the raw UDP-multicast beacon above (Python <-> Python), and
      * Bonjour / mDNS (core/net/bonjour.py), which the iOS/iPadOS endpoints
        use because they can't do raw multicast without Apple's entitlement.

    Same interface as Discovery (start / advertise / stop_advertising /
    peers / close), so it's a drop-in replacement. Bonjour degrades to a
    no-op if the `zeroconf` package isn't installed, leaving multicast
    working on its own.
    """

    def __init__(self, instance_id):
        from core.net.bonjour import BonjourDiscovery
        self.instance_id = instance_id
        self._multicast = Discovery(instance_id)
        self._bonjour = BonjourDiscovery(instance_id)

    def start(self):
        self._multicast.start()
        try:
            self._bonjour.start()
        except Exception:
            pass

    def advertise(self, name, port):
        self._multicast.advertise(name, port)
        try:
            self._bonjour.advertise(name, port)
        except Exception:
            pass

    def stop_advertising(self):
        self._multicast.stop_advertising()
        try:
            self._bonjour.stop_advertising()
        except Exception:
            pass

    def peers(self):
        merged = {}
        for p in self._multicast.peers():
            merged[p["id"]] = p
        try:
            for p in self._bonjour.peers():
                merged.setdefault(p["id"], dict(p, last_seen=time.monotonic()))
        except Exception:
            pass
        return sorted(merged.values(), key=lambda p: (p["name"].lower(), p["ip"]))

    def close(self):
        self._multicast.close()
        try:
            self._bonjour.close()
        except Exception:
            pass
