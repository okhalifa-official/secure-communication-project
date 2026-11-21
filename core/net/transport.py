"""
Control connection between two devices (TCP).

Messages are length-prefixed: 4-byte big-endian length, then the payload.
The app uses it for JSON control messages:

    caller -> callee   {"type": "request", "name": ..., "audio_port": ...}
    callee -> caller   {"type": "accept", "audio_port": ...}
                    or {"type": "reject", "reason": ...}
    (both call secure_channel.setup() here, with this Channel)
    either side        {"type": "bye"}
"""

import json
import socket
import struct

_LENGTH = struct.Struct("!I")
MAX_MESSAGE = 1 << 20


class Channel:
    """Reliable, message-framed connection to the peer."""

    def __init__(self, sock):
        self.sock = sock
        self.peer_ip = sock.getpeername()[0]

    def send_bytes(self, data: bytes):
        self.sock.sendall(_LENGTH.pack(len(data)) + data)

    def recv_bytes(self) -> bytes:
        (length,) = _LENGTH.unpack(self._recv_exact(_LENGTH.size))
        if length > MAX_MESSAGE:
            raise ConnectionError("message too large")
        return self._recv_exact(length)

    def send_json(self, obj):
        self.send_bytes(json.dumps(obj).encode())

    def recv_json(self) -> dict:
        msg = json.loads(self.recv_bytes())
        if not isinstance(msg, dict):
            raise ValueError("bad message")
        return msg

    def _recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("peer disconnected")
            buf += chunk
        return bytes(buf)

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
