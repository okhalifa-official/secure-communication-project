"""
A tiny thread-safe trace bus for the live activity log.

Plumbing code (key exchange, the CTR voice path, the call state machine, the
attacker) calls trace.emit(category, message) at each meaningful step, with the
REAL values involved -- key bytes, RSA modulus, counters, salts. The UI drains
these on the Tk thread and prints them in the right-hand "LIVE LOG" sidebar, so
you can watch and explain exactly what the app is doing as it does it.

This module is deliberately dependency-free (stdlib only) and safe to import
from anywhere, including headless tests: emit() just enqueues a tuple. If no UI
ever drains the queue it simply grows a little; call reset() between runs.
"""

import queue
import time

# category tags (the UI colours lines by these)
SYSTEM = "SYSTEM"
NET = "NET"
KEX = "KEX"        # RSA key exchange
KEY = "KEY"        # session-key lifecycle
CIPHER = "CIPHER"  # algorithm selection
VOICE = "VOICE"    # per-packet CTR detail (throttled)
ATTACK = "ATTACK"

# worker threads -> UI. Each item is (hh:mm:ss, category, message).
EVENTS = queue.Queue()


def emit(category, message):
    """Record one trace line. Safe to call from any thread."""
    EVENTS.put((time.strftime("%H:%M:%S"), category, message))


def reset():
    """Drop any queued lines (used when a fresh run starts)."""
    try:
        while True:
            EVENTS.get_nowait()
    except queue.Empty:
        pass


# -------------------------------------------------------------------- helpers

def hx(data, limit=10):
    """Hex-format bytes for the log, truncating long blobs so lines stay short.

    b"\\x01\\x02..."  ->  "0x0102…(+6B)"
    """
    b = bytes(data)
    head = b[:limit].hex()
    if len(b) > limit:
        return f"0x{head}…(+{len(b) - limit}B)"
    return f"0x{head}"


def hx_int(value, limit_bytes=10):
    """Hex-format a (possibly huge) integer like an RSA modulus, truncated."""
    width = (value.bit_length() + 7) // 8
    full = value.to_bytes(width, "big") if width else b"\x00"
    return f"{hx(full, limit_bytes)} ({value.bit_length()}-bit)"


def fingerprint(key):
    """The same 16-hex key fingerprint the Encryption view shows."""
    import hashlib
    return hashlib.sha256(bytes(key)).hexdigest()[:16]
