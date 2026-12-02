"""The ARP-MITM control-channel sniff: pulling the clear algo + salt out of a
length-prefixed key-exchange frame so a brute force uses the right parameters."""

import base64
import json
import struct

from core.attack_session import AttackSession
from core.objectives import crypto


def _frame(obj):
    body = json.dumps(obj).encode()
    return struct.pack("!I", len(body)) + body          # how transport sends it


def test_unframe_extracts_length_prefixed_body():
    body = b'{"algo": "AES"}'
    payload = struct.pack("!I", len(body)) + body
    frames = AttackSession._unframe(payload)
    assert body in frames


def test_sniffed_control_recovers_algo_and_salt():
    a = AttackSession.__new__(AttackSession)             # no network setup
    a.observed_algo, a.observed_salt = "AES", b""
    salt = bytes(range(8))
    frame = _frame({"enc_key": base64.b64encode(b"k" * 128).decode(),
                    "algo": "DES",
                    "salt": base64.b64encode(salt).decode()})
    try:
        a._observe_sniffed_control(frame)
        assert a.observed_algo == "DES"
        assert a.observed_salt == salt
    finally:
        crypto.set_algorithm("AES")                      # don't leak global state
        crypto.set_call_salt(b"")


def test_sniffed_control_ignores_non_keyexchange_traffic():
    a = AttackSession.__new__(AttackSession)
    a.observed_algo, a.observed_salt = "AES", b""
    a._observe_sniffed_control(b"\x00\x00\x00\x04junk not a frame at all")
    assert a.observed_algo == "AES" and a.observed_salt == b""
