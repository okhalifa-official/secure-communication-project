"""Logic-level tests for core/attack_session.py wiring (Task 8).

AttackSession.__init__ opens sockets, LAN discovery and an audio speaker, so it
is NEVER constructed normally here. Each test builds a bare instance with
``AttackSession.__new__(AttackSession)`` and sets only the attributes the method
under test touches, OR calls a factored pure-logic helper directly. The cipher
is a toy deterministic double injected into crypto._block_encryptor (mirroring
tests/test_attack.py), so no real AES/DES/RSA primitive is needed.
"""
import base64
import hashlib
import json
import queue
import struct

import pytest

from core.attack_session import AttackSession, RELAY
from core.net import sim_network
from core.net.audio_io import BYTES_PER_PACKET, HEADER
from core.objectives import attack, crypto, voice


# -------------------------------------------------------------------- doubles
def _toy_block(algo, key):
    """Deterministic, key-dependent, length-preserving block "cipher" (as in
    tests/test_attack.py): a keyed SHA-256 PRF so CTR still round-trips."""
    def enc(block):
        out = bytearray()
        counter = 0
        while len(out) < len(block):
            out += hashlib.sha256(
                bytes(key) + bytes(block) + counter.to_bytes(4, "big")
            ).digest()
            counter += 1
        return bytes(out[:len(block)])
    return enc


@pytest.fixture
def toy_cipher(monkeypatch):
    monkeypatch.setattr(crypto, "_block_encryptor", _toy_block)


@pytest.fixture(autouse=True)
def _reset_state():
    crypto.clear_session_key()
    crypto.set_algorithm("AES")
    crypto.set_call_salt(b"")
    yield
    crypto.clear_session_key()
    crypto.set_algorithm("AES")
    crypto.set_call_salt(b"")


class FakeChannel:
    """Minimal control-channel stand-in: records sends, tracks close."""

    def __init__(self, peer_ip="10.0.0.9"):
        self.peer_ip = peer_ip
        self.sent = []
        self.closed = False

    def send_json(self, obj):
        self.sent.append(obj)

    def close(self):
        self.closed = True


def _silence_pcm():
    return struct.pack(f"<{BYTES_PER_PACKET // 2}h", *([0] * (BYTES_PER_PACKET // 2)))


# =========================================================================
# MUST #1 -- run_key_spoof consumes a SpoofResult (no TypeError)
# =========================================================================
def test_run_key_spoof_consumes_spoofresult(monkeypatch):
    result = attack.SpoofResult(key_a=b"A" * 16, key_b=b"B" * 16, algo="DES",
                                salt_a=b"a" * 8, salt_b=b"b" * 8)
    monkeypatch.setattr(attack, "spoof_key_during_handshake",
                        lambda v, t: result)
    # run_key_spoof_on now proxies the handshake on each leg before the key
    # spoof; stub it so this unit test stays focused on SpoofResult consumption.
    from core import attack_session as AS
    handshakes = []
    monkeypatch.setattr(AS.connection, "perform_handshake",
                        lambda ch, is_initiator, local_name: handshakes.append(is_initiator))

    obj = AttackSession.__new__(AttackSession)
    obj.spoof_name = "Bob"
    obj._keys = {"victim->target": None, "target->victim": None}
    obj._salts = {"victim->target": None, "target->victim": None}
    obj._spoof_algo = "AES"
    obj.spoof = None

    out = obj.run_key_spoof_on(object(), object(), "Alice")  # must NOT raise

    # both legs' handshakes run first: responder toward victim, initiator toward target
    assert handshakes == [False, True]

    assert out is result
    assert obj.spoof is result
    assert obj._keys == {"victim->target": b"A" * 16, "target->victim": b"B" * 16}
    assert obj._salts == {"victim->target": b"a" * 8, "target->victim": b"b" * 8}
    assert obj._spoof_algo == "DES"


# =========================================================================
# MUST #4 -- per-direction key/salt mapping for the transparent relay
# =========================================================================
def test_transparent_relay_direction_mapping():
    obj = AttackSession.__new__(AttackSession)
    result = attack.SpoofResult(key_a=b"A" * 16, key_b=b"B" * 16, algo="AES",
                                salt_a=b"a" * 8, salt_b=b"b" * 8)
    obj._keys = {"victim->target": result.key_a, "target->victim": result.key_b}
    obj._salts = {"victim->target": result.salt_a, "target->victim": result.salt_b}

    # victim->target: IN key_a/salt_a, OUT key_b/salt_b
    assert obj._relay_keys("victim->target") == (b"A" * 16, b"B" * 16,
                                                 b"a" * 8, b"b" * 8)
    # target->victim: IN key_b/salt_b, OUT key_a/salt_a
    assert obj._relay_keys("target->victim") == (b"B" * 16, b"A" * 16,
                                                 b"b" * 8, b"a" * 8)


def test_relay_tap_passthrough_with_equal_keys(toy_cipher):
    """With one shared key per leg equal on both sides, the recipient hears the
    sender's real voice (transparent relay)."""
    obj = AttackSession.__new__(AttackSession)
    obj.mode = RELAY
    obj.intercepted = 0
    from collections import deque
    obj._captured = deque(maxlen=10)
    key = crypto.generate_key("hunter2", "AES")
    salt = b"\x09" * 8
    obj.spoof = attack.SpoofResult(key, key, "AES", salt, salt)
    obj._keys = {"victim->target": key, "target->victim": key}
    obj._salts = {"victim->target": salt, "target->victim": salt}
    obj._spoof_algo = "AES"

    pcm = _silence_pcm()
    packet = crypto.encrypt_with(voice.packetize(pcm, 7), key, "AES", salt)
    out = obj.tap(packet, "victim->target")

    recovered = crypto.decrypt_with(out, key, "AES", salt)
    seq, out_pcm = voice.depacketize(recovered)
    assert seq == 7 and out_pcm == pcm


def test_relay_tap_without_spoof_forwards_unchanged():
    obj = AttackSession.__new__(AttackSession)
    obj.mode = RELAY
    obj.intercepted = 0
    from collections import deque
    obj._captured = deque(maxlen=10)
    obj.spoof = None
    assert obj.tap(b"rawbytes", "victim->target") == b"rawbytes"


# =========================================================================
# MUST #2 -- passive _listen decrypts with the OBSERVED algo/salt
# =========================================================================
def test_listen_decrypts_with_observed_salt(toy_cipher):
    obj = AttackSession.__new__(AttackSession)
    key = crypto.generate_key("hunter2", "AES")
    salt = b"\x09" * 8
    obj.spoof = None                          # brute-force / manual key path
    obj.attacker_key = key
    obj.observed_algo = "AES"
    obj.observed_salt = salt
    obj.decoded_ok = 0
    enqueued = []
    obj._enqueue = lambda pcm: enqueued.append(pcm)

    pcm = _silence_pcm()
    packet = crypto.encrypt_with(voice.packetize(pcm, 7), key, "AES", salt)
    obj._listen(packet, "victim->target")

    assert obj.decoded_ok == 1
    assert enqueued == [pcm]


def test_listen_wrong_salt_is_noise_not_decoded(toy_cipher):
    """Right key but a salt the attacker never observed -> keystream differs ->
    output is still header+payload sized, but does NOT match the sender's PCM."""
    obj = AttackSession.__new__(AttackSession)
    key = crypto.generate_key("hunter2", "AES")
    obj.spoof = None                          # brute-force / manual key path
    obj.attacker_key = key
    obj.observed_algo = "AES"
    obj.observed_salt = b"\x00" * 8          # wrong salt
    obj.decoded_ok = 0
    enqueued = []
    obj._enqueue = lambda pcm: enqueued.append(pcm)

    pcm = _silence_pcm()
    packet = crypto.encrypt_with(voice.packetize(pcm, 7), key, "AES", b"\x09" * 8)
    obj._listen(packet, "victim->target")

    # It is still "decoded" (right size) but the PCM is garbage, not the real one.
    assert obj.decoded_ok == 1
    assert enqueued and enqueued[0] != pcm


def test_listen_uses_spoof_keys_when_armed(toy_cipher):
    """After a 4g key-spoof, passive listen decrypts each direction with THAT
    leg's spoofed key/salt (self._keys/_salts), ignoring the attacker key -- so
    the strong-key eavesdrop plays the real voice. The per-direction key must be
    the one that DECRYPTS a packet travelling in that direction (same IN key the
    transparent relay uses)."""
    obj = AttackSession.__new__(AttackSession)
    key_a = crypto.generate_key("victim-leg", "AES")   # victim leg
    key_b = crypto.generate_key("target-leg", "AES")   # target leg
    salt_a = b"\x0a" * 8
    salt_b = b"\x0b" * 8
    obj.spoof = attack.SpoofResult(key_a, key_b, "AES", salt_a, salt_b)
    obj._keys = {"victim->target": key_a, "target->victim": key_b}
    obj._salts = {"victim->target": salt_a, "target->victim": salt_b}
    obj._spoof_algo = "AES"
    # attacker key is empty/wrong -- it must be IGNORED while a spoof is held
    obj.attacker_key = b""
    obj.observed_algo = "AES"
    obj.observed_salt = b""
    obj.decoded_ok = 0
    enqueued = []
    obj._enqueue = lambda pcm: enqueued.append(pcm)

    pcm = _silence_pcm()
    # a victim->target packet is encrypted by the victim with the victim-leg key
    packet_vt = crypto.encrypt_with(voice.packetize(pcm, 7), key_a, "AES", salt_a)
    obj._listen(packet_vt, "victim->target")
    assert obj.decoded_ok == 1
    assert enqueued == [pcm]

    # a target->victim packet is encrypted by the target with the target-leg key
    packet_tv = crypto.encrypt_with(voice.packetize(pcm, 8), key_b, "AES", salt_b)
    obj._listen(packet_tv, "target->victim")
    assert obj.decoded_ok == 2
    assert enqueued == [pcm, pcm]


# =========================================================================
# MUST #3 -- observe algo+salt off the relayed control channel
# =========================================================================
def test_control_relay_observes_algo_salt():
    obj = AttackSession.__new__(AttackSession)
    obj.observed_algo = "AES"
    obj.observed_salt = b""

    salt = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    frame = json.dumps({
        "enc_key": "irrelevant",
        "algo": "DES",
        "salt": base64.b64encode(salt).decode(),
    }).encode("utf-8")

    obj._observe_control(frame)

    assert obj.observed_algo == "DES"
    assert obj.observed_salt == salt
    assert crypto.get_algorithm() == "DES"          # globals updated for brute force
    assert crypto.get_call_salt() == salt


def test_control_relay_ignores_non_json_frames():
    obj = AttackSession.__new__(AttackSession)
    obj.observed_algo = "AES"
    obj.observed_salt = b""
    obj._observe_control(b"\x00\x01\x02 not json at all")
    obj._observe_control(json.dumps({"type": "bye"}).encode("utf-8"))  # JSON, no algo
    assert obj.observed_algo == "AES"
    assert obj.observed_salt == b""


# =========================================================================
# MUST #5 -- network-join gate blocks the relay until cracked
# =========================================================================
def test_relay_gate_blocks_until_joined():
    obj = AttackSession.__new__(AttackSession)
    obj.events = queue.Queue()
    obj.joined = False
    obj.sim_network = sim_network.SimNetwork("1234")   # a wordlist password

    ch = FakeChannel()
    assert obj._check_join_gate(ch) is True            # blocked
    assert ch.closed is True
    assert ch.sent and ch.sent[0]["type"] == "reject"

    pw = obj.crack_network()
    assert pw == "1234"
    assert obj.joined is True

    ch2 = FakeChannel()
    assert obj._check_join_gate(ch2) is False           # now allowed
    assert ch2.closed is False


def test_crack_network_strong_password_stays_out():
    obj = AttackSession.__new__(AttackSession)
    obj.events = queue.Queue()
    obj.joined = False
    obj.sim_network = sim_network.SimNetwork("S3cret-not-in-list!")
    assert obj.crack_network() is None
    assert obj.joined is False


def test_set_network_password_resets_joined():
    obj = AttackSession.__new__(AttackSession)
    obj.joined = True
    obj.set_network_password("newpass")
    assert obj.joined is False
    assert obj.sim_network.attempt_join("newpass") is True
