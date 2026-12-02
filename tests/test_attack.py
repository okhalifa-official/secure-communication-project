"""Objective 4 attack logic -- transparent relay, brute force, RSA key-spoof.

No real crypto library is used. A toy, deterministic block "cipher" is injected
into crypto._block_encryptor so crypto.encrypt_with / decrypt_with run in CTR
mode over it, and a toy inverse RSA pair is monkeypatched for the key-spoof
handshake (mirroring tests/test_exchange.py).
"""
import array
import base64
import hashlib
import queue
import struct

import pytest

from core.objectives import attack, crypto, voice

PAYLOAD = 640          # bytes of PCM per packet
HEADER = 4             # clear sequence-number header


# -------------------------------------------------------------------- doubles
def _toy_block(algo, key):
    """A deterministic, key-dependent, length-preserving block "cipher".

    A keyed SHA-256 PRF (stdlib hash, not a real block cipher): the output
    depends on the whole input block and the key with good diffusion, so the
    WRONG key yields a keystream uncorrelated with the right one and decrypting
    with it turns smooth PCM into ~white noise -- exactly what the brute-force
    plausibility test needs to reject. CTR is XOR, so it still round-trips.
    """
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


def _install_toy_rsa(monkeypatch, n):
    monkeypatch.setattr(crypto, "rsa_generate_keypair",
                        lambda bits=1024: ((1, n), (1, n)))
    monkeypatch.setattr(crypto, "rsa_encrypt", lambda data, pub: bytes(data))
    monkeypatch.setattr(crypto, "rsa_decrypt", lambda ct, priv: bytes(ct))


@pytest.fixture
def toy_rsa(monkeypatch):
    _install_toy_rsa(monkeypatch, 2 ** 200)


@pytest.fixture(autouse=True)
def _reset_state():
    crypto.clear_session_key()
    crypto.set_algorithm("AES")
    crypto.set_call_salt(b"")
    yield
    crypto.clear_session_key()
    crypto.set_algorithm("AES")
    crypto.set_call_salt(b"")


class ScriptedChannel:
    """A control channel with a pre-loaded inbox; captures everything sent."""

    def __init__(self):
        self.inbox = queue.Queue()
        self.sent = []

    def send_json(self, obj):
        self.sent.append(obj)

    def recv_json(self):
        return self.inbox.get(timeout=5)

    def send_bytes(self, b):
        self.sent.append(b)

    def recv_bytes(self):
        return self.inbox.get(timeout=5)


# -------------------------------------------------------------------- helpers
def _smooth_pcm(n_samples=PAYLOAD // 2, start=0):
    """Speech-like, smooth PCM: a slow ramp (tiny adjacent differences)."""
    samples = [((start + i) % 400) - 200 for i in range(n_samples)]
    return struct.pack(f"<{n_samples}h", *samples)


# =========================================================================
# relay_message -- transparent active relay
# =========================================================================
def test_relay_same_key_is_passthrough(toy_cipher):
    key = crypto.generate_key("hunter2", "AES")
    salt = b"\x09" * 8
    pcm = _smooth_pcm(start=5)
    packet = crypto.encrypt_with(voice.packetize(pcm, 7), key, "AES", salt)

    relayed = attack.relay_message(packet, key, key, "AES", salt, salt,
                                   direction="victim->target")

    recovered = crypto.decrypt_with(relayed, key, "AES", salt)
    seq, out_pcm = voice.depacketize(recovered)
    assert seq == 7
    assert out_pcm == pcm            # recipient hears the real sender


def test_relay_rekeys_between_sides(toy_cipher):
    key_in = crypto.generate_key("alice", "AES")
    key_out = crypto.generate_key("bob", "AES")
    salt_in, salt_out = b"\x01" * 8, b"\x02" * 8
    pcm = _smooth_pcm()
    packet = crypto.encrypt_with(voice.packetize(pcm, 3), key_in, "AES", salt_in)

    relayed = attack.relay_message(packet, key_in, key_out, "AES",
                                   salt_in, salt_out)

    # The wire bytes change, but the far side decrypts back to the real PCM.
    assert relayed != packet
    _, out_pcm = voice.depacketize(
        crypto.decrypt_with(relayed, key_out, "AES", salt_out))
    assert out_pcm == pcm


def test_relay_wrong_insize_forwards_unchanged(toy_cipher):
    s = b"\x00" * 8
    kA = crypto.generate_key("1234", "AES")
    kB = crypto.generate_key("admin", "AES")
    assert attack.relay_message(b"bad", kA, kB, "AES", s, s) == b"bad"


# =========================================================================
# brute_force_key
# =========================================================================
def test_brute_force_recovers_weak_key(toy_cipher):
    crypto.set_algorithm("DES")
    salt = b"\x00" * 8
    crypto.set_call_salt(salt)
    weak = crypto.generate_key("1234", "DES")        # "1234" is in the wordlist

    packets = [
        crypto.encrypt_with(voice.packetize(_smooth_pcm(start=i * 10), i),
                            weak, "DES", salt)
        for i in range(4)
    ]

    assert attack.brute_force_key(packets) == weak


def test_brute_force_strong_key_returns_none(toy_cipher):
    crypto.set_algorithm("AES")
    salt = b"\x00" * 8
    crypto.set_call_salt(salt)
    strong = bytes(range(16))                        # not derivable from wordlist

    packets = [
        crypto.encrypt_with(voice.packetize(_smooth_pcm(start=i * 10), i),
                            strong, "AES", salt)
        for i in range(4)
    ]

    assert attack.brute_force_key(packets) is None


def test_brute_force_empty_returns_none():
    assert attack.brute_force_key([]) is None


# =========================================================================
# spoof_key_during_handshake
# =========================================================================
def test_keyspoof_returns_two_keys(toy_rsa):
    victim_key = b"\x11" * 16
    victim_salt = b"\x05" * 8

    victim_ch = ScriptedChannel()
    victim_ch.inbox.put({
        "enc_key": base64.b64encode(victim_key).decode(),
        "algo": "AES",
        "salt": base64.b64encode(victim_salt).decode(),
    })

    target_ch = ScriptedChannel()
    target_ch.inbox.put({"rsa_pub": [1, 2 ** 200]})

    result = attack.spoof_key_during_handshake(victim_ch, target_ch)

    assert result.key_a == victim_key
    assert result.key_b and len(result.key_b) == 16
    assert result.key_a != result.key_b
    assert result.algo == "AES"
    assert result.salt_a == victim_salt
    assert len(result.salt_b) == 8
    # the attacker forwarded ITS own fresh key to the target
    sent = target_ch.sent[-1]
    assert base64.b64decode(sent["enc_key"]) == result.key_b


# =========================================================================
# spoof_message / alter_message
# =========================================================================
def test_spoof_message_wrong_size_forwards_unchanged(toy_cipher):
    key = crypto.generate_key("1234", "AES")
    assert attack.spoof_message(b"bad", "target->victim", key) == b"bad"


def test_spoof_message_right_key_same_length_different(toy_cipher):
    key = crypto.generate_key("1234", "AES")
    crypto.set_call_salt(b"\x00" * 8)
    packet = crypto.encrypt_with(voice.packetize(_smooth_pcm(), 2), key,
                                 "AES", crypto.get_call_salt())

    forged = attack.spoof_message(packet, "target->victim", key)

    assert len(forged) == len(packet)
    assert forged != packet
    # and it decrypts to a valid packet (the forged audio)
    assert crypto.decrypt_with(forged, key, "AES", crypto.get_call_salt()) is not None


def test_alter_message_wrong_size_forwards_unchanged(toy_cipher):
    key = crypto.generate_key("1234", "AES")
    assert attack.alter_message(b"bad", "victim->target", key) == b"bad"


def test_alter_message_right_key_same_length_different(toy_cipher):
    key = crypto.generate_key("1234", "AES")
    crypto.set_call_salt(b"\x00" * 8)
    packet = crypto.encrypt_with(voice.packetize(_smooth_pcm(), 2), key,
                                 "AES", crypto.get_call_salt())

    altered = attack.alter_message(packet, "victim->target", key)

    assert len(altered) == len(packet)
    assert altered != packet
