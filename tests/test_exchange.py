"""RSA-protected key exchange: protocol only (toy RSA double, no real crypto)."""
import queue
import threading

import pytest

from core.objectives import crypto


class FakeChannel:
    def __init__(self, inbox, outbox):
        self._in, self._out = inbox, outbox

    def send_json(self, obj):
        # round-trip through json to mimic the wire
        import json
        self._out.put(json.dumps(obj))

    def recv_json(self):
        import json
        return json.loads(self._in.get(timeout=5))


@pytest.fixture
def fake_channels():
    a, b = queue.Queue(), queue.Queue()
    return FakeChannel(b, a), FakeChannel(a, b)   # (initiator, responder)


def _install_toy_rsa(monkeypatch, n):
    monkeypatch.setattr(crypto, "rsa_generate_keypair", lambda bits=1024: ((1, n), (1, n)))
    monkeypatch.setattr(crypto, "rsa_encrypt", lambda data, pub: bytes(data))
    monkeypatch.setattr(crypto, "rsa_decrypt", lambda ct, priv: bytes(ct))


@pytest.fixture
def toy_rsa(monkeypatch):
    _install_toy_rsa(monkeypatch, 2 ** 200)


@pytest.fixture
def toy_rsa_small_modulus(monkeypatch):
    _install_toy_rsa(monkeypatch, 2 ** 8)


@pytest.fixture(autouse=True)
def _clean_state():
    crypto.clear_session_key()
    crypto.set_algorithm("AES")
    crypto.set_call_salt(b"")
    yield
    crypto.clear_session_key()
    crypto.set_algorithm("AES")
    crypto.set_call_salt(b"")


def _run_threads(**targets):
    """Run each target in a thread; re-raise any thread exception in the caller."""
    errors = {}

    def wrap(name, fn):
        def run():
            try:
                fn()
            except BaseException as e:   # surfaced below as a real failure
                errors[name] = e
        return run

    threads = {n: threading.Thread(target=wrap(n, f)) for n, f in targets.items()}
    for t in threads.values():
        t.start()
    return threads, errors


def test_both_sides_agree_on_key_algo_salt(fake_channels, toy_rsa):
    init_ch, resp_ch = fake_channels
    local_key = b"\x07" * 8
    out = {}
    gate = threading.Event()

    # Module state is shared in-process, so hold the responder back after the
    # initiator has finished, wipe the globals, and only then let it consume the
    # message. The responder's own adoption is then the sole way to end on DES.
    real_recv = resp_ch.recv_json
    calls = {"n": 0}

    def gated_recv():
        msg = real_recv()
        calls["n"] += 1
        if calls["n"] == 1:          # the enc_key message (first recv on this side)
            assert gate.wait(5)
        return msg

    resp_ch.recv_json = gated_recv

    def initiator():
        crypto.set_algorithm("DES")
        out["init_key"] = crypto.exchange_key(init_ch, True, local_key)
        out["init_salt"] = crypto.get_call_salt()

    def responder():
        out["resp_key"] = crypto.exchange_key(resp_ch, False, b"ignored")
        out["resp_algo"] = crypto.get_algorithm()
        out["resp_salt"] = crypto.get_call_salt()

    threads, errors = _run_threads(init=initiator, resp=responder)
    threads["init"].join(10)
    assert not threads["init"].is_alive()
    assert "init" not in errors, errors
    # initiator done and its message is queued: wipe shared state, then release.
    assert len(out["init_salt"]) == 8
    crypto.set_algorithm("AES")
    crypto.set_call_salt(b"")
    gate.set()
    threads["resp"].join(10)
    assert not threads["resp"].is_alive()
    assert not errors, errors

    assert out["init_key"] == out["resp_key"] == local_key
    assert out["resp_algo"] == "DES"                 # adopted from the message
    assert out["resp_salt"] == out["init_salt"]      # b64 round-trip, adopted


def test_responder_adopts_algo_and_salt_from_message(toy_rsa):
    import base64
    inbox, outbox = queue.Queue(), queue.Queue()
    resp_ch = FakeChannel(inbox, outbox)
    salt = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    key = b"\xaa" * 8
    inbox.put(__import__("json").dumps({
        "enc_key": base64.b64encode(key).decode(),
        "algo": "DES",
        "salt": base64.b64encode(salt).decode(),
    }))
    crypto.set_algorithm("AES")
    crypto.set_call_salt(b"")
    assert crypto.exchange_key(resp_ch, False, b"ignored") == key
    assert crypto.get_algorithm() == "DES"
    assert crypto.get_call_salt() == salt


def test_oversized_key_rejected(fake_channels, toy_rsa_small_modulus):
    init_ch, resp_ch = fake_channels
    resp_ch.send_json({"rsa_pub": [1, 2 ** 8]})   # responder's public key
    with pytest.raises(ValueError):
        crypto.exchange_key(init_ch, True, b"\x00" * 40)


def test_clear_session_key_clears_salt_but_keeps_algorithm():
    crypto.set_algorithm("DES")
    crypto.set_call_salt(b"12345678")
    crypto.set_session_key(b"k" * 8)
    crypto.clear_session_key()
    assert crypto.get_call_salt() == b""
    assert crypto.get_session_key() == b""
    assert crypto.get_algorithm() == "DES"
