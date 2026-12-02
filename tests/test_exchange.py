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


def test_both_sides_agree_on_key_algo_salt(fake_channels, toy_rsa):
    init_ch, resp_ch = fake_channels
    local_key = b"\x07" * 8
    out = {}
    resp_ready = threading.Event()

    def initiator():
        resp_ready.wait(5)
        crypto.set_algorithm("DES")   # initiator's choice (module state is shared in-process)
        out["init_key"] = crypto.exchange_key(init_ch, True, local_key)
        out["init_salt"] = crypto.get_call_salt()

    def responder():
        crypto.set_algorithm("AES")   # responder starts on a different algorithm
        resp_ready.set()
        out["resp_key"] = crypto.exchange_key(resp_ch, False, b"ignored")
        out["resp_algo"] = crypto.get_algorithm()
        out["resp_salt"] = crypto.get_call_salt()

    t_resp = threading.Thread(target=responder)
    t_init = threading.Thread(target=initiator)
    t_resp.start(); t_init.start()
    t_init.join(10); t_resp.join(10)

    assert out["init_key"] == out["resp_key"] == local_key
    assert out["resp_algo"] == "DES"
    assert len(out["init_salt"]) == 8
    assert out["resp_salt"] == out["init_salt"]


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
