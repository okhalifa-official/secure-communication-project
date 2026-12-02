import pytest

from core.objectives import crypto
from core.objectives.voice import PACKET_HEADER


def _toy_encryptor(algo, key):
    """TEST double: a keyed byte-wise permutation, NOT a real cipher."""
    size = crypto.ALGO_BLOCK[algo]

    def block(b: bytes) -> bytes:
        assert len(b) == size
        return bytes(((x ^ key[i % len(key)]) * 5 + 3) % 256
                     for i, x in enumerate(b))
    return block


@pytest.fixture
def toy_cipher(monkeypatch):
    monkeypatch.setattr(crypto, "_block_encryptor", _toy_encryptor)


@pytest.fixture(autouse=True)
def _clean_state():
    crypto.clear_session_key()
    crypto.set_algorithm("AES")
    crypto.set_call_salt(b"")
    yield
    crypto.clear_session_key()
    crypto.set_algorithm("AES")
    crypto.set_call_salt(b"")


def _pkt(seq=7):
    return PACKET_HEADER.pack(seq) + bytes(range(256)) * 2 + bytes(128)  # 4+640


def test_roundtrip_preserves_length_and_bytes(toy_cipher):
    pkt = _pkt()
    ct = crypto.encrypt_with(pkt, b"k" * 16, "AES", b"salt0000")
    assert len(ct) == len(pkt)
    assert ct[:4] == pkt[:4]                      # header clear
    assert ct[4:] != pkt[4:]                      # payload changed
    assert crypto.decrypt_with(ct, b"k" * 16, "AES", b"salt0000") == pkt


def test_roundtrip_des(toy_cipher):
    pkt = _pkt(9)
    ct = crypto.encrypt_with(pkt, b"k" * 8, "DES", b"salt0000")
    assert len(ct) == len(pkt) and ct[:4] == pkt[:4] and ct[4:] != pkt[4:]
    assert crypto.decrypt_with(ct, b"k" * 8, "DES", b"salt0000") == pkt


def test_different_salt_gives_different_keystream(toy_cipher):
    pkt = PACKET_HEADER.pack(7) + bytes(640)
    a = crypto.encrypt_with(pkt, b"k" * 16, "AES", b"salt0000")
    b = crypto.encrypt_with(pkt, b"k" * 16, "AES", b"salt0001")
    assert a[4:] != b[4:]


def test_different_seq_gives_different_keystream(toy_cipher):
    a = crypto.encrypt_with(PACKET_HEADER.pack(1) + bytes(640),
                            b"k" * 16, "AES", b"s")
    b = crypto.encrypt_with(PACKET_HEADER.pack(2) + bytes(640),
                            b"k" * 16, "AES", b"s")
    assert a[4:] != b[4:]


def _spy_inputs(monkeypatch, algo, key, seq, salt):
    seen = []

    def spy(a, k):
        def block(b):
            seen.append(b)
            return bytes(len(b))        # zero keystream -> ct == pt
        return block
    monkeypatch.setattr(crypto, "_block_encryptor", spy)
    crypto.encrypt_with(PACKET_HEADER.pack(seq) + bytes(640), key, algo, salt)
    return seen


def test_nonce_layout_and_counter(monkeypatch):
    salt = b"\x01\x02"
    seen = _spy_inputs(monkeypatch, "DES", b"k" * 8, 5, salt)
    base = (int.from_bytes(salt, "big") * 2**32 + 5) * crypto.BLOCKS_PER_PACKET
    assert len(seen) == 80              # 640 / 8
    for j in (0, 1, 79):
        assert seen[j] == ((base + j) % 2**64).to_bytes(8, "big")


@pytest.mark.parametrize("algo,keylen", [("AES", 16), ("DES", 8)])
def test_no_cross_packet_counter_reuse(monkeypatch, algo, keylen):
    key, salt = b"k" * keylen, b"salt0000"
    a = _spy_inputs(monkeypatch, algo, key, 100, salt)
    b = _spy_inputs(monkeypatch, algo, key, 101, salt)
    assert len(a) == len(b) == 640 // crypto.ALGO_BLOCK[algo]
    assert len(set(a)) == len(a)
    assert set(a).isdisjoint(set(b))


def test_wrong_key_does_not_decrypt(toy_cipher):
    pkt = _pkt()
    ct = crypto.encrypt_with(pkt, b"k" * 16, "AES", b"s")
    assert crypto.decrypt_with(ct, b"j" * 16, "AES", b"s") != pkt


def test_decrypt_wrong_size_returns_none(toy_cipher):
    assert crypto.decrypt_with(b"short", b"k" * 16, "AES", b"salt0000") is None
    assert crypto.decrypt_with(b"\x00" * 645, b"k" * 16, "AES", b"s") is None


def test_decrypt_with_empty_key_returns_none(toy_cipher):
    assert crypto.decrypt_with(_pkt(), b"", "AES", b"s") is None


def test_dispatchers_use_session_state(toy_cipher):
    crypto.set_session_key(b"k" * 8)
    crypto.set_algorithm("DES")
    crypto.set_call_salt(b"abcd")
    pkt = _pkt(3)
    ct = crypto.encrypt(pkt)
    assert ct == crypto.encrypt_with(pkt, b"k" * 8, "DES", b"abcd")
    assert crypto.decrypt(ct) == pkt


def test_decrypt_no_key_returns_none():
    crypto.clear_session_key()
    assert crypto.decrypt(b"\x00" * 644) is None


def test_encrypt_no_key_raises():
    crypto.clear_session_key()
    with pytest.raises(ValueError):
        crypto.encrypt(b"\x00" * 644)
