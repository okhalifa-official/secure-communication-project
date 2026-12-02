import pytest
from core.objectives import crypto


def test_default_algorithm_is_aes():
    crypto.set_call_salt(b""); assert crypto.get_algorithm() == "AES"


def test_set_algorithm_rejects_unknown():
    with pytest.raises(ValueError):
        crypto.set_algorithm("BLOWFISH")


def test_salt_roundtrips():
    crypto.set_call_salt(b"12345678"); assert crypto.get_call_salt() == b"12345678"


def test_block_encryptor_produces_correct_sized_block():
    aes = crypto._block_encryptor("AES", b"\x00" * 16)
    assert len(aes(b"\x00" * 16)) == 16
    des = crypto._block_encryptor("DES", b"\x00" * 8)
    assert len(des(b"\x00" * 8)) == 8
