import pytest
from core.objectives import crypto


def test_default_algorithm_is_aes():
    crypto.set_call_salt(b""); assert crypto.get_algorithm() == "AES"


def test_set_algorithm_rejects_unknown():
    with pytest.raises(ValueError):
        crypto.set_algorithm("BLOWFISH")


def test_salt_roundtrips():
    crypto.set_call_salt(b"12345678"); assert crypto.get_call_salt() == b"12345678"


def test_block_encryptor_surfaces_stub_until_primitive_done():
    with pytest.raises(NotImplementedError):
        crypto._block_encryptor("AES", b"\x00"*16)(b"\x00"*16)
