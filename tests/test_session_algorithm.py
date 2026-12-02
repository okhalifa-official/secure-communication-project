import pytest

from core import session as session_mod
from core.objectives import crypto


@pytest.fixture
def sess():
    s = session_mod.CallSession("test")
    yield s
    s.close()
    crypto.set_algorithm("AES")
    crypto.clear_session_key()


def test_default_algorithm_is_aes(sess):
    assert sess.algorithm == "AES"


def test_set_algorithm_propagates_to_crypto(sess):
    sess.set_algorithm("DES")
    assert sess.algorithm == "DES"
    assert crypto.get_algorithm() == "DES"
    sess.set_algorithm("AES")
    assert sess.algorithm == "AES"
    assert crypto.get_algorithm() == "AES"


def test_set_algorithm_rejects_unknown_without_changing_state(sess):
    with pytest.raises(ValueError):
        sess.set_algorithm("BLOWFISH")
    assert sess.algorithm == "AES"
