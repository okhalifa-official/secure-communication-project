"""Tests for the classroom-only simulated password-gated network."""
from core.net.sim_network import (
    DEFAULT_WORDLIST,
    SimNetwork,
    brute_force_network_password,
)


def test_cracks_weak_password_in_wordlist():
    net = SimNetwork("1234")
    assert brute_force_network_password(net, ["0000", "1234", "9999"]) == "1234"


def test_strong_password_resists():
    net = SimNetwork("Tr0ub4dour&3")
    assert brute_force_network_password(net, ["0000", "1234", "password"]) is None


def test_reports_progress():
    seen = []
    counts = []

    def on_try(word, n):
        seen.append(word)
        counts.append(n)

    result = brute_force_network_password(
        SimNetwork("1234"), ["0000", "1234", "9999"], on_try=on_try
    )
    assert result == "1234"
    assert "0000" in seen and "1234" in seen
    assert "9999" not in seen  # stops at first success
    assert counts == [1, 2]


def test_default_wordlist_cracks_weak_default_but_not_strong():
    assert len(DEFAULT_WORDLIST) > 0
    assert brute_force_network_password(SimNetwork("1234")) == "1234"
    assert "Tr0ub4dour&3" not in DEFAULT_WORDLIST
    assert brute_force_network_password(SimNetwork("Tr0ub4dour&3")) is None
