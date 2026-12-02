"""Classroom simulation of a password-protected network (NOT a real attack tool).

Everything here is in-memory Python: no sockets, no wireless, no packets, and
nothing leaves the process. It exists to illustrate, in a teaching demo, why a
weak network password is dangerous (it falls to a short wordlist) while a
strong one resists guessing.
"""

from typing import Callable, Sequence

# The one hard-coded network password for the whole app. A legitimate user must
# know it to log in; the MITM does not know it and has to brute-force it.
NETWORK_PASSWORD = "MSA LOVES YOU"

# Small hard-coded list of candidate passwords the attacker tries. The real
# password is included (near the end) so the demo brute force can succeed after
# a few wrong guesses.
DEFAULT_WORDLIST: list[str] = [
    "0000",
    "1234",
    "123456",
    "password",
    "admin",
    "qwerty",
    "11111111",
    "letmein",
    "MSA LOVES YOU",
]


class SimNetwork:
    """A pretend password-gated network living entirely in memory."""

    def __init__(self, password: str):
        self._password = password

    def attempt_join(self, password: str) -> bool:
        """Return True iff the guess equals the stored password.

        Stand-in for "the access point accepted the password"; a pure equality
        check with no I/O.
        """
        return password == self._password


def brute_force_network_password(
    network: SimNetwork,
    wordlist: Sequence[str] = DEFAULT_WORDLIST,
    on_try: Callable[[str, int], None] | None = None,
) -> str | None:
    """Try each wordlist entry against a SimNetwork (classroom simulation only).

    Takes no IP/host/device argument: the network password is guessed without
    knowing any device addresses first. ``on_try(candidate, n)`` is called
    before each attempt with the 1-based attempt count, for UI progress.
    Returns the first candidate that succeeds, or None if the list is exhausted.
    """
    for n, candidate in enumerate(wordlist, start=1):
        if on_try is not None:
            on_try(candidate, n)
        if network.attempt_join(candidate):
            return candidate
    return None
