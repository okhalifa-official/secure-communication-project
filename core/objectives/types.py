"""
Small data containers passed between the objective functions, the UI and the
networking plumbing. Using named fields (instead of bare tuples/dicts) keeps
the function contracts readable.
"""

from dataclasses import dataclass, field


@dataclass
class HandshakeResult:
    """What a successful handshake (Objective 1d) must return.

    peer_name   the name the other device reported (verified during the handshake)
    session_id  a short id both sides agree on (for logs / replay defence)
    extra       anything else you want to carry forward (e.g. the nonces)

    (The peers' audio ports are exchanged by the connect plumbing in the
    request/accept messages, not here -- so the handshake stays a pure
    identity/agreement step.)
    """
    peer_name: str
    session_id: str = ""
    extra: dict = field(default_factory=dict)


@dataclass
class KeyExchangeResult:
    """What a successful key exchange (Objective 3b) must return.

    session_key  the shared secret both sides end up with (bytes). The app
                 installs it via crypto.set_session_key() so encrypt()/decrypt()
                 can use it.
    info         optional human-readable detail for the UI (e.g. "RSA-2048").
    """
    session_key: bytes
    info: str = ""
