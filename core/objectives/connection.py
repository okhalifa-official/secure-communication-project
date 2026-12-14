"""
Objective 1 -- Connect two devices together using an IP address.

Steps and where they live:

    1a  get / set the IP address and name this device ...... [PROVIDED] below
    1b  open a port on both devices ......................... [PROVIDED] below
    1c  find devices on the LAN / connect by IP ............. [PROVIDED] below
    1d  handshake ........................................... [TODO] below

The transport (TCP framing) and discovery (UDP multicast) are provided in
`core.net`. The one piece of *science* here is the handshake (1d): the little
conversation two devices have, over the reliable channel, right after one
accepts the other's call -- agreeing on who is who, exchanging the audio
ports, and (optionally) kicking off the key exchange of Objective 3.
"""

import socket
import uuid
import hashlib

from core.net.discovery import Discovery, CombinedDiscovery
from core.net.transport import Channel
from core.objectives.types import HandshakeResult


# ==========================================================================
# 1a -- get / set IP and name                                     [PROVIDED]
# ==========================================================================

def get_local_ip() -> str:
    """[PROVIDED] Best-effort primary LAN IPv4 address of this machine.

    Opens a throwaway UDP socket "towards" a public address (no packet is
    actually sent) and reads back which local interface the OS would use.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def suggest_device_name() -> str:
    """[PROVIDED] A sensible default name for this device (its hostname)."""
    return socket.gethostname().split(".")[0]


# ==========================================================================
# 1b -- open a port                                               [PROVIDED]
# ==========================================================================

def open_listening_port(host: str = "0.0.0.0", port: int = 0):
    """[PROVIDED] Open a TCP server socket for incoming control connections.

    Returns (server_socket, port). port=0 lets the OS pick a free port; the
    chosen number is advertised on the network so peers can reach us.
    """
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen()
    return server, server.getsockname()[1]


# ==========================================================================
# 1c -- find devices / connect directly                          [PROVIDED]
# ==========================================================================

def start_discovery(instance_id: str) -> CombinedDiscovery:
    """[PROVIDED] Start discovery (UDP multicast + Bonjour) and return it.

    Call `.advertise(name, port)` to become visible, `.peers()` to list who
    else is visible. Bonjour (mDNS) is what the iOS/iPadOS endpoints use, so
    this is what lets phones and the Mac see each other. See
    core/net/discovery.py and core/net/bonjour.py.
    """
    disc = CombinedDiscovery(instance_id)
    disc.start()
    return disc


def list_peers(discovery: Discovery) -> list:
    """[PROVIDED] Devices currently visible on the LAN (1c, "find open ports
    with our identifier on the local network")."""
    return discovery.peers()


def connect_to_ip(ip: str, port: int, timeout: float = 5.0) -> Channel:
    """[PROVIDED] Open a control channel directly to a device by IP + port
    (1c, "connect to a specific device by entering its IP"). Returns a
    connected `Channel`; raises OSError if the device can't be reached."""
    sock = socket.create_connection((ip, port), timeout=timeout)
    return Channel(sock)


# ==========================================================================
# 1d -- handshake                                                     [TODO]
# ==========================================================================

def perform_handshake(channel: Channel, is_initiator: bool,
                      local_name: str) -> HandshakeResult:
    """
    [TODO -- Objective 1d] The handshake. Run once per call, over the reliable
    `channel` (TCP), right AFTER the callee accepts, and BEFORE the key exchange
    and audio. Both devices call this; `is_initiator` is True on the device that
    started the call so the two sides can play different roles.

    GOAL
        Confirm both sides are really here and agree they are talking to who
        they think, and produce a shared session id. (The audio ports are
        already exchanged by the connect plumbing in the request/accept
        messages -- the handshake does NOT handle ports, only identity and a
        shared nonce/session id.)

    API AVAILABLE TO YOU
        channel.send_json(obj: dict)   send a dict as one framed JSON message
        channel.recv_json() -> dict    receive one framed JSON message (blocks)
        channel.send_bytes(b: bytes)   send raw bytes as one framed message
        channel.recv_bytes() -> bytes  receive one framed bytes message (blocks)
        channel.peer_ip                the other device's IP (str)
        channel.sock                   the raw socket (e.g. .settimeout(secs))
        channel.close()                close the connection
        HandshakeResult(...)           the return type (imported at top of file)
        Standard library you'll likely want:
            uuid.uuid4().hex           a random nonce string
            hashlib.sha256(b).hexdigest() / secrets  for the session id / nonces

    WHAT TO DO (no code here -- this is your part):
      1. Build YOUR hello message, a small dict, containing at least:
            - "name": local_name
            - a fresh random "nonce" (e.g. a hex string) -- used to make the
              session id unpredictable and to help detect replayed handshakes.
         Decide a "proto" / version field too, so mismatched versions fail
         cleanly instead of behaving weirdly.
      2. Exchange hellos over `channel`. Because both sides would block if they
         both read first, use `is_initiator` to order it:
            - initiator: send hello, then receive the peer's hello.
            - responder: receive the peer's hello, then send yours.
         Use channel.send_json(dict) and channel.recv_json() (provided framing).
      3. VALIDATE the peer's hello:
            - it is a dict,
            - it has a string "name" and a string "nonce",
            - the "proto"/version matches what you sent (else raise ValueError).
         Reject anything malformed by raising an exception -- the app will
         abort the call and show the error. Never trust the peer's fields
         blindly (this is exactly what the MITM tool in Objective 4 abuses).
      4. Derive a shared "session_id" both sides compute the SAME way from the
         two nonces (e.g. sort the two nonce strings and hash them, or xor
         them) so logs on both devices match and a replay can be spotted.
      5. Return HandshakeResult(
                 peer_name=<peer's name>,
                 session_id=<the shared id>,
                 extra={... any nonces you want to keep ...}).

    RETURNS
        HandshakeResult  -- see core/objectives/types.py.

    RAISES
        Any exception (ValueError, OSError, ...) to abort the call. The caller
        (core/session.py) catches it and returns the app to idle with a
        message, so a failed handshake never crashes the program.

    NOTE
        The *key* exchange (Objective 3b) runs right after this returns -- the
        session calls crypto.exchange_key() next. Keep key material OUT of this
        function (return only the identity + session id); that matches how
        core/session.py calls things: handshake first, then crypto.exchange_key().
    """
    my_message = {
        "name": local_name,
        "nonce": uuid.uuid4().hex,
        "proto": "1.0"
    }

    if is_initiator:
        channel.send_json(my_message)
        peer_message = channel.recv_json()
    else:
        peer_message = channel.recv_json()
        channel.send_json(my_message)

    # Validate the peer's message
    if not isinstance(peer_message, dict):
        raise ValueError("Invalid peer message: not a dictionary")

    if "name" not in peer_message or not isinstance(peer_message["name"], str):
        raise ValueError("Invalid peer message: missing or invalid 'name'")

    if "nonce" not in peer_message or not isinstance(peer_message["nonce"], str):
        raise ValueError("Invalid peer message: missing or invalid 'nonce'")

    if "proto" not in peer_message or not isinstance(peer_message["proto"], str):
        raise ValueError("Invalid peer message: missing or invalid 'proto'")

    if peer_message["proto"] != my_message["proto"]:
        raise ValueError("Version mismatch")

    # 4th step: derive session_id
    nonces = sorted([my_message["nonce"], peer_message["nonce"]])
    session_id = hashlib.sha256(":".join(nonces).encode()).hexdigest()

    return HandshakeResult(
        peer_name=peer_message["name"],
        session_id=session_id,
        extra={"my_nonce": my_message["nonce"], "peer_nonce": peer_message["nonce"]}
    )