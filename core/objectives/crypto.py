"""
Objective 3 -- Encrypt & decrypt the messages (voice packets).

    3a  generate an encryption key ............ [TODO] generate_key()
    3b  send / exchange the key after the
        handshake ............................. [TODO] exchange_key()
    3c  encryption algorithm .................. [TODO] encrypt()
    3d  decryption on the receiver ............ [TODO] decrypt()

The audio plumbing (Objective 2) calls encrypt() on every outgoing packet and
decrypt() on every incoming one. Those two functions have NO channel and NO
key argument -- they must read the *current session key* from this module's
state. So the flow is:

    handshake (1d)  ->  exchange_key (3b)  ->  set_session_key(k)
                        ...now every packet uses encrypt()/decrypt()...

Key state (set/get/clear) is provided for you. The cryptography is yours.

START SIMPLE: a repeating-key XOR or a byte-wise add/multiply cipher is enough
to prove the idea "right key -> voice, wrong key -> noise", which is what the
MITM demo (Objective 4) relies on. Then, if you have time, replace the key
*exchange* with real asymmetric crypto (e.g. RSA) so a man in the middle can't
simply read the key off the wire.
"""

# ---- session key state (PROVIDED -- do not change the names) -------------
# encrypt()/decrypt() read this; exchange_key()/generate_key() set it via
# set_session_key(). Empty bytes means "no key yet".
_session_key = b""


def set_session_key(key: bytes) -> None:
    """[PROVIDED] Install the shared key that encrypt()/decrypt() will use."""
    global _session_key
    _session_key = bytes(key)


def get_session_key() -> bytes:
    """[PROVIDED] The current shared key (b"" if none set)."""
    return _session_key


def has_session_key() -> bool:
    """[PROVIDED] True once a non-empty key has been installed."""
    return len(_session_key) > 0


def clear_session_key() -> None:
    """[PROVIDED] Forget the key (called when a call ends)."""
    global _session_key
    _session_key = b""


# ==========================================================================
# 3a -- generate a key                                                [TODO]
# ==========================================================================

def generate_key(passphrase: str | None = None) -> bytes:
    """
    [TODO -- Objective 3a] Produce an encryption key as bytes.

    TWO uses, pick per your design:
      - passphrase is None  -> generate a FRESH RANDOM key (e.g. a number of
        random bytes). Use a cryptographically strong source (the `secrets`
        module), not `random`.
      - passphrase is a str -> DERIVE a repeatable key from it, so two people
        who type the same phrase get the same key. Don't use the raw text as
        the key; run it through a hash / KDF (e.g. hashlib.sha256, or a slow
        KDF like PBKDF2) and return the digest bytes. Same phrase in -> same
        key out, every time.

    DECIDE the key length your cipher in encrypt()/decrypt() expects and return
    exactly that many bytes.

    API AVAILABLE TO YOU
        secrets.token_bytes(n) -> bytes     strong random bytes (random key)
        hashlib.sha256(b).digest() -> bytes 32-byte digest (derive from phrase)
        hashlib.pbkdf2_hmac(...)            a slow KDF, if you want one
        str.encode("utf-8")                 turn the passphrase into bytes

    RETURNS
        bytes -- the key. The caller usually passes it to set_session_key(),
        or into exchange_key() as this side's contribution.

    (This function does NOT install the key itself -- return it and let the
    caller decide. That keeps "make a key" and "use this key" separate.)
    """
    raise NotImplementedError(
        "Objective 3a: implement generate_key() in core/objectives/crypto.py")


# ==========================================================================
# 3b -- exchange the key after the handshake                          [TODO]
# ==========================================================================

def exchange_key(channel, is_initiator: bool, local_key: bytes) -> bytes:
    """
    [TODO -- Objective 3b] Agree on a shared session key over `channel`
    (the reliable TCP control channel), right after the handshake (1d).

    `channel`       send_json/recv_json and send_bytes/recv_bytes are available
                    (see core/net/transport.py).
    `is_initiator`  True on the device that started the call -- use it to order
                    sends/receives so both sides don't block reading at once.
    `local_key`     this side's key material (e.g. from generate_key()).

    API AVAILABLE TO YOU
        channel.send_json(obj) / channel.recv_json() -> dict
        channel.send_bytes(b)  / channel.recv_bytes() -> bytes
        channel.peer_ip, channel.sock, channel.close()
        generate_key(passphrase=None) -> bytes   (this module, Objective 3a)
        set_session_key(k) / get_session_key()   (provided state helpers)
        bytes are JSON-unsafe: to send raw key bytes inside send_json, encode
        them first, e.g. base64.b64encode(k).decode() and b64decode on the
        other side -- or just use send_bytes(k) / recv_bytes().

    LEVEL 1 (start here -- matches the simple cipher):
        Both sides must end up with the SAME key.
        - Simplest: a pre-shared passphrase -> both call generate_key(phrase)
        and there is nothing to send; just return local_key. (Then this
        function barely uses the channel.)
        - Or: one side generates a random key and SENDS it to the other over
        `channel`; the other receives it and returns it. (Insecure on purpose
        -- this is the weakness the MITM key-spoof in Objective 4g attacks.)

    LEVEL 2 (if you have time -- real key agreement):
        - Each side has a key PAIR. Exchange PUBLIC keys over `channel`, then
        either (a) do Diffie-Hellman to derive a shared secret, or (b) one
        side encrypts a random session key with the other's public key and
        sends it. Now the key itself never travels in the clear.
        - To resist a man in the middle you must also AUTHENTICATE the exchange
        (e.g. compare a short fingerprint of the agreed key that both users
        read aloud). Without that, Objective 4g can silently substitute keys.

    MUST
        Return the SAME bytes on both devices. The caller installs it with
        set_session_key(), so from then on encrypt()/decrypt() work.

    RETURNS
        bytes -- the agreed session key.

    RAISES
        Exception to abort (e.g. the fingerprints don't match -> possible MITM).
    """
    message = {
        "key": local_key.hex()
    }
    if is_initiator:
        channel.send_json(message)
        return local_key
    else:
        peer_message = channel.recv_json()
        return bytes.fromhex(peer_message["key"])

# ==========================================================================
# 3c -- encrypt                                                       [TODO]
# ==========================================================================

def encrypt(plaintext: bytes) -> bytes:
    """
    [TODO -- Objective 3c] Encrypt one outgoing packet.

    Called by the audio plumbing for EVERY voice packet before it is sent, so
    it must be fast and must take only the plaintext -- read the key from
    get_session_key().

    `plaintext` is the full packet: a 4-byte sequence number followed by raw
    16-bit PCM audio (see Objective 2). You may encrypt the whole thing.

    API AVAILABLE TO YOU
        get_session_key() -> bytes          the shared key (provided)
        bytes(a ^ b for ...)                XOR bytes together
        int.from_bytes / int.to_bytes       byte<->int maths
        the `hmac` / `hashlib` modules       if you add authentication

    STEPS:
      1. key = get_session_key(). If it is empty, decide a safe default
         (e.g. return plaintext unchanged, or raise) -- but note the app only
         starts a call once a key is set, so normally it is non-empty.
      2. Transform the bytes with your cipher from Objective 3a's key. Keep it
         reversible by decrypt() with the same key. A repeating-key XOR is the
         classic starter (xor each byte with key[i % len(key)]).
      3. Return the ciphertext bytes to put on the wire.

    CONSTRAINT
        decrypt(encrypt(x)) must equal x when both sides share the key.
        Try not to change the length drastically -- the receiver checks the
        packet size (header + PCM). If you add an IV/nonce or MAC, account for
        it in decrypt().

    RETURNS
        bytes -- what gets sent over UDP.
    """
    raise NotImplementedError(
        "Objective 3c: implement encrypt() in core/objectives/crypto.py")


# ==========================================================================
# 3d -- decrypt                                                       [TODO]
# ==========================================================================

def decrypt(ciphertext: bytes) -> bytes | None:
    """
    [TODO -- Objective 3d] Decrypt one incoming packet -- the inverse of
    encrypt(). Called for every packet that arrives.

    `ciphertext` is the bytes received over UDP.

    API AVAILABLE TO YOU
        get_session_key() -> bytes          the shared key (provided)
        return None                         drop a bad / forged / replayed packet
        (same byte/int/hmac tools as encrypt())

    STEPS:
      1. key = get_session_key().
      2. Reverse your encrypt() transform to recover the original packet
         (4-byte sequence number + PCM).
      3. If anything looks wrong -- wrong length, failed authentication (MAC),
         a replayed sequence number -- return None to DROP the packet. The
         plumbing skips None, so a bad/forged packet just causes a tiny gap
         rather than a crash. Returning None on auth-failure is how you make
         the Objective 4 "alter / spoof" attacks audible as dropouts instead
         of letting forged audio through.

    RETURNS
        bytes  -- the recovered plaintext packet, OR
        None   -- to drop this packet.
    """
    raise NotImplementedError(
        "Objective 3d: implement decrypt() in core/objectives/crypto.py")
