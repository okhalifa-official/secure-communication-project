"""
Objective 3 -- Encrypt & decrypt the messages (voice packets).

    3a  generate an encryption key ............ generate_key()
    3b  send / exchange the key after the
        handshake ............................. exchange_key()
    3c  encryption algorithm .................. encrypt()
    3d  decryption on the receiver ............ decrypt()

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

The current key derivation and additive cipher are teaching examples, not
suitable for real security.
"""

import hashlib
import secrets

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


# ---- algorithm + per-call salt state ---------------------------------------
# The voice cipher is selectable: hand-written AES-128 or single DES.
ALGO_BLOCK = {"AES": 16, "DES": 8}    # block size in bytes
ALGO_KEYLEN = {"AES": 16, "DES": 8}   # key size in bytes

_algorithm = "AES"
_call_salt = b""


def set_algorithm(name: str) -> None:
    """[PROVIDED] Choose the voice cipher: "AES" or "DES" (else ValueError)."""
    global _algorithm
    if name not in ALGO_BLOCK:
        raise ValueError(f"Unknown algorithm {name!r}; expected 'AES' or 'DES'")
    _algorithm = name


def get_algorithm() -> str:
    """[PROVIDED] The currently selected voice cipher ("AES" by default)."""
    return _algorithm


def set_call_salt(salt: bytes) -> None:
    """[PROVIDED] Install the per-call salt mixed into the cipher's nonce/IV."""
    global _call_salt
    _call_salt = bytes(salt)


def get_call_salt() -> bytes:
    """[PROVIDED] The current per-call salt (b"" if none set)."""
    return _call_salt


# ==========================================================================
# Primitives -- YOURS TO IMPLEMENT from scratch (no crypto libraries).
# See docs/crypto_implementation_guide.md for the full specification.
# ==========================================================================

def aes_key_expansion(key16: bytes) -> list:
    """
    AES-128 key schedule: expand a 16-byte key into the round keys.

    RETURNS
        list -- the 11 round keys (each 16 bytes), in the form that
        aes_encrypt_block()/aes_decrypt_block() expect.
    """
    raise NotImplementedError(
        "Implement aes_key_expansion — see docs/crypto_implementation_guide.md")


def aes_encrypt_block(block16: bytes, round_keys: list) -> bytes:
    """
    AES-128 encrypt exactly one 16-byte block using the expanded round keys.

    RETURNS
        bytes -- the 16-byte ciphertext block.
    """
    raise NotImplementedError(
        "Implement aes_encrypt_block — see docs/crypto_implementation_guide.md")


def aes_decrypt_block(block16: bytes, round_keys: list) -> bytes:
    """
    AES-128 decrypt exactly one 16-byte block -- the inverse of
    aes_encrypt_block().

    RETURNS
        bytes -- the 16-byte plaintext block.
    """
    raise NotImplementedError(
        "Implement aes_decrypt_block — see docs/crypto_implementation_guide.md")


def des_key_schedule(key8: bytes) -> list:
    """
    DES key schedule: derive the 16 round subkeys from an 8-byte key.

    RETURNS
        list -- the 16 subkeys, in the form that des_encrypt_block()/
        des_decrypt_block() expect.
    """
    raise NotImplementedError(
        "Implement des_key_schedule — see docs/crypto_implementation_guide.md")


def des_encrypt_block(block8: bytes, subkeys: list) -> bytes:
    """
    Single-DES encrypt exactly one 8-byte block using the 16 subkeys.

    RETURNS
        bytes -- the 8-byte ciphertext block.
    """
    raise NotImplementedError(
        "Implement des_encrypt_block — see docs/crypto_implementation_guide.md")


def des_decrypt_block(block8: bytes, subkeys: list) -> bytes:
    """
    Single-DES decrypt exactly one 8-byte block -- the inverse of
    des_encrypt_block().

    RETURNS
        bytes -- the 8-byte plaintext block.
    """
    raise NotImplementedError(
        "Implement des_decrypt_block — see docs/crypto_implementation_guide.md")


def rsa_generate_keypair(bits: int = 1024) -> tuple:
    """
    Generate an RSA key pair of roughly `bits` bits (random primes, e, d).

    RETURNS
        tuple -- (public, private), in the form that rsa_encrypt()/
        rsa_decrypt() expect.
    """
    raise NotImplementedError(
        "Implement rsa_generate_keypair — see docs/crypto_implementation_guide.md")


def rsa_encrypt(data: bytes, public) -> bytes:
    """
    RSA-encrypt a short `data` blob (e.g. a session key) with the public key.

    RETURNS
        bytes -- the ciphertext.
    """
    raise NotImplementedError(
        "Implement rsa_encrypt — see docs/crypto_implementation_guide.md")


def rsa_decrypt(data: bytes, private) -> bytes:
    """
    RSA-decrypt `data` with the private key -- the inverse of rsa_encrypt().

    RETURNS
        bytes -- the recovered plaintext.
    """
    raise NotImplementedError(
        "Implement rsa_decrypt — see docs/crypto_implementation_guide.md")


def _block_encryptor(algo: str, key: bytes):
    """
    [PROVIDED] Build a one-argument block-encrypt closure for `algo`
    ("AES" or "DES") from the primitives above. The key schedule runs once,
    here, so per-block calls only do the block cipher.
    """
    if algo == "AES":
        rk = aes_key_expansion(key)
        return lambda block: aes_encrypt_block(block, rk)
    if algo == "DES":
        sk = des_key_schedule(key)
        return lambda block: des_encrypt_block(block, sk)
    raise ValueError(f"Unknown algorithm {algo!r}; expected 'AES' or 'DES'")


# ==========================================================================
# 3a -- generate a key
# ==========================================================================

def generate_key(passphrase: str | None = None) -> bytes:
    """
    Produce a 32-byte encryption key.

    TWO uses, pick per your design:
      - passphrase is None  -> generate a FRESH RANDOM key (e.g. a number of
        random bytes). Use a cryptographically strong source (the `secrets`
        module), not `random`.
      - passphrase is a str -> DERIVE a repeatable key from it, so two people
        who type the same phrase get the same key. Don't use the raw text as
        the key; run it through a hash / KDF (e.g. hashlib.sha256, or a slow
        KDF like PBKDF2) and return the digest bytes. Same phrase in -> same
        key out, every time.

    Both paths return 32 bytes for the additive cipher.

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
    if passphrase is None:
        return secrets.token_bytes(32)
    return hashlib.sha256(passphrase.encode("utf-8")).digest()


# ==========================================================================
# 3b -- exchange the key after the handshake
# ==========================================================================

def exchange_key(channel, is_initiator: bool, local_key: bytes) -> bytes:
    """
    Agree on a shared session key over `channel`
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
# 3c -- encrypt
# ==========================================================================

def encrypt(plaintext: bytes) -> bytes:
    """
    Encrypt one outgoing packet with repeating-key byte addition modulo 256.

    Called by the audio plumbing for EVERY voice packet before it is sent, so
    it must be fast and must take only the plaintext -- read the key from
    get_session_key().

    `plaintext` is the full packet: a 4-byte sequence number followed by raw
    16-bit PCM audio (see Objective 2). You may encrypt the whole thing.

    API AVAILABLE TO YOU
        get_session_key() -> bytes          the shared key (provided)
        bytes((a + b) % 256 for ...)        add byte values modulo 256
        int.from_bytes / int.to_bytes       byte<->int maths
        the `hmac` / `hashlib` modules       if you add authentication

    STEPS:
      1. Read the key with get_session_key(); if it is empty, raise ValueError.
      2. Add the repeating key bytes modulo 256; decrypt() reverses this.
      3. Return the ciphertext bytes to put on the wire.

    CONSTRAINT
        decrypt(encrypt(x)) must equal x when both sides share the key.
        Try not to change the length drastically -- the receiver checks the
        packet size (header + PCM). If you add an IV/nonce or MAC, account for
        it in decrypt().

    RETURNS
        bytes -- what gets sent over UDP.
    """
    key = get_session_key()
    if not key:
        raise ValueError("Cannot encrypt without an installed session key")
    encrypted = bytearray(len(plaintext))
    for i in range(len(plaintext)):
        encrypted[i] = (plaintext[i] + key[i % len(key)]) % 256
    return bytes(encrypted)

# ==========================================================================
# 3d -- decrypt
# ==========================================================================

def decrypt(ciphertext: bytes) -> bytes | None:
    """
    Decrypt one incoming packet -- the inverse of
    encrypt(). Called for every packet that arrives.

    `ciphertext` is the bytes received over UDP.

    API AVAILABLE TO YOU
        get_session_key() -> bytes          the shared key (provided)
        return None                         drop a bad / forged / replayed packet
        (same byte/int/hmac tools as encrypt())

    STEPS:
      1. Return None if no session key is installed.
      2. Subtract the repeating key bytes modulo 256.
      3. The audio plumbing checks the recovered packet size and sequence.

    RETURNS
        bytes  -- the recovered plaintext packet, OR
        None   -- to drop this packet.
    """
    key = get_session_key()
    if not key:
        return None

    decrypted = bytearray(len(ciphertext))
    for i in range(len(ciphertext)):
        decrypted[i] = (ciphertext[i] - key[i % len(key)]) % 256
    return bytes(decrypted)
