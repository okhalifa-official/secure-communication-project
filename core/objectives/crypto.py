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

import base64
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
    """[PROVIDED] Forget the key and per-call salt (called when a call ends).

    The selected algorithm is deliberately kept: the user's choice persists
    across calls.
    """
    global _session_key, _call_salt
    _session_key = b""
    _call_salt = b""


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

def generate_key(passphrase: str | None = None,
                 algorithm: str | None = None) -> bytes:
    """
    Produce an encryption key sized for the active (or given) algorithm:
    16 bytes for AES-128, 8 bytes for DES.

    TWO uses, pick per your design:
      - passphrase is None  -> generate a FRESH RANDOM key (e.g. a number of
        random bytes). Use a cryptographically strong source (the `secrets`
        module), not `random`.
      - passphrase is a str -> DERIVE a repeatable key from it, so two people
        who type the same phrase get the same key. Don't use the raw text as
        the key; run it through a hash / KDF (e.g. hashlib.sha256, or a slow
        KDF like PBKDF2) and return the digest bytes. Same phrase in -> same
        key out, every time.

    Both paths return ALGO_KEYLEN[algorithm or get_algorithm()] bytes.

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
    length = ALGO_KEYLEN[algorithm or get_algorithm()]
    if passphrase is None:
        return secrets.token_bytes(length)          # strong random key
    # weak, repeatable key: truncated SHA-256 of the passphrase
    return hashlib.sha256(passphrase.encode("utf-8")).digest()[:length]


def new_call_salt() -> bytes:
    """Mint a fresh 8-byte per-call salt (used to derive CTR nonces)."""
    return secrets.token_bytes(8)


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
    if not is_initiator:
        pub, priv = rsa_generate_keypair()                  # ((e, n), (d, n))
        channel.send_json({"rsa_pub": [pub[0], pub[1]]})
        m = channel.recv_json()
        key = rsa_decrypt(base64.b64decode(m["enc_key"]), priv)
        set_algorithm(m["algo"])
        set_call_salt(base64.b64decode(m["salt"]))
        return key

    m = channel.recv_json()
    pub = (m["rsa_pub"][0], m["rsa_pub"][1])
    algo = get_algorithm()
    salt = new_call_salt()
    modulus_bytes = (pub[1].bit_length() + 7) // 8
    if len(local_key) >= modulus_bytes:
        raise ValueError("session key too large for RSA modulus")
    enc = rsa_encrypt(local_key, pub)
    channel.send_json({
        "enc_key": base64.b64encode(enc).decode(),
        "algo": algo,
        "salt": base64.b64encode(salt).decode(),
    })
    set_call_salt(salt)
    return local_key


# ==========================================================================
# 3c / 3d -- encrypt & decrypt (CTR mode over the selected block cipher)
# ==========================================================================

_HEADER_BYTES = 4        # 4-byte big-endian sequence number, left in the clear
_PAYLOAD_BYTES = 640     # raw PCM per packet (20 ms @ 16 kHz, 16-bit mono)
# Low bits of the CTR counter input are reserved for the block index. A packet
# needs at most 80 blocks (DES) / 40 (AES), both < 128, so (seq, j) pairs can
# never collide across packets.
BLOCKS_PER_PACKET = 128


def _ctr_xor(packet: bytes, key: bytes, algo: str, salt: bytes) -> bytes:
    """CTR-transform a packet's payload; the 4-byte header stays clear."""
    block_size = ALGO_BLOCK[algo]
    header, payload = packet[:_HEADER_BYTES], packet[_HEADER_BYTES:]
    seq = int.from_bytes(header, "big")
    # CTR counter-input layout (pinned -- the MITM tooling reuses it verbatim):
    #   base       = int(salt, big-endian) * 2**32 + seq      (salt high, seq mid)
    #   counter(j) = (base * BLOCKS_PER_PACKET + j) mod 2**(8*block_size)
    #                                                         (block index low)
    #   keystream block j = E_key(counter(j) as block_size big-endian bytes).
    # Keystream is truncated to the payload length and XORed in; CTR is
    # symmetric so decrypt is the same op. Reserving the low bits for j means
    # packet s block j can never equal packet s+1 block j' (no keystream reuse).
    # NOTE (DES): salt is shifted left 39 bits (32 seq + 7 counter), so mod
    # 2**64 keeps only the low 25 bits of the salt (the low ~3 bytes of an
    # 8-byte salt); higher salt bits are dropped. Acceptable -- the keystream
    # still varies per call. AES (128-bit) keeps the low ~11 salt bytes.
    base = int.from_bytes(salt, "big") * (2 ** 32) + (seq & 0xFFFFFFFF)
    modulus = 2 ** (8 * block_size)
    encrypt_block = _block_encryptor(algo, key)
    n_blocks = -(-len(payload) // block_size)
    keystream = b"".join(
        encrypt_block(((base * BLOCKS_PER_PACKET + j) % modulus)
                      .to_bytes(block_size, "big"))
        for j in range(n_blocks))
    xored = bytes(p ^ k for p, k in zip(payload, keystream))
    return header + xored


def encrypt_with(packet: bytes, key: bytes, algo: str, salt: bytes) -> bytes:
    """
    Encrypt one voice packet with an EXPLICIT key/algorithm/salt (no module
    state). Header (sequence number) stays in the clear; the PCM payload is
    CTR-encrypted. Length-preserving.
    """
    return _ctr_xor(packet, key, algo, salt)


def decrypt_with(packet: bytes, key: bytes, algo: str, salt: bytes):
    """
    Inverse of encrypt_with() (CTR is symmetric). Returns None for an empty
    key or a packet that is not header + payload sized.
    """
    if not key or len(packet) != _HEADER_BYTES + _PAYLOAD_BYTES:
        return None
    return _ctr_xor(packet, key, algo, salt)


def encrypt(plaintext: bytes) -> bytes:
    """
    Encrypt one outgoing packet with the session key, selected algorithm and
    per-call salt. Raises ValueError if no session key is installed.
    """
    key = get_session_key()
    if not key:
        raise ValueError("Cannot encrypt without an installed session key")
    return encrypt_with(plaintext, key, get_algorithm(), get_call_salt())


def decrypt(ciphertext: bytes) -> bytes | None:
    """
    Decrypt one incoming packet. Returns None if no session key is installed
    or the packet is malformed (the caller drops it).
    """
    key = get_session_key()
    if not key:
        return None
    return decrypt_with(ciphertext, key, get_algorithm(), get_call_salt())
