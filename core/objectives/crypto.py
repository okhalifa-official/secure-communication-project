"""
Objective 3 -- Encrypt & decrypt the messages (voice packets).

    3a  generate an encryption key ............ generate_key()
    3b  send / exchange the key after the
        handshake (RSA-protected) ............. exchange_key()
    3c  encryption algorithm .................. encrypt()
    3d  decryption on the receiver ............ decrypt()

The voice cipher is SELECTABLE: AES-128 or single DES (chosen in the
Encryption tab and propagated to the peer during the key exchange), run in CTR
mode on every voice packet. The audio plumbing (Objective 2) calls encrypt() on
every outgoing packet and decrypt() on every incoming one. Those two functions
have NO channel and NO key argument -- they read the *current session key*,
algorithm and per-call salt from this module's state. So the flow is:

    handshake (1d)  ->  exchange_key (3b)  ->  set_session_key(k)
                        ...now every packet uses encrypt()/decrypt()...

The session key travels inside an RSA-encrypted message during exchange_key();
it is never sent in the clear.

WHAT IS YOURS vs PROVIDED
    YOURS (implement from scratch, no crypto libraries -- see
    docs/crypto_implementation_guide.md):
        aes_key_expansion, aes_encrypt_block, aes_decrypt_block,
        des_key_schedule,  des_encrypt_block, des_decrypt_block,
        rsa_generate_keypair, rsa_encrypt, rsa_decrypt
    PROVIDED: key/algorithm/salt state helpers, generate_key, exchange_key,
    the CTR wrappers (encrypt_with / decrypt_with / encrypt / decrypt).

KEY MODEL (hybrid): a typed passphrase derives a weak, repeatable key (so the
brute-force demo in Objective 4 can recover it); a blank passphrase gives a
strong random key (which resists brute force).

This is a teaching implementation, not production-grade security.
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


# AES-128 constants/helpers — module level so they are built once, not
# rebuilt on every block (hot path: live voice is ~2000 blocks/second).
SBox = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]

MDS = [
    [0x02, 0x03, 0x01, 0x01],
    [0x01, 0x02, 0x03, 0x01],
    [0x01, 0x01, 0x02, 0x03],
    [0x03, 0x01, 0x01, 0x02],
]


def _aes_xtime(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1) & 0xff


def _aes_shift_row(row, n):
    return row[n:] + row[:n]


def aes_encrypt_block(block16: bytes, round_keys: list) -> bytes:
    """
    AES-128 encrypt exactly one 16-byte block using the expanded round keys.

    RETURNS
        bytes -- the 16-byte ciphertext block.
    """
    mtx = [[0] * 4 for _ in range(4)]
    i = 0
    for c in range(4):
        for r in range(4):
            mtx[r][c] = block16[i]
            i += 1

    # initial round key addition
    key = round_keys[0]
    i = 0
    for c in range(4):
        for r in range(4):
            mtx[r][c] ^= key[i]
            i += 1
    
    # 9 main rounds
    for round in range(1, 10):
        # subBytes
        for c in range(4):
            for r in range(4):
                mtx[r][c] = SBox[mtx[r][c]]
        #shiftRows
        for r in range(1, 4):
            mtx[r] = _aes_shift_row(mtx[r], r)

        #mixColumns
        new_mtx = [[0] * 4 for _ in range(4)]
        for c in range(4):
            for r in range(4):
                new_mtx[r][c] = 0
                for k in range(4):
                    if MDS[r][k] == 1:
                        new_mtx[r][c] ^= mtx[k][c]
                    elif MDS[r][k] == 2:
                        new_mtx[r][c] ^= _aes_xtime(mtx[k][c])
                    elif MDS[r][k] == 3:
                        new_mtx[r][c] ^= _aes_xtime(mtx[k][c]) ^ mtx[k][c]

        mtx = new_mtx

        #addRoundKey
        key = round_keys[round]
        i = 0
        for c in range(4):
            for r in range(4):
                mtx[r][c] ^= key[i]
                i += 1
    
    # last round
    # subBytes
    for c in range(4):
        for r in range(4):
            mtx[r][c] = SBox[mtx[r][c]]
    #shiftRows
    for r in range(1, 4):
        mtx[r] = _aes_shift_row(mtx[r], r)

    #addRoundKey
    key = round_keys[10]
    i = 0
    for c in range(4):
        for r in range(4):
            mtx[r][c] ^= key[i]
            i += 1

    # convert to bytestream
    output = bytearray(16)
    i = 0
    for c in range(4):
        for r in range(4):
            output[i] = mtx[r][c]
            i += 1

    return bytes(output)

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
    16 bytes for AES-128, 8 bytes for DES. `algorithm` ("AES" or "DES")
    defaults to the currently selected one, get_algorithm().

    HYBRID key model -- two paths:
      - passphrase is None  -> a FRESH RANDOM key from `secrets`
        (cryptographically strong, not repeatable). This is the STRONG key:
        it resists the Objective 4 brute-force demo.
      - passphrase is a str -> a repeatable key derived from it (truncated
        SHA-256 of the UTF-8 text), so two people who type the same phrase get
        the same key. This is the WEAK key: a short or common passphrase falls
        to the wordlist brute force in Objective 4f.

    Both paths return exactly ALGO_KEYLEN[algorithm or get_algorithm()] bytes.

    RETURNS
        bytes -- the key. The caller usually passes it into exchange_key() as
        this side's contribution (the initiator's key becomes the session key).

    (This function does NOT install the key itself -- it returns it and lets
    the caller decide. That keeps "make a key" and "use this key" separate.)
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
    Agree on a shared session key over `channel` (the reliable TCP control
    channel), right after the handshake (1d). The key is protected with RSA
    and is never sent in the clear.

    `channel`       send_json/recv_json are used (see core/net/transport.py).
    `is_initiator`  True on the device that started the call; it orders the
                    messages so neither side blocks reading at once.
    `local_key`     this side's key material, from generate_key(). Only the
                    INITIATOR's key is used; the responder's is ignored.

    PROTOCOL
        responder -> initiator   {"rsa_pub": [e, n]}   a fresh RSA public key
                                 (rsa_generate_keypair; the private key stays
                                 on the responder)
        initiator -> responder   {"enc_key", "algo", "salt"}
                                 enc_key = rsa_encrypt(local_key, pub), base64;
                                 algo    = the initiator's selected cipher;
                                 salt    = a fresh 8-byte per-call salt
                                           (new_call_salt()), base64.

    SIDE EFFECTS
        Both sides end up with the same algorithm and call salt installed
        (set_algorithm / set_call_salt), so the selection made on one device
        propagates to the other. The caller installs the returned key with
        set_session_key(), after which encrypt()/decrypt() work.

    RETURNS
        bytes -- the agreed session key (identical on both devices).

    RAISES
        ValueError if the session key is too large for the RSA modulus.

    NOTE
        The exchange is encrypted but NOT authenticated: an active man in the
        middle can substitute its own RSA public key (Objective 4g,
        spoof_key_during_handshake). A short fingerprint both users verify
        out of band would defeat that.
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
