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

from core import trace

# How many voice packets to log in FULL per direction before switching to a
# periodic running count (so a live call doesn't flood the log). Reset each
# call by reset_voice_trace().
_VOICE_TRACE_FULL = 3
_VOICE_TRACE_EVERY = 250
_voice_trace = {"send": 0, "recv": 0}


def reset_voice_trace() -> None:
    """[PLUMBING] Start a fresh per-call voice-log budget (called at call start)."""
    _voice_trace["send"] = 0
    _voice_trace["recv"] = 0

# ---- session key state (PROVIDED -- do not change the names) -------------
# encrypt()/decrypt() read this; exchange_key()/generate_key() set it via
# set_session_key(). Empty bytes means "no key yet".
_session_key = b""


def set_session_key(key: bytes) -> None:
    """[PROVIDED] Install the shared key that encrypt()/decrypt() will use."""
    global _session_key
    _session_key = bytes(key)
    trace.emit(trace.KEY, f"session key installed: {trace.hx(_session_key)} "
                          f"({len(_session_key)} bytes) · fingerprint "
                          f"{trace.fingerprint(_session_key)}")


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
    changed = name != _algorithm
    _algorithm = name
    if changed:
        trace.emit(trace.CIPHER, f"cipher set to {name} "
                                 f"({ALGO_KEYLEN[name]}-byte key, "
                                 f"{ALGO_BLOCK[name]}-byte block)")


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

InvSBox = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
]

MDS = [
    [0x02, 0x03, 0x01, 0x01],
    [0x01, 0x02, 0x03, 0x01],
    [0x01, 0x01, 0x02, 0x03],
    [0x03, 0x01, 0x01, 0x02],
]

InvMDS = [
    [0x0e, 0x0b, 0x0d, 0x09],
    [0x09, 0x0e, 0x0b, 0x0d],
    [0x0d, 0x09, 0x0e, 0x0b],
    [0x0b, 0x0d, 0x09, 0x0e],
]

Rcon = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
]

def aes_key_expansion(key16: bytes) -> list:
    """
    AES-128 key schedule: expand a 16-byte key into the round keys.

    RETURNS
        list -- the 11 round keys (each 16 bytes), in the form that
        aes_encrypt_block()/aes_decrypt_block() expect.
    """

    # Round 0 key
    round_keys = [bytearray(key16)]

    for round in range(1, 11):
        previous = round_keys[round - 1]

        # g function
        t = bytearray(previous[12:16])
        t = _aes_shift_row(t, 1)
        t = bytearray(SBox[b] for b in t)
        t[0] ^= Rcon[round - 1]

        rk = bytearray(16)
        for k in range(4):
            rk[k] = previous[k] ^ t[k]
        for i in range(4, 16):
            rk[i] = previous[i] ^ rk[i - 4]

        round_keys.append(rk)
        
    return round_keys


def _aes_xtime(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1) & 0xff


def _aes_gf_mul(a, b):
    # multiply two bytes in GF(2^8): add shifted copies of a wherever b has a 1 bit
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        b >>= 1
        a = _aes_xtime(a)
    return result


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
    mtx = [[0] * 4 for _ in range(4)]
    i = 0
    for c in range(4):
        for r in range(4):
            mtx[r][c] = block16[i]
            i += 1

    # initial round key addition (last round key first)
    key = round_keys[10]
    i = 0
    for c in range(4):
        for r in range(4):
            mtx[r][c] ^= key[i]
            i += 1

    # 9 main rounds
    for round in range(9, 0, -1):
        # invShiftRows
        for r in range(1, 4):
            mtx[r] = _aes_shift_row(mtx[r], 4 - r)

        # invSubBytes
        for c in range(4):
            for r in range(4):
                mtx[r][c] = InvSBox[mtx[r][c]]

        # addRoundKey
        key = round_keys[round]
        i = 0
        for c in range(4):
            for r in range(4):
                mtx[r][c] ^= key[i]
                i += 1

        # invMixColumns
        new_mtx = [[0] * 4 for _ in range(4)]
        for c in range(4):
            for r in range(4):
                new_mtx[r][c] = 0
                for k in range(4):
                    new_mtx[r][c] ^= _aes_gf_mul(InvMDS[r][k], mtx[k][c])

        mtx = new_mtx

    # last round
    # invShiftRows
    for r in range(1, 4):
        mtx[r] = _aes_shift_row(mtx[r], 4 - r)

    # invSubBytes
    for c in range(4):
        for r in range(4):
            mtx[r][c] = InvSBox[mtx[r][c]]

    # addRoundKey
    key = round_keys[0]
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


# DES tables — all 1-based (bit numbering starts at 1), so subtract 1 when
# indexing. Public constants, built once at module level like the AES ones.

# Initial permutation and its inverse (final permutation).
DES_IP = [
    58, 50, 42, 34, 26, 18, 10,  2, 60, 52, 44, 36, 28, 20, 12,  4,
    62, 54, 46, 38, 30, 22, 14,  6, 64, 56, 48, 40, 32, 24, 16,  8,
    57, 49, 41, 33, 25, 17,  9,  1, 59, 51, 43, 35, 27, 19, 11,  3,
    61, 53, 45, 37, 29, 21, 13,  5, 63, 55, 47, 39, 31, 23, 15,  7,
]

DES_FP = [
    40,  8, 48, 16, 56, 24, 64, 32, 39,  7, 47, 15, 55, 23, 63, 31,
    38,  6, 46, 14, 54, 22, 62, 30, 37,  5, 45, 13, 53, 21, 61, 29,
    36,  4, 44, 12, 52, 20, 60, 28, 35,  3, 43, 11, 51, 19, 59, 27,
    34,  2, 42, 10, 50, 18, 58, 26, 33,  1, 41,  9, 49, 17, 57, 25,
]

# Expansion (32 -> 48) and the round permutation P (32 -> 32).
DES_E = [
    32,  1,  2,  3,  4,  5,  4,  5,  6,  7,  8,  9,
     8,  9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32,  1,
]

DES_P = [
    16,  7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26,  5, 18, 31, 10,
     2,  8, 24, 14, 32, 27,  3,  9,
    19, 13, 30,  6, 22, 11,  4, 25,
]

# The 8 S-boxes, each 4 rows of 16 values, indexed [box][row][column].
DES_S = [
    [
        [14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7],
        [ 0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8],
        [ 4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0],
        [15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13],
    ],
    [
        [15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10],
        [ 3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5],
        [ 0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15],
        [13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9],
    ],
    [
        [10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8],
        [13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1],
        [13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7],
        [ 1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12],
    ],
    [
        [ 7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15],
        [13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9],
        [10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4],
        [ 3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14],
    ],
    [
        [ 2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9],
        [14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6],
        [ 4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14],
        [11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3],
    ],
    [
        [12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11],
        [10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8],
        [ 9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6],
        [ 4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13],
    ],
    [
        [ 4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1],
        [13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6],
        [ 1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2],
        [ 6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12],
    ],
    [
        [13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7],
        [ 1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2],
        [ 7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8],
        [ 2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11],
    ],
]

# Key schedule: PC-1 (64 -> 56), PC-2 (56 -> 48), and the per-round shifts.
DES_PC1 = [
    57, 49, 41, 33, 25, 17,  9,  1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27, 19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,  7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29, 21, 13,  5, 28, 20, 12,  4,
]

DES_PC2 = [
    14, 17, 11, 24,  1,  5,  3, 28, 15,  6, 21, 10,
    23, 19, 12,  4, 26,  8, 16,  7, 27, 20, 13,  2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
]

DES_SHIFT = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]


def _des_bytes_to_bits(data):
    bits = []
    for byte in data:
        for k in range(7, -1, -1):
            bits.append((byte >> k) & 1)
    return bits


def _des_bits_to_bytes(bits):
    out = bytearray(len(bits) // 8)
    for i in range(len(out)):
        value = 0
        for k in range(8):
            value = (value << 1) | bits[i * 8 + k]
        out[i] = value
    return bytes(out)


def _des_permute(bits, table):
    # table is 1-based, so subtract 1 for the 0-based Python list
    out = [0] * len(table)
    for i in range(len(table)):
        out[i] = bits[table[i] - 1]
    return out


def _des_left_rotate(bits, n):
    return bits[n:] + bits[:n]


def _des_f(r_bits, subkey):
    # 1. Expansion E: 32 -> 48
    expanded = _des_permute(r_bits, DES_E)

    # 2. XOR with the 48-bit round subkey
    xored = [0] * 48
    for i in range(48):
        xored[i] = expanded[i] ^ subkey[i]

    # 3. S-box substitution: eight 6-bit groups -> eight 4-bit outputs
    sbox_out = [0] * 32
    for box in range(8):
        b = box * 6
        row = (xored[b] << 1) | xored[b + 5]
        col = (xored[b + 1] << 3) | (xored[b + 2] << 2) | (xored[b + 3] << 1) | xored[b + 4]
        value = DES_S[box][row][col]
        for k in range(4):
            sbox_out[box * 4 + k] = (value >> (3 - k)) & 1

    # 4. Permutation P
    return _des_permute(sbox_out, DES_P)


def des_key_schedule(key8: bytes) -> list:
    """
    DES key schedule: derive the 16 round subkeys from an 8-byte key.

    RETURNS
        list -- the 16 subkeys, in the form that des_encrypt_block()/
        des_decrypt_block() expect.
    """
    bits = _des_permute(_des_bytes_to_bits(key8), DES_PC1)   # 56 bits
    C = bits[0:28]
    D = bits[28:56]

    subkeys = []
    for i in range(16):
        C = _des_left_rotate(C, DES_SHIFT[i])
        D = _des_left_rotate(D, DES_SHIFT[i])
        subkeys.append(_des_permute(C + D, DES_PC2))         # 48 bits

    return subkeys


def des_encrypt_block(block8: bytes, subkeys: list) -> bytes:
    """
    Single-DES encrypt exactly one 8-byte block using the 16 subkeys.

    RETURNS
        bytes -- the 8-byte ciphertext block.
    """
    bits = _des_permute(_des_bytes_to_bits(block8), DES_IP)
    L = bits[0:32]
    R = bits[32:64]

    for i in range(16):
        f_out = _des_f(R, subkeys[i])
        new_R = [0] * 32
        for j in range(32):
            new_R[j] = L[j] ^ f_out[j]
        L = R
        R = new_R

    preoutput = R + L                 # final swap: R before L
    return _des_bits_to_bytes(_des_permute(preoutput, DES_FP))


def des_decrypt_block(block8: bytes, subkeys: list) -> bytes:
    """
    Single-DES decrypt exactly one 8-byte block -- the inverse of
    des_encrypt_block().

    RETURNS
        bytes -- the 8-byte plaintext block.
    """
    # Identical to encryption, but the subkeys are consumed in reverse order
    # (subkey 16 first, subkey 1 last) -- the Feistel structure undoes itself.
    bits = _des_permute(_des_bytes_to_bits(block8), DES_IP)
    L = bits[0:32]
    R = bits[32:64]

    for i in range(16):
        f_out = _des_f(R, subkeys[15 - i])
        new_R = [0] * 32
        for j in range(32):
            new_R[j] = L[j] ^ f_out[j]
        L = R
        R = new_R

    preoutput = R + L
    return _des_bits_to_bytes(_des_permute(preoutput, DES_FP))


# RSA number-theory helpers. Python's big ints do the arithmetic; the maths
# (modular exponentiation, primality, modular inverse) is written out by hand.

def _rsa_modpow(base, exp, mod):
    # square-and-multiply: cost scales with the exponent's bit length
    result = 1
    base = base % mod
    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        exp = exp >> 1
        base = (base * base) % mod
    return result


def _rsa_gcd(a, b):
    while b != 0:
        a, b = b, a % b
    return a


def _rsa_egcd(a, b):
    # returns (g, x, y) with a*x + b*y = g = gcd(a, b)
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = _rsa_egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)


def _rsa_modinv(a, m):
    g, x, _ = _rsa_egcd(a % m, m)
    if g != 1:
        raise ValueError("no modular inverse -- a not coprime to m")
    return x % m


def _rsa_is_probable_prime(n, rounds=40):
    # Miller-Rabin probabilistic test
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    # write n - 1 = d * 2^r  with d odd
    d = n - 1
    r = 0
    while d % 2 == 0:
        d = d // 2
        r += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2        # base in [2, n-2]
        x = _rsa_modpow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        composite = True
        for _ in range(r - 1):
            x = (x * x) % n
            if x == n - 1:
                composite = False
                break
        if composite:
            return False
    return True


def _rsa_random_prime(bits):
    while True:
        candidate = int.from_bytes(secrets.token_bytes((bits + 7) // 8), "big")
        candidate &= (1 << bits) - 1            # keep exactly `bits` bits
        candidate |= (1 << (bits - 1))          # top bit set -> really `bits` bits
        candidate |= 1                          # low bit set -> odd
        if _rsa_is_probable_prime(candidate):
            return candidate


def rsa_generate_keypair(bits: int = 1024) -> tuple:
    """
    Generate an RSA key pair of roughly `bits` bits (random primes, e, d).

    RETURNS
        tuple -- (public, private), in the form that rsa_encrypt()/
        rsa_decrypt() expect.
    """
    half = bits // 2
    p = _rsa_random_prime(half)
    q = _rsa_random_prime(half)
    while q == p:
        q = _rsa_random_prime(half)

    n = p * q
    phi = (p - 1) * (q - 1)

    e = 65537
    while _rsa_gcd(e, phi) != 1:
        e += 2

    d = _rsa_modinv(e, phi)
    return ((e, n), (d, n))


def rsa_encrypt(data: bytes, public) -> bytes:
    """
    RSA-encrypt a short `data` blob (e.g. a session key) with the public key.

    RETURNS
        bytes -- the ciphertext.
    """
    e, n = public
    # prepend a 0x01 sentinel so the integer always has a known nonzero leading
    # byte -- this is what lets rsa_decrypt recover the exact original length.
    m = int.from_bytes(b"\x01" + data, "big")
    c = _rsa_modpow(m, e, n)
    size = (n.bit_length() + 7) // 8            # modulus width in bytes
    return c.to_bytes(size, "big")


def rsa_decrypt(data: bytes, private) -> bytes:
    """
    RSA-decrypt `data` with the private key -- the inverse of rsa_encrypt().

    RETURNS
        bytes -- the recovered plaintext.
    """
    d, n = private
    c = int.from_bytes(data, "big")
    m = _rsa_modpow(c, d, n)
    mb = m.to_bytes((m.bit_length() + 7) // 8, "big")   # minimal width
    return mb[1:]                                       # drop the 0x01 sentinel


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
        trace.emit(trace.KEX, "responder: generating RSA keypair…")
        pub, priv = rsa_generate_keypair()                  # ((e, n), (d, n))
        trace.emit(trace.KEX, f"responder: RSA public key e={pub[0]} "
                              f"n={trace.hx_int(pub[1])}; sending it to the caller")
        channel.send_json({"rsa_pub": [pub[0], pub[1]]})
        m = channel.recv_json()
        enc = base64.b64decode(m["enc_key"])
        trace.emit(trace.KEX, f"responder: received RSA-encrypted session key "
                              f"{trace.hx(enc)} ({len(enc)} bytes)")
        key = rsa_decrypt(enc, priv)
        trace.emit(trace.KEX, f"responder: RSA-decrypted session key → "
                              f"{trace.hx(key)} ({len(key)} bytes)")
        set_algorithm(m["algo"])
        set_call_salt(base64.b64decode(m["salt"]))
        trace.emit(trace.KEX, f"responder: adopted caller's cipher={m['algo']} "
                              f"salt={trace.hx(base64.b64decode(m['salt']))}")
        return key

    m = channel.recv_json()
    pub = (m["rsa_pub"][0], m["rsa_pub"][1])
    trace.emit(trace.KEX, f"caller: received RSA public key e={pub[0]} "
                          f"n={trace.hx_int(pub[1])}")
    algo = get_algorithm()
    salt = new_call_salt()
    modulus_bytes = (pub[1].bit_length() + 7) // 8
    if len(local_key) >= modulus_bytes:
        raise ValueError("session key too large for RSA modulus")
    trace.emit(trace.KEX, f"caller: session key {trace.hx(local_key)} "
                          f"({len(local_key)} bytes) · minted salt "
                          f"{trace.hx(salt)}")
    enc = rsa_encrypt(local_key, pub)
    trace.emit(trace.KEX, f"caller: RSA-encrypted the key → {trace.hx(enc)} "
                          f"({len(enc)} bytes); sending with cipher={algo}")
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


def _trace_voice(direction, packet_in, packet_out, key, algo, salt):
    """[PLUMBING] Throttled per-packet log: the first few packets of each call
    in full (seq, counter block, keystream, payload before/after), then a
    periodic running count so a live call doesn't flood the log."""
    n = _voice_trace[direction]
    _voice_trace[direction] = n + 1
    verb = "encrypt" if direction == "send" else "decrypt"
    if n < _VOICE_TRACE_FULL:
        block_size = ALGO_BLOCK[algo]
        seq = int.from_bytes(packet_in[:_HEADER_BYTES], "big")
        base = int.from_bytes(salt, "big") * (2 ** 32) + (seq & 0xFFFFFFFF)
        ctr0 = (base * BLOCKS_PER_PACKET) % (2 ** (8 * block_size))
        ctr0_bytes = ctr0.to_bytes(block_size, "big")
        ks0 = _block_encryptor(algo, key)(ctr0_bytes)
        pin = packet_in[_HEADER_BYTES:_HEADER_BYTES + 4]
        pout = packet_out[_HEADER_BYTES:_HEADER_BYTES + 4]
        # full counter/keystream block (short enough) so each packet is
        # visibly distinct -- the low bytes carry the per-packet counter.
        trace.emit(trace.VOICE,
                   f"{verb} pkt#{seq} [{algo}] ctr0={trace.hx(ctr0_bytes, block_size)} "
                   f"keystream0={trace.hx(ks0, block_size)} payload "
                   f"{trace.hx(pin, 4)}→{trace.hx(pout, 4)}")
    elif n == _VOICE_TRACE_FULL:
        trace.emit(trace.VOICE, f"…{verb}ing further {algo} packets (1 log line "
                                f"every {_VOICE_TRACE_EVERY})")
    elif n % _VOICE_TRACE_EVERY == 0:
        trace.emit(trace.VOICE, f"{verb}ed {n} {algo} packets so far "
                                f"(salt {trace.hx(salt)})")


def encrypt(plaintext: bytes) -> bytes:
    """
    Encrypt one outgoing packet with the session key, selected algorithm and
    per-call salt. Raises ValueError if no session key is installed.
    """
    key = get_session_key()
    if not key:
        raise ValueError("Cannot encrypt without an installed session key")
    algo, salt = get_algorithm(), get_call_salt()
    out = encrypt_with(plaintext, key, algo, salt)
    _trace_voice("send", plaintext, out, key, algo, salt)
    return out


def decrypt(ciphertext: bytes) -> bytes | None:
    """
    Decrypt one incoming packet. Returns None if no session key is installed
    or the packet is malformed (the caller drops it).
    """
    key = get_session_key()
    if not key:
        return None
    algo, salt = get_algorithm(), get_call_salt()
    out = decrypt_with(ciphertext, key, algo, salt)
    if out is not None:
        _trace_voice("recv", ciphertext, out, key, algo, salt)
    return out
