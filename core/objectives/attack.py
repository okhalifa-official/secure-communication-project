"""
Objective 4 -- Man in the middle: passive and active attacks.

    4a  put a third device on the channel ........ [PROVIDED] (the relay, in
                                                    core/attack_session.py)
    4b  spoof the message ........................ [TODO] spoof_message()
    4c  terminate the connection with the receiver [TODO] terminate_receiver()
    4d  terminate the connection with the sender . [TODO] terminate_sender()
    4e  alter the message ........................ [TODO] alter_message()
    4f  brute force the key ...................... [TODO] brute_force_key()
    4g  spoof the key on the handshake ........... [TODO] spoof_key_during_handshake()

HOW THE ATTACK IS STAGED (provided):
    The attacker advertises itself on the LAN under a chosen name (e.g. "Bob").
    A victim who picks it connects to the attacker; the attacker opens its own
    connection to the REAL target and relays everything between them:

        victim  <--->  ATTACKER (relay)  <--->  real target

    core/attack_session.py runs that relay and the discovery/socket plumbing
    (4a). For every relayed voice packet it calls your tap functions below;
    buttons in the Attack tab call the terminate / brute-force ones. So you
    write only the *attack logic*, not the networking.

THE WHOLE POINT:
    Being in the middle is not enough. The relayed audio is encrypted with the
    call's key (Objective 3). With the WRONG key the attacker only sees noise;
    the alter/spoof attacks just corrupt the call. The attacks become powerful
    only if the attacker also gets the key -- by brute force (4f) if the key is
    weak, or by spoofing the key exchange (4g) if it isn't authenticated. That
    contrast is the lesson: authenticate the key exchange and the MITM fails.

API AVAILABLE TO YOU (in every function below)
    A packet is  4-byte sequence number + 16-bit little-endian PCM samples:
        from core.objectives.voice import packetize, depacketize, PACKET_HEADER
        seq_pcm = depacketize(packet)      -> (seq, pcm) or None if wrong size
        packet  = packetize(pcm, seq)      -> rebuild a packet
    Work on PCM samples with the `array` module:
        import array;  s = array.array("h"); s.frombytes(pcm)   # signed 16-bit
        ... modify s[i], clamp to [-32768, 32767] ...;  pcm = s.tobytes()
    Reuse your Objective 3 cipher with the ATTACKER's key (not the global one):
        write a small xor/decrypt helper here that takes (data, attacker_key),
        or import your crypto functions -- but remember crypto.encrypt/decrypt
        read the GLOBAL session key, so for attacker_key pass it explicitly.
    Control channels (victim_channel / target_channel) are Channel objects:
        .send_json(obj) / .recv_json() / .send_bytes(b) / .recv_bytes()
        .peer_ip / .sock / .close()
"""


# ==========================================================================
# 4b -- spoof the message                                             [TODO]
# ==========================================================================

from core.objectives.crypto import generate_key
import array
from core.objectives.voice import packetize, depacketize

import wave
import struct
from pathlib import Path
from functools import lru_cache

def _encrypt_with_key(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("Attacker key cannot be empty")

    return bytes(
        (byte + key[i % len(key)]) % 256
        for i, byte in enumerate(data)
    )


def _decrypt_with_key(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("Attacker key cannot be empty")

    return bytes(
        (byte - key[i % len(key)]) % 256
        for i, byte in enumerate(data)
    )

@lru_cache(maxsize=1)
def _load_attack_audio():
    path = (
        Path(__file__).resolve().parents[2]
        / "attack_audio.wav"
    )

    with wave.open(str(path), "rb") as wav:
        if wav.getnchannels() != 1:
            raise ValueError("Audio must be mono")

        if wav.getsampwidth() != 2:
            raise ValueError("Audio must be 16-bit PCM")

        if wav.getframerate() != 16000:
            raise ValueError("Audio must be 16000 Hz")

        if wav.getcomptype() != "NONE":
            raise ValueError("Audio must be uncompressed")

        audio = wav.readframes(wav.getnframes())

    if not audio:
        raise ValueError("Audio file is empty")

    return audio


def _sound_frame(sequence, pcm_length):
    if pcm_length <= 0 or pcm_length % 2:
        raise ValueError("Invalid PCM length")

    audio = _load_attack_audio()

    start = (sequence * pcm_length) % len(audio)

    repeats = (
        start + pcm_length + len(audio) - 1
    ) // len(audio)

    return (audio * repeats)[start:start + pcm_length]

def spoof_message(packet: bytes, direction: str, attacker_key: bytes) -> bytes:
    """
    [TODO -- Objective 4b] Replace a relayed voice packet with content the
    attacker invents, then return the bytes to forward in its place.

    `packet`        the original on-wire packet (encrypted with the call key).
    `direction`     "victim->target" or "target->victim" -- so you can spoof
                    only one direction (e.g. make the victim hear a fake reply).
    `attacker_key`  the key the attacker is using (from the Attack tab's key
                    box, or a key you recovered in 4f/4g). May be wrong!

    STEPS:
      1. To forge *meaningful* audio you need the right key: decrypt `packet`
         with `attacker_key` (reuse your Objective 3 decrypt logic / cipher),
         recover the 4-byte sequence number + PCM.
         If the key is wrong, decryption gives noise -- note that and decide to
         either give up (return `packet` unchanged) or forward garbage.
      2. Build the PCM you want the other side to hear (silence, a tone, a
         pre-recorded snippet, a looped frame...). KEEP the sequence number
         sensible (reuse the original's, or keep it increasing) or the
         receiver's replay check will drop your packet.
      3. Re-encrypt your forged (seq + PCM) with `attacker_key` and return it.

    RETURNS
        bytes -- the packet to forward instead of the original.
    """
    if not attacker_key:
        return packet

    if direction != "target->victim":
        return packet

    try:
        clear_packet = _decrypt_with_key(packet, attacker_key)
        decoded = depacketize(clear_packet)

        if decoded is None:
            return packet

        sequence, original_pcm = decoded

        fake_pcm = _sound_frame(
            sequence, len(original_pcm)
        )
        fake_packet = packetize(fake_pcm, sequence)

        return _encrypt_with_key(fake_packet, attacker_key)

    except (OSError, wave.Error, ValueError,
            TypeError, OverflowError):
        return packet


# ==========================================================================
# 4c / 4d -- terminate one side                                       [TODO]
# ==========================================================================

def terminate_receiver(victim_channel, target_channel) -> None:
    """
    [TODO -- Objective 4c] Tear down the call for the RECEIVER (the real
    target) while deciding what the sender (victim) sees.

    You are the man in the middle and hold BOTH control channels:
        `victim_channel`  -- reliable channel to the victim who dialed in.
        `target_channel`  -- reliable channel to the real target.
    (Both are core.net.transport.Channel: send_json / send_bytes / close.)

    STEPS (pick your effect):
      - To cut the receiver: send it a protocol "bye"/hangup over
        `target_channel` (a forged message, as if the victim hung up), then
        close `target_channel`. See core/net/transport.py and how a normal
        hangup looks in core/session.py ("bye").
      - Decide whether to ALSO drop the victim or leave it hanging (so it keeps
        talking to no one -- a denial of service). Leaving `victim_channel`
        open while the target is gone demonstrates a half-open attack.

    RETURNS None. Raise nothing -- swallow socket errors (the peer may already
    be gone).
    """
    message = {"type": "bye"}
    try:
        target_channel.send_json(message)
    except Exception:
        pass
    try:
        target_channel.close()
    except Exception:
        pass


def terminate_sender(victim_channel, target_channel) -> None:
    """
    [TODO -- Objective 4d] Mirror of 4c: tear down the call for the SENDER (the
    victim who dialed in), e.g. forge a "bye" toward `victim_channel` and close
    it, deciding what to do with `target_channel`.

    Same channels and rules as terminate_receiver(). RETURNS None.
    """
    message = {"type": "bye"}
    try:
        victim_channel.send_json(message)
    except Exception:
        pass
    try:
        victim_channel.close()
    except Exception:
        pass

# ==========================================================================
# 4e -- alter the message                                             [TODO]
# ==========================================================================

def alter_message(packet: bytes, direction: str, attacker_key: bytes) -> bytes:
    """
    [TODO -- Objective 4e] MODIFY a relayed voice packet (rather than replacing
    it wholesale as in 4b) and return the bytes to forward.

    `packet`, `direction`, `attacker_key` -- as in spoof_message().

    STEPS:
      1. Decrypt `packet` with `attacker_key` to get (seq, PCM). Wrong key ->
         you can't meaningfully alter; you'll just corrupt the stream.
      2. Transform the PCM samples: e.g. add noise, overdrive/distort, lower
         the volume, or zero them to inject silence. PCM here is 16-bit signed
         little-endian samples -- clamp to [-32768, 32767] after maths.
      3. Re-encrypt (seq + altered PCM) with `attacker_key` and return it.

    This is the "active tamper" demo: with the right key you change what the
    victim hears; with the wrong key you just make it hiss. RETURNS bytes.
    """
    if not attacker_key:
        return packet

    try:
        clear_packet = _decrypt_with_key(packet, attacker_key)
        decoded = depacketize(clear_packet)

        if decoded is None:
            return packet

        sequence, pcm = decoded

        if len(pcm) % 2 != 0:
            return packet

        injected = _sound_frame(sequence, len(pcm))
        n = len(pcm) // 2
        original_samples = struct.unpack(f"<{n}h", pcm)
        injected_samples = struct.unpack(f"<{n}h", injected)

        mixed = []
        for original, added in zip(original_samples, injected_samples):
            value = int(original * 0.35 + added * 0.65)
            mixed.append(max(-32768, min(32767, value)))

        altered_pcm = struct.pack(f"<{n}h", *mixed)
        altered_packet = packetize(altered_pcm, sequence)
        return _encrypt_with_key(altered_packet, attacker_key)

    except (OSError, wave.Error, ValueError,
            TypeError, OverflowError, struct.error):
        return packet

# ==========================================================================
# 4f -- brute force the key                                           [TODO]
# ==========================================================================

def brute_force_key(captured_packets: list) -> bytes | None:
    """
    [TODO -- Objective 4f] Try to RECOVER the call key from captured ciphertext
    -- the attack that justifies using a strong key / real crypto.

    `captured_packets` -- a list of raw encrypted packets the relay recorded.

    STRATEGY (known-plaintext helps a lot):
      - Each packet starts with a 4-byte sequence number that counts up from 0.
      - So you often KNOW (or can guess) the first few plaintext bytes of each
        packet. For a simple XOR/add cipher that leaks key bytes directly.
      - Otherwise: enumerate candidate keys in your key space, "decrypt" the
        captured packets with each, and test whether the result is PLAUSIBLE
        audio (e.g. the recovered sequence numbers increase by 1 across
        consecutive packets; PCM amplitudes are in a speech-like range).
      - Return the first key that passes your plausibility test.

    Keep the search space small for the demo (short keys / limited charset) so
    it finishes quickly -- the point is to SHOW that a weak key falls, and that
    lengthening it / using real crypto makes this infeasible.

    RETURNS
        bytes -- the recovered key, or None if the search failed.
    """
    raise NotImplementedError(
        "Objective 4f: implement brute_force_key() in core/objectives/attack.py")


# ==========================================================================
# 4g -- spoof the key on the handshake                                [TODO]
# ==========================================================================

def spoof_key_during_handshake(victim_channel, target_channel):
    """
    [TODO -- Objective 4g] The strongest MITM: instead of relaying the key
    exchange untouched, the attacker runs its OWN key exchange with EACH side,
    ending up with two keys it controls -- one shared with the victim, one with
    the target. It can then read and rewrite everything in real time.

        victim <-- key A --> ATTACKER <-- key B --> target

    You hold both reliable channels (`victim_channel`, `target_channel`). This
    function stands in the middle of Objective 3b's exchange_key() on both
    sides:
      1. Play the TARGET's role toward the victim: run your side of the key
         exchange over `victim_channel`, so the victim thinks it agreed a key
         with the real target. Keep that key as key A.
      2. Play the VICTIM's role toward the target: run the key exchange over
         `target_channel`. Keep that key as key B.
      3. Return (key_a, key_b). The relay then decrypts each packet with the
         key for the side it came from and re-encrypts with the other side's
         key, transparently -- now 4b/4e work even if the key is strong.

    WHY THIS IS THE LESSON:
      This succeeds ONLY because the key exchange is not authenticated. If the
      two real users verify a fingerprint of their agreed key (see Objective 3b
      Level 2), keys A and B produce DIFFERENT fingerprints and the attack is
      detected. Implement that defence in Objective 3 and this attack should
      fail -- demonstrate both.

    RETURNS
        (key_a: bytes, key_b: bytes)
    """
    victim_msg = victim_channel.recv_json()
    victim_real_key = bytes.fromhex(victim_msg["key"])
    #print(f"Victim's real key: {victim_real_key.hex()}")

    key_b = generate_key()
    target_channel.send_json({"key": key_b.hex()})

    return (victim_real_key, key_b)
