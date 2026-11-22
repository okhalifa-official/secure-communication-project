# SecureComm — implementation checklist

The UI, networking and audio are **done**. What's left is the **security science**:
a set of functions in `core/objectives/`. Each has a detailed step-by-step TODO
(no code) in its docstring, plus an "API available to you" box listing exactly
what you can call.

Tick a box when its function is implemented **and** you've seen it work in the app.
The app runs at every stage — an unfinished function just shows a friendly
`⚠ implement Objective X` message instead of crashing.

Legend:  `[x]` provided / done · `[ ]` you implement.

---

## Setup (once)

- [x] Create the virtualenv and install deps (`pip install -r requirements.txt`)
- [x] Confirm the app launches (`python main.py`) and all four tabs open
- [ ] Read this file top-to-bottom and open `core/objectives/` alongside it

---

## Objective 1 — Connect two devices over IP  · `core/objectives/connection.py`

- [x] **1a** Get / set IP and name this device — `get_local_ip()`, `suggest_device_name()` *(provided)*
- [x] **1b** Open a port on both devices — `open_listening_port()` *(provided)*
- [x] **1c** Find devices on the LAN / connect by IP — `start_discovery()`, `list_peers()`, `connect_to_ip()` *(provided)*
- [x] **1d** Handshake — **`perform_handshake(channel, is_initiator, local_name, local_audio_port) -> HandshakeResult`**
  - [x] build + exchange hello messages (name, audio_port, nonce, version), ordered by `is_initiator`
  - [x] validate the peer's hello (types, ranges, version) — reject malformed
  - [x] derive a shared `session_id` both sides compute the same way
  - [x] return a `HandshakeResult` (see `core/objectives/types.py`)
  - **Done when:** two devices reach "In call" and the status line shows a session id.

## Objective 2 — Send & receive voice packets  · `core/objectives/voice.py` *(all provided)*

- [x] **2a** Divide live audio into packets — `packetize()` / `AudioLink`
- [x] **2b** Send packets in order (A → B) — `AudioLink`
- [x] **2c** Receive packets in the same order — `AudioLink` (drops late/duplicate)
- [x] **2d** Turn the packets back into voice — `depacketize()` / `AudioLink`
  - *Plumbing in `core/net/audio_io.py`. The encrypt/decrypt step between capture and the network is Objective 3, injected into `AudioLink`.*

## Objective 3 — Encrypt & decrypt  · `core/objectives/crypto.py`

- [x] key state helpers — `set_session_key()`, `get_session_key()`, `has_session_key()`, `clear_session_key()` *(provided)*
- [ ] **3a** Generate an encryption key — **`generate_key(passphrase=None) -> bytes`**
  - [ ] random key when `passphrase is None` (use `secrets`)
  - [ ] derive a repeatable key from a passphrase (hash / KDF) otherwise
  - **Done when:** Encryption tab → "Preview generate_key()" shows a key fingerprint.
- [x] **3b** Exchange the key after the handshake — **`exchange_key(channel, is_initiator, local_key) -> bytes`**
  - [ ] Level 1: both sides end up with the SAME key (pre-shared, or send it over `channel`)
  - [ ] Level 2 *(optional)*: real key agreement (RSA / Diffie-Hellman) + a verified fingerprint
  - **Done when:** after connecting, Encryption tab shows "Key installed · fingerprint …" on both devices (matching).
- [ ] **3c** Encryption algorithm — **`encrypt(plaintext: bytes) -> bytes`** (reads `get_session_key()`)
- [ ] **3d** Decryption on the receiver — **`decrypt(ciphertext: bytes) -> bytes | None`** (return `None` to drop bad packets)
  - **Done when:** a call with the SAME passphrase sounds clear; a DIFFERENT passphrase sounds like noise.

## Objective 4 — Man in the middle  · `core/objectives/attack.py`

- [x] **4a** Put a third device on the channel — the relay *(provided, `core/attack_session.py`)*
- [ ] **4b** Spoof the message — **`spoof_message(packet, direction, attacker_key) -> bytes`**
- [x] **4c** Terminate the connection with the receiver — **`terminate_receiver(victim_channel, target_channel)`**
- [x] **4d** Terminate the connection with the sender — **`terminate_sender(victim_channel, target_channel)`**
- [ ] **4e** Alter the message — **`alter_message(packet, direction, attacker_key) -> bytes`**
- [ ] **4f** Brute force the key — **`brute_force_key(captured_packets) -> bytes | None`**
- [x] **4g** Spoof the key on the handshake — **`spoof_key_during_handshake(victim_channel, target_channel) -> (key_a, key_b)`**
  - **Demo goals:**
    - [ ] with the RIGHT key, Listen mode plays the real voice; with the WRONG key, only noise
    - [ ] Alter / Spoof visibly change what the victim hears (right key) or corrupt it (wrong key)
    - [ ] Terminate buttons drop the chosen side of the call
    - [ ] Brute force recovers a WEAK key from captured packets; a longer key resists it
    - [ ] Key-spoof succeeds against an **unauthenticated** exchange — and FAILS once you add the fingerprint check in 3b

---

## Stretch goals (optional)

- [ ] Replace the simple cipher with authenticated encryption (e.g. AES-GCM) in 3c/3d
- [ ] Add the spoken-fingerprint check to 3b and demonstrate it defeats 4g
- [ ] Add a replay-protection window in `decrypt()` (reject old sequence numbers)
- [ ] Write unit tests for `encrypt`/`decrypt` round-trips and the handshake
