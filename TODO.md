# SecureComm — implementation checklist

The UI, networking and audio are **done**. What's left is the **security science**:
a set of functions in `core/objectives/`. Each has a detailed step-by-step TODO
(no code) in its docstring, plus an "API available to you" box listing exactly
what you can call.

Tick a box when its function is implemented **and** you've seen it work in the app.
The app runs at every stage — an unimplemented primitive just shows a friendly
`⚠ Implement aes_key_expansion — see docs/crypto_implementation_guide.md`
message instead of crashing.

Legend:  `[x]` provided / done · `[ ]` you implement (to do).

> **Objective 3 and 4 were reworked.** The **only** code left to write is the
> nine from-scratch crypto primitives in Objective 3 (AES-128, single DES, RSA).
> Everything built on top of them — CTR mode, the RSA key exchange, the cipher
> selector, the attacks, the simulated network — is **provided and tested**.
> Follow **`docs/crypto_implementation_guide.md`**.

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

Selectable voice cipher (**AES-128** or **single DES**, chosen in the Encryption
tab and propagated to the peer) in **CTR mode**; the session key is exchanged
with **RSA**. Hybrid keys: a typed passphrase → weak/derived key; blank → strong
random key.

**Provided (done):**

- [x] key / algorithm / salt state helpers — `set_session_key()`, `get_session_key()`, `has_session_key()`, `clear_session_key()`, `set_algorithm()`, `get_algorithm()`, `set_call_salt()`, `get_call_salt()`
- [x] **3a** Generate a key — `generate_key(passphrase=None, algorithm=None)` (16 bytes AES / 8 bytes DES; passphrase → SHA-256-derived weak key, `None` → `secrets` random key)
- [x] **3b** Exchange the key — `exchange_key(channel, is_initiator, local_key)` (RSA-protected; propagates the algorithm + per-call salt)
- [x] **3c/3d** CTR wrappers — `encrypt()` / `decrypt()` and the explicit-key `encrypt_with()` / `decrypt_with()` (header in clear, payload CTR-encrypted)
- [x] Encryption-tab cipher selector (AES / DES) wired through the session and the network

**You implement from scratch (no crypto libraries)** — spec in `docs/crypto_implementation_guide.md`:

- [ ] **AES-128**
  - [ ] `aes_key_expansion(key16) -> list`
  - [ ] `aes_encrypt_block(block16, round_keys) -> bytes`
  - [ ] `aes_decrypt_block(block16, round_keys) -> bytes`
- [ ] **Single DES**
  - [ ] `des_key_schedule(key8) -> list`
  - [ ] `des_encrypt_block(block8, subkeys) -> bytes`
  - [ ] `des_decrypt_block(block8, subkeys) -> bytes`
- [ ] **RSA**
  - [ ] `rsa_generate_keypair(bits=1024) -> ((e, n), (d, n))`
  - [ ] `rsa_encrypt(data, public) -> bytes`
  - [ ] `rsa_decrypt(data, private) -> bytes`
- **Self-check:** the known-answer tests in `tests/test_crypto.py` (AES FIPS-197, DES, RSA round-trip) are **skipped** until you finish. Delete a test's `@pytest.mark.skip` decorator and run `python -m pytest tests/test_crypto.py`; green = the primitive is correct.
- **Done when:** a call with the SAME passphrase sounds clear under both AES and DES; a DIFFERENT passphrase sounds like noise; Encryption tab shows "Key installed · fingerprint …" matching on both devices.

> Until the primitives exist, the app still launches; starting a call shows the friendly `⚠ Implement aes_key_expansion — see docs/crypto_implementation_guide.md` message.

## Objective 4 — Man in the middle  · `core/objectives/attack.py`

All provided — nothing to implement here. They become fully demonstrable once the
Objective 3 primitives work.

- [x] **4a** Put a third device on the channel — the relay *(`core/attack_session.py`)*; defaults to a **transparent relay** (`relay_message`) so the recipient hears the sender's real voice
- [x] **4b** Spoof the message — `spoof_message(packet, direction, attacker_key)`
- [x] **4c** Terminate the connection with the receiver — `terminate_receiver(victim_channel, target_channel)`
- [x] **4d** Terminate the connection with the sender — `terminate_sender(victim_channel, target_channel)`
- [x] **4e** Alter the message — `alter_message(packet, direction, attacker_key)`
- [x] **4f** Brute force the key — `brute_force_key(captured_packets) -> bytes | None` (algorithm-aware wordlist search; recovers a weak/passphrase key)
- [x] **4g** RSA key-spoof on the handshake — `spoof_key_during_handshake(victim_channel, target_channel) -> SpoofResult`
- [x] **Simulated network-password brute force** — `core/net/sim_network.py` (`SimNetwork`, `brute_force_network_password`) + Attack-tab "Join network (brute force)"; the attacker joins from a wordlist with no prior device IPs (in-memory simulation only)
- [x] **Passive** mode recovers the key and plays the **real decoded voice**; **active** mode defaults to the transparent relay
  - **Demo goals** (verify in the app once Objective 3 works):
    - [ ] Passive + weak (passphrase) key: brute force recovers it and you hear the real voice; with a strong (blank-passphrase) key it fails and you hear only noise
    - [ ] Active (transparent relay): the recipient hears the sender's real voice; Alter / Spoof visibly change it
    - [ ] Terminate buttons drop the chosen side of the call
    - [ ] Network brute force joins a weak-password network and fails against a strong one
    - [ ] RSA key-spoof succeeds against the **unauthenticated** exchange — and would FAIL once a verified key fingerprint is added (stretch goal)

---

## Stretch goals (optional)

- [ ] Replace CTR with authenticated encryption (e.g. AES-GCM) in 3c/3d
- [ ] Add RSA padding (OAEP) to `rsa_encrypt` / `rsa_decrypt`
- [ ] Add the spoken-fingerprint check to 3b and demonstrate it defeats 4g
- [ ] Add a replay-protection window in `decrypt()` (reject old sequence numbers)
- [ ] Extend the tests for the handshake (CTR / exchange / attack tests already exist in `tests/`)
