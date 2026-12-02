# AES/DES/RSA Selectable Voice Cipher + Reworked MITM — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the voice cipher a network-propagated, operator-selectable choice of hand-written AES-128 or single DES (CTR mode), exchange the key with hand-written RSA, and rework the MITM so the passive attacker hears the real voice and the active attacker preserves the sender's voice — with an in-app simulated network-password brute-force.

**Architecture:** The three cryptographic *primitives* (AES block, DES block, RSA) are stubs the project owner fills from a companion guide; everything that calls them is primitive-agnostic. `crypto.py` wraps whichever block cipher is selected in CTR mode (length-preserving, per-call salt) and dispatches via module state. RSA protects a one-time key exchange that also propagates the algorithm and salt. The MITM holds two keys at once through stateless explicit-key helpers and relays transparently by default.

**Tech Stack:** Python 3.12 stdlib only (no crypto libraries for the graded primitives), CustomTkinter UI, existing `core/net` TCP/UDP plumbing.

**Spec:** `docs/superpowers/specs/2026-12-02-aes-des-rsa-secure-voice-design.md`

## Global Constraints

- **No crypto libraries for the primitives.** AES, DES, RSA are hand-written; test doubles in test code are not the graded primitives and are allowed.
- **App always launches.** An unimplemented primitive raises `NotImplementedError`; callers catch it and show a friendly `⚠ implement …` message — never crash.
- **Packet shape fixed:** `4-byte big-endian sequence number + 640 bytes LE 16-bit PCM`. The cipher must preserve length; the 4-byte header stays in clear, only the 640-byte payload is encrypted.
- **Fixed signatures:** `encrypt(plaintext: bytes) -> bytes`, `decrypt(ciphertext: bytes) -> bytes | None` take no key/algorithm argument (read module state). `generate_key`, `exchange_key`, the state helpers, and the Objective-4 attack function names keep their existing names.
- **Algorithm names** are exactly `"AES"` and `"DES"`. Default when unset: `"AES"`.
- **Sizes:** AES-128 (16-byte key, 16-byte block), single DES (8-byte key, 8-byte block), RSA-1024 for the key exchange, per-call CTR salt = 8 random bytes.

## Review Focus

- **Wrong-size / corrupt packet into `decrypt`** → returns `None` (dropped), never raises. *(Test in Task 2.)*
- **`decrypt`/`encrypt` called with no key installed or a primitive still a stub** → friendly behavior (`decrypt` returns `None`; `encrypt` raises `ValueError` for no-key, `NotImplementedError` surfaces as the friendly warning), app stays up. *(Test in Task 2 + Task 1.)*
- **Salt present on one side only / mismatched** → keystream differs → recovered audio is noise, no crash; both sides must receive the salt in the exchange. *(Test in Task 4.)*
- **Session key larger than the RSA modulus block** → must be rejected/handled, not silently truncated (16-byte key fits a 1024-bit modulus in one block; guard it). *(Test in Task 4.)*
- **`brute_force_key` when no algorithm is set / empty capture list** → defaults to AES, returns `None` on empty input, never raises. *(Test in Task 7.)*

---

## Task 1: Crypto module state + primitive stubs + block-cipher adapter

**Files:**
- Modify: `core/objectives/crypto.py`
- Test: `tests/test_crypto_state.py` (create)

**Interfaces:**
- Produces:
  - `set_algorithm(name: str) -> None` / `get_algorithm() -> str` (default `"AES"`; rejects anything but `"AES"`/`"DES"` with `ValueError`)
  - `set_call_salt(salt: bytes) -> None` / `get_call_salt() -> bytes` (default `b""`)
  - Primitive stubs (owner fills, each raises `NotImplementedError("Implement <name> …")`):
    `aes_key_expansion(key16) -> list`, `aes_encrypt_block(block16, round_keys) -> bytes`, `aes_decrypt_block(block16, round_keys) -> bytes`,
    `des_key_schedule(key8) -> list`, `des_encrypt_block(block8, subkeys) -> bytes`, `des_decrypt_block(block8, subkeys) -> bytes`,
    `rsa_generate_keypair(bits=1024) -> tuple`, `rsa_encrypt(data: bytes, public) -> bytes`, `rsa_decrypt(data: bytes, private) -> bytes`
  - `_block_encryptor(algo: str, key: bytes) -> Callable[[bytes], bytes]` — builds a one-arg block-encrypt closure from the owner's primitives, running the key schedule once. `ALGO_BLOCK = {"AES":16,"DES":8}`, `ALGO_KEYLEN = {"AES":16,"DES":8}`.

- [ ] **Step 1: Write failing tests**

```python
# tests/test_crypto_state.py
import pytest
from core.objectives import crypto

def test_default_algorithm_is_aes():
    crypto.set_call_salt(b""); assert crypto.get_algorithm() == "AES"

def test_set_algorithm_rejects_unknown():
    with pytest.raises(ValueError):
        crypto.set_algorithm("BLOWFISH")

def test_salt_roundtrips():
    crypto.set_call_salt(b"12345678"); assert crypto.get_call_salt() == b"12345678"

def test_block_encryptor_surfaces_stub_until_primitive_done():
    with pytest.raises(NotImplementedError):
        crypto._block_encryptor("AES", b"\x00"*16)(b"\x00"*16)
```

- [ ] **Step 2: Run — expect FAIL** (`pytest tests/test_crypto_state.py -v`) — `AttributeError`/not defined.
- [ ] **Step 3: Implement** the state helpers, the nine primitive stubs (house-style guide docstrings, each raising `NotImplementedError`), the `ALGO_*` maps, and `_block_encryptor` (AES: `rk = aes_key_expansion(key); return lambda b: aes_encrypt_block(b, rk)`; DES analogous). Keep the existing `_session_key` helpers untouched.
- [ ] **Step 4: Run — expect PASS.**
- [ ] **Step 5: Verify app still launches:** `python -c "import main"` exits 0.
- [ ] **Step 6: Commit** — `feat(crypto): algorithm/salt state + AES/DES/RSA primitive stubs + block adapter`

---

## Task 2: CTR mode wrappers + explicit-key helpers + dispatcher

**Files:**
- Modify: `core/objectives/crypto.py`
- Test: `tests/test_ctr.py` (create)

**Interfaces:**
- Consumes: `_block_encryptor`, `ALGO_BLOCK`, state helpers (Task 1).
- Produces:
  - `encrypt_with(packet: bytes, key: bytes, algo: str, salt: bytes) -> bytes` — leaves the 4-byte header clear; CTR-encrypts the payload with keystream blocks `_block_encryptor(algo,key)(pad(salt ‖ seq ‖ counter, ALGO_BLOCK[algo]))`.
  - `decrypt_with(packet: bytes, key: bytes, algo: str, salt: bytes) -> bytes | None` — returns `None` for empty key or wrong-size packet; otherwise same XOR (CTR is symmetric).
  - `encrypt(plaintext) -> bytes` = `encrypt_with(plaintext, get_session_key(), get_algorithm(), get_call_salt())`; raises `ValueError` if no key.
  - `decrypt(ciphertext) -> bytes | None` = `None` if no key else `decrypt_with(...)`.

- [ ] **Step 1: Write failing tests** — use a **test block function** injected via monkeypatch (NOT a crypto lib), e.g. a keyed-XOR permutation, so CTR mechanics are proven independent of real AES/DES.

```python
# tests/test_ctr.py — monkeypatch crypto._block_encryptor to a toy keyed block fn
def test_roundtrip_preserves_length_and_bytes(toy_cipher):
    pkt = PACKET_HEADER.pack(7) + bytes(range(256))*2 + bytes(128)  # 4+640
    ct = crypto.encrypt_with(pkt, b"k"*16, "AES", b"salt0000")
    assert len(ct) == len(pkt)
    assert ct[:4] == pkt[:4]                      # header clear
    assert ct[4:] != pkt[4:]                      # payload changed
    assert crypto.decrypt_with(ct, b"k"*16, "AES", b"salt0000") == pkt

def test_different_salt_gives_different_keystream(toy_cipher):
    pkt = PACKET_HEADER.pack(7) + bytes(640)
    a = crypto.encrypt_with(pkt, b"k"*16, "AES", b"salt0000")
    b = crypto.encrypt_with(pkt, b"k"*16, "AES", b"salt0001")
    assert a[4:] != b[4:]

def test_decrypt_wrong_size_returns_none(toy_cipher):
    assert crypto.decrypt_with(b"short", b"k"*16, "AES", b"salt0000") is None

def test_decrypt_no_key_returns_none():
    crypto.clear_session_key(); assert crypto.decrypt(b"\x00"*644) is None

def test_encrypt_no_key_raises():
    crypto.clear_session_key()
    with pytest.raises(ValueError): crypto.encrypt(b"\x00"*644)
```

- [ ] **Step 2: Run — expect FAIL.**
- [ ] **Step 3: Implement** the four functions. CTR counter: big-endian block index starting at 0; nonce input = `(salt + header_seq_bytes)` left-padded/truncated to block size with the counter in the low bytes — pin the exact layout in a short comment and reuse it in Task 7.
- [ ] **Step 4: Run — expect PASS.**
- [ ] **Step 5: Commit** — `feat(crypto): CTR wrappers, explicit-key helpers, length-preserving dispatch`

---

## Task 3: generate_key sizing (hybrid weak/strong) + salt minting

**Files:**
- Modify: `core/objectives/crypto.py`
- Test: `tests/test_generate_key.py` (create)

**Interfaces:**
- Produces: `generate_key(passphrase: str | None = None, algorithm: str | None = None) -> bytes` — length = `ALGO_KEYLEN[algorithm or get_algorithm()]`; `passphrase is None` → `secrets.token_bytes(len)` (strong); else `sha256(passphrase.encode())[:len]` (weak, repeatable). `new_call_salt() -> bytes` = `secrets.token_bytes(8)`.

- [ ] **Step 1: Write failing tests**

```python
def test_aes_key_length(): assert len(crypto.generate_key("pw","AES")) == 16
def test_des_key_length(): assert len(crypto.generate_key("pw","DES")) == 8
def test_passphrase_is_repeatable(): assert crypto.generate_key("pw","AES") == crypto.generate_key("pw","AES")
def test_random_key_differs_each_call(): assert crypto.generate_key(None,"AES") != crypto.generate_key(None,"AES")
def test_new_call_salt_len(): assert len(crypto.new_call_salt()) == 8
```

- [ ] **Step 2: Run — expect FAIL.**  **Step 3: Implement.**  **Step 4: Run — expect PASS.**
- [ ] **Step 5: Commit** — `feat(crypto): algorithm-sized keys + per-call salt`

---

## Task 4: RSA key exchange + algorithm/salt propagation

**Files:**
- Modify: `core/objectives/crypto.py` (`exchange_key`), `core/session.py` (install salt/algo)
- Test: `tests/test_exchange.py` (create)

**Interfaces:**
- Consumes: `rsa_*` stubs (via monkeypatched toy RSA in tests), `generate_key`, `new_call_salt`, state helpers.
- Produces: `exchange_key(channel, is_initiator, local_key) -> bytes` with RSA flow:
  - responder sends `{"rsa_pub":[e,n]}`, then receives `{"enc_key":b64, "algo":str, "salt":b64}`, RSA-decrypts → key, `set_algorithm`/`set_call_salt`, returns key;
  - initiator receives `rsa_pub`, picks `algo=get_algorithm()` + `salt=new_call_salt()`, RSA-encrypts `local_key`, sends the combined message, `set_call_salt(salt)`, returns `local_key`.
  - Guard: `raise ValueError` if `len(local_key) >= modulus_byte_len` (key too big for one RSA block).
- `session.py`: no signature change; after `exchange_key` the algorithm+salt are already in module state. Confirm `start_voice_link(encrypt=crypto.encrypt, decrypt=crypto.decrypt)` is unchanged and `clear_session_key` on hangup also clears salt/algo.

- [ ] **Step 1: Write failing tests** — a `FakeChannel` pair (two in-memory queues) + monkeypatched toy RSA (`rsa_encrypt=identity-wrap`, `rsa_generate_keypair`/`rsa_decrypt` matching), run both sides in threads.

```python
def test_both_sides_agree_on_key_algo_salt(fake_channels, toy_rsa):
    # initiator picks DES; after exchange both modules hold same key, algo="DES", same salt
    ...
    assert key_init == key_resp
    assert resp_algo == "DES" and resp_salt == init_salt

def test_oversized_key_rejected(fake_channels, toy_rsa_small_modulus):
    with pytest.raises(ValueError): run_initiator(local_key=b"\x00"*40)
```

- [ ] **Step 2: Run — expect FAIL.**  **Step 3: Implement** `exchange_key`; adjust `session.py` hangup cleanup only.  **Step 4: Run — expect PASS.**
- [ ] **Step 5: Verify** `python -c "import main"` still exits 0.
- [ ] **Step 6: Commit** — `feat(crypto): RSA-protected key exchange propagating algorithm + salt`

---

## Task 5: Encryption-tab algorithm selector + fingerprint

**Files:**
- Modify: `ui/tab_encryption.py`, `core/session.py` (store selected algorithm; call `crypto.set_algorithm` on the initiator before exchange)
- Test: manual smoke (UI)

**Interfaces:**
- Consumes: `crypto.set_algorithm`, `crypto.get_session_key`.
- Produces: a segmented control (AES | DES) bound to `session.set_algorithm(name)`; fingerprint label shows `sha256(get_session_key())[:16]` when a key is installed; the selector greys out while in a call.

- [ ] **Step 1:** Add `set_algorithm` to the session controller (stores it; initiator calls `crypto.set_algorithm` just before `exchange_key`).
- [ ] **Step 2:** Add the segmented control + fingerprint label to the tab; wire the trace.
- [ ] **Step 3: Verify:** launch `python main.py`, switch AES↔DES, confirm no error and the label updates; greyed during a call.
- [ ] **Step 4: Commit** — `feat(ui): algorithm selector + key fingerprint on Encryption tab`

---

## Task 6: Simulated password-gated network + brute force (#2)

**Files:**
- Create: `core/net/sim_network.py`, `tests/test_sim_network.py`

**Interfaces:**
- Produces:
  - `class SimNetwork: __init__(self, password: str)`, `attempt_join(self, password: str) -> bool`
  - `DEFAULT_WORDLIST: list[str]` (small; includes a known-weak default, excludes a chosen strong one)
  - `brute_force_network_password(network: SimNetwork, wordlist=DEFAULT_WORDLIST, on_try=None) -> str | None` — tries each word via `attempt_join`, calls `on_try(word, n)` for UI progress, returns the cracked password or `None`. Takes **no IP/device argument** (the "without knowing IPs first" requirement).

- [ ] **Step 1: Write failing tests**

```python
def test_cracks_weak_password_in_wordlist():
    net = SimNetwork("1234")
    assert brute_force_network_password(net, ["0000","1234","9999"]) == "1234"
def test_strong_password_resists():
    net = SimNetwork("Tr0ub4dour&3")
    assert brute_force_network_password(net, ["0000","1234","password"]) is None
def test_reports_progress():
    seen=[]; brute_force_network_password(SimNetwork("1234"), ["0000","1234"], on_try=lambda w,n: seen.append(w))
    assert "0000" in seen
```

- [ ] **Step 2: Run — expect FAIL.**  **Step 3: Implement.**  **Step 4: Run — expect PASS.**
- [ ] **Step 5: Commit** — `feat(net): simulated network-password brute force (no prior IPs)`

---

## Task 7: Attack logic — transparent relay, brute_force_key, RSA key-spoof

**Files:**
- Modify: `core/objectives/attack.py`
- Test: `tests/test_attack.py` (create)

**Interfaces:**
- Consumes: `crypto.encrypt_with`/`decrypt_with`/`generate_key`/`get_algorithm`/`get_call_salt`, `voice.depacketize`, `crypto.rsa_*` (toy in tests).
- Produces:
  - `relay_message(packet, direction, key_in, key_out, algo, salt_in, salt_out) -> bytes` — decrypt with the source side's (key,salt), re-encrypt with the destination side's; on `None` decrypt (wrong size) forward `packet` unchanged. Default active behavior → sender's real voice reaches the recipient.
  - `brute_force_key(captured_packets: list) -> bytes | None` — unchanged signature; reads `get_algorithm()`/`get_call_salt()`; tries `generate_key(word, algo)` over `sim_network.DEFAULT_WORDLIST`; plausibility = consecutive recovered sequence numbers increase by 1 across packets; `None` on empty input.
  - `spoof_key_during_handshake(victim_channel, target_channel) -> SpoofResult` (dataclass: `key_a, key_b, algo, salt_a, salt_b`) — play responder toward the victim (initiator) and initiator toward the target (responder), reusing the Task 4 flow on each leg.
  - Keep `spoof_message` / `alter_message` but route them through `crypto.decrypt_with`/`encrypt_with` with the passed key + `get_algorithm()`/`get_call_salt()`.

- [ ] **Step 1: Write failing tests**

```python
def test_relay_same_key_is_passthrough_plaintext(toy_cipher):
    # encrypt with key A, relay A->B, decrypt with key B yields original PCM
def test_relay_wrong_insize_forwards_unchanged(toy_cipher):
    assert relay_message(b"bad", "victim->target", kA, kB, "AES", s, s) == b"bad"
def test_brute_force_recovers_weak_key(toy_cipher):
    # packets encrypted with generate_key("1234","DES"); brute force returns that key
def test_brute_force_empty_returns_none():
    assert brute_force_key([]) is None
def test_keyspoof_yields_two_keys(fake_channels, toy_rsa):
    r = spoof_key_during_handshake(victim_ch, target_ch); assert r.key_a and r.key_b
```

- [ ] **Step 2: Run — expect FAIL.**  **Step 3: Implement.**  **Step 4: Run — expect PASS.**
- [ ] **Step 5: Commit** — `feat(attack): transparent relay, algorithm-aware brute force, RSA key-spoof`

---

## Task 8: Attack-session wiring (passive listen, active relay, spoof arming, network gate)

**Files:**
- Modify: `core/attack_session.py`
- Test: `tests/test_attack_session.py` (create — logic-level, no real sockets)

**Interfaces:**
- Consumes: Task 6 + Task 7 interfaces.
- Produces:
  - passive `_listen` decrypts with `crypto.decrypt_with(packet, self.attacker_key, algo, salt)` (no global `set_session_key`);
  - active default = `attack.relay_message` (transparent); `spoof`/`alter` remain selectable sub-modes;
  - `arm_key_spoof(bool)` + `RelaySession.start()` runs `spoof_key_during_handshake` in place of verbatim control relay for the **setup phase only** when armed, then relays normally; stores `key_a/key_b/algo/salts` for the relay;
  - a network-join gate that calls `brute_force_network_password` before discovery/relay and refuses to relay until joined.

- [ ] **Step 1: Write failing tests** for the pieces that are pure logic: armed-vs-unarmed selects spoof vs passthrough; passive tap returns decoded PCM given the right `attacker_key`; join-gate blocks relay until cracked. Use fakes for channels.
- [ ] **Step 2: Run — expect FAIL.**  **Step 3: Implement.**  **Step 4: Run — expect PASS.**
- [ ] **Step 5: Verify** `python -c "import main"` exits 0.
- [ ] **Step 6: Commit** — `feat(attack): wire passive/active/relay-spoof + network-join gate into RelaySession`

---

## Task 9: Attack-tab controls

**Files:**
- Modify: `ui/tab_attack.py`
- Test: manual smoke (UI)

**Interfaces:** network-brute-force button + progress/cracked-password display; active-mode selector (Transparent | Alter | Spoof); "Arm key-spoof before relay" toggle; all bound to Task 8 methods.

- [ ] **Step 1:** Add the controls and bind them.
- [ ] **Step 2: Verify:** `python main.py`, open Attack tab, confirm controls render and fire without error (no live victim needed).
- [ ] **Step 3: Commit** — `feat(ui): network brute-force + active-mode + arm-spoof controls`

---

## Task 10: From-scratch crypto implementation guide (deliverable to owner)

**Files:**
- Create: `docs/crypto_implementation_guide.md`
- Modify: `tests/test_crypto.py` (add known-answer tests, `@pytest.mark.skip` until primitives land)

**Interfaces:** the guide pins the exact byte/endianness contract the wrappers assume (Task 1/2/4 signatures), with no finished code.

- [ ] **Step 1:** Write the guide: AES-128 (state, S-box, SubBytes/ShiftRows/MixColumns + inverses, AddRoundKey, key expansion/Rcon, 10 rounds, FIPS-197 vector), single DES (IP/FP, Feistel, E, 8 S-boxes, P, PC-1/PC-2, rotation schedule, a known vector), RSA (Miller–Rabin, modulus/totient, e, modular inverse, square-and-multiply, byte⟷int + one-block key convention). Step lists / pseudocode in the house style — no copy-paste solutions.
- [ ] **Step 2:** Add known-answer tests to `tests/test_crypto.py` (AES FIPS-197 vector through `aes_encrypt_block`; a DES vector; an RSA encrypt/decrypt round-trip), each `@pytest.mark.skip(reason="enable once primitive implemented")`, so the owner has a self-check harness.
- [ ] **Step 3: Verify** the skipped tests collect without error: `pytest tests/test_crypto.py --collect-only`.
- [ ] **Step 4: Commit** — `docs: from-scratch AES/DES/RSA guide + skipped known-answer harness`

---

## Task 11: Update README + TODO

**Files:** Modify: `README.md`, `TODO.md`

- [ ] **Step 1:** Update the objective table: Objective 3 now AES/DES selectable + RSA key exchange; Objective 4 passive-hears-real-audio, transparent active relay, network brute force; point to the guide. List which functions are the owner's (`aes_*`, `des_*`, `rsa_*`) vs provided.
- [ ] **Step 2: Commit** — `docs: README/TODO for AES/DES/RSA + reworked MITM`

---

## Self-review notes

- **Spec coverage:** §5.1→T1; §5.2→T2; §5.3 (contract + explicit-key helpers)→T1/T2/T7; §5.4 (hybrid keys/salt)→T3; §5.5 (RSA exchange + propagation)→T4/T5; §5.6 (UI)→T5; §5.7 (network brute force)→T6/T8/T9; §5.8 (passive/active/spoof/brute)→T7/T8; §6 (guide)→T10; §7 files all appear; README/TODO→T11.
- **Primitive bodies** (AES/DES/RSA) are the owner's and intentionally absent from tasks; the guide (T10) and skipped vectors give the owner a self-check; all of my tests use injected toy doubles so they pass before the primitives exist.
- **Type consistency:** `encrypt_with`/`decrypt_with(packet,key,algo,salt)`, `relay_message(packet,direction,key_in,key_out,algo,salt_in,salt_out)`, `generate_key(passphrase,algorithm)`, salt always 8 bytes — used identically across T2/T4/T7.
- **Review Focus** items each pinned to a task's tests (T2, T1, T4, T4, T7).
