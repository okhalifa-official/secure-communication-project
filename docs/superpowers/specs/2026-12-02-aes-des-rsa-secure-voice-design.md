# Design — Selectable AES/DES voice cipher, RSA key exchange, and reworked MITM

**Date:** 2026-12-02
**Project:** SecureComm (CS401 Secure Communication course project)
**Status:** Awaiting approval

---

## 1. Intent & why

The course rubric requires a combination of three cryptography algorithms (AES,
DES, RSA) plus cryptanalysis (passive + active MITM). The current app ships a
single teaching cipher (repeating-key byte addition) and an injection-style
MITM. This change replaces that with:

- **Two selectable, hand-written symmetric ciphers on the live voice** — AES-128
  and single DES — where the operator picks one and the choice propagates so
  both devices use the same algorithm.
- **RSA used to encrypt (exchange) the symmetric key** during the handshake,
  instead of sending the key in the clear.
- **A reworked MITM** that satisfies four pasted requirements: live real-time
  voice; an attacker that joins the network by **brute-forcing a network
  password** without knowing device IPs first (simulated in-app); a **passive**
  attacker that recovers the key and hears the **real** audio; an **active**
  attacker where the recipient still hears the **sender's own voice** (a
  transparent decrypt/re-encrypt relay, not injected attacker audio).

**Why this split of work:** the student (project owner) implements the three
cryptographic primitives *from scratch, no crypto libraries* — this is the
graded "security science." Claude provides a step-by-step implementation guide
for each primitive and builds everything else (mode-of-operation wrappers, key
state, algorithm selection + propagation, RSA-based key-exchange wiring, the
Encryption-tab selector, the simulated network brute-force, and all MITM logic).

**Non-negotiable project invariant (unchanged):** the app always launches. Any
primitive the student hasn't implemented yet shows a friendly
`⚠ implement …` message instead of crashing.

---

## 2. Goals / non-goals / anti-goals

**Goals**
- Operator selects **AES** or **DES** for the voice stream; the selection is
  sent over the control channel so both call participants encrypt/decrypt with
  the same algorithm.
- The chosen algorithm encrypts/decrypts **live voice packets** in real time
  (no audible lag at normal packet rate for AES and DES).
- The symmetric session key is **exchanged using RSA** (receiver sends public
  key, sender encrypts the session key to it) — the key never travels in clear.
- Student implements AES-128 block, single-DES block, and RSA (keygen/encrypt/
  decrypt) **from scratch**; Claude provides a written guide per algorithm.
- **Passive MITM:** with the recovered key, the attacker hears the *real* decoded
  voice, not noise.
- **Active MITM:** the recipient hears the *sender's real voice* through a
  transparent decrypt-with-key-A / re-encrypt-with-key-B relay. Optional
  alter/inject sub-modes remain available but are not the default active demo.
- **Network brute-force (simulated):** the attacker joins a password-protected
  "network" by trying passwords from a wordlist, with no prior knowledge of
  device IPs, then proceeds to the MITM relay.
- The "authenticate the exchange → MITM fails" lesson still demonstrable: an
  unauthenticated RSA exchange is defeated by the key-spoof; adding a verified
  fingerprint defeats the key-spoof.

**Non-goals**
- Real 802.11/WPA2 cracking or any real wireless attack. #2 is simulated in-app.
- RSA encrypting voice bytes (decided against: slow, block-size limited). RSA
  only protects the key exchange.
- Sequential/layered use of all three ciphers at once on the voice (the operator
  picks one symmetric cipher at a time). See §9 Risks for the rubric note and the
  optional "layered mode" escape hatch.
- Production-grade security. This is a teaching demo; keys/sizes are chosen so
  the attacks are *demonstrable* on three laptops.

**Anti-goals (would make this a failure even if it "works")**
- Using a ready-made crypto library (`pycryptodome`, `cryptography`, `hashlib`'s
  AES, etc.) for the three graded primitives. They must be hand-written.
- Breaking the "app always launches" invariant.
- An MITM that only produces noise when the requirement says it must produce the
  real / sender's voice.
- Changing the fixed function signatures the UI and plumbing already call.

---

## 3. Constraints

- **Language/stack:** Python 3.12, CustomTkinter UI, existing
  `core/net` plumbing. Build on what's there; don't rewrite working plumbing.
- **Packet shape (fixed):** every voice packet is `4-byte big-endian sequence
  number + 640 bytes little-endian 16-bit PCM` (`core/objectives/voice.py`).
  The receiver drops packets of the wrong size, so the cipher **must preserve
  length** (header stays clear or is handled; PCM stays 640 bytes).
- **`encrypt(plaintext)` / `decrypt(ciphertext)` take no key/algorithm argument**
  — they read module state (`get_session_key()` + new selected-algorithm state).
  Signature fixed; called per packet by `AudioLink`.
- **Division of labor:** student writes primitives in `core/objectives/`
  (`crypto.py`); Claude writes plumbing/UI/attack. Student's stubs raise a
  friendly not-implemented sentinel until filled.
- **No new heavy dependencies.** Pure-Python stdlib only for the new plumbing.

---

## 4. Approaches considered

1. **All three selectable as voice-packet ciphers (RSA included).** Honors a
   literal "apply the algorithm to voice packets" reading, but RSA as a
   per-packet block cipher is slow (hand-rolled modexp per block, ~50 pkt/s ×2),
   block-size limited, and needs two keypairs for bidirectional audio. Rejected
   for the live-voice requirement.
2. **AES & DES selectable on voice; RSA encrypts the key exchange.** ✅ **Chosen.**
   RSA does the job it's actually for (protect the key), the call stays
   real-time, and all three algorithms are demonstrably used with a clean
   security story for the discussion.
3. **All three as voice ciphers, pre-shared passphrase, no real exchange.**
   Simplest, but no real key agreement and the weakest security narrative.
   Rejected.

**Decision:** Approach 2, confirmed by the project owner ("for RSA, use it to
encrypt the keys").

---

## 5. Architecture

### 5.1 Crypto module state (generalized) — *Claude*

`core/objectives/crypto.py` currently holds one global `_session_key`. Generalize
the module state to:

- `_session_key: bytes` — the shared symmetric key (AES or DES key). (Unchanged
  name; the state helpers `set/get/has/clear_session_key` stay as-is.)
- `_algorithm: str` — `"AES"` or `"DES"`, the selected voice cipher. New
  helpers `set_algorithm(name)` / `get_algorithm()` (default `"AES"`).

`encrypt()` / `decrypt()` become **dispatchers**: read `_algorithm`, run the
selected cipher in **CTR mode** (Claude's wrapper) over the packet, reading the
key from `_session_key`. If the key is empty or the selected primitive is still
a stub, surface the existing friendly sentinel (packet dropped / warning), never
crash.

### 5.2 Mode of operation — CTR — *Claude*

Both AES and DES are 64/128-bit **block** ciphers; voice packets are 640-byte
PCM. Claude wraps the student's single-block function in **CTR mode**:

- Keystream block `i` = `E_k(nonce ‖ counter_i)`, XORed into the plaintext.
- **Nonce** = `per-call salt ‖ packet sequence number`, padded to the cipher's
  block size. The 4-byte sequence number is unique per packet within a call; a
  **per-call random salt** (exchanged during the RSA handshake, §5.5) makes the
  nonce unique *across* calls too, so two calls under the same key never reuse
  keystream (avoids a two-time-pad weakness unrelated to the lesson). No extra
  bytes go on the wire (salt is shared at setup, seq already in the header) →
  **length is preserved**, satisfying the receiver's size check.
- The 4-byte sequence header is left **in clear** (the plumbing and the attacker
  both need it for ordering); only the 640-byte PCM payload is CTR-encrypted.
- Because CTR only ever *encrypts* blocks, the student does **not** need to write
  a block-decrypt for CTR to work (decrypt = same keystream XOR). AES/DES
  block-decrypt is still wanted for completeness/tests but the live path uses
  encrypt-only. *(Guide will note this.)*

### 5.3 The primitive contract — *student implements, Claude guides*

New stub functions in `core/objectives/crypto.py` (Claude scaffolds signatures +
house-style guide docstrings; student fills bodies; each raises the friendly
not-implemented sentinel until done):

```
# AES-128 (from scratch)
aes_key_expansion(key16: bytes) -> list            # 11 round keys
aes_encrypt_block(block16: bytes, round_keys) -> bytes   # used by CTR
aes_decrypt_block(block16: bytes, round_keys) -> bytes   # for tests/completeness

# single DES (from scratch)
des_key_schedule(key8: bytes) -> list              # 16 subkeys
des_encrypt_block(block8: bytes, subkeys) -> bytes # used by CTR
des_decrypt_block(block8: bytes, subkeys) -> bytes # subkeys reversed; tests

# RSA (from scratch) — used only for the key exchange, not per packet
rsa_generate_keypair(bits=1024) -> (public, private)   # (e,n),(d,n)
rsa_encrypt(data: bytes, public) -> bytes          # encrypt the session key
rsa_decrypt(data: bytes, private) -> bytes
```

Claude's CTR wrappers call `aes_encrypt_block` / `des_encrypt_block`. Claude's
key-exchange wiring calls `rsa_generate_keypair` / `rsa_encrypt` / `rsa_decrypt`.
Exact field/endianness conventions pinned in the guide so plumbing and primitive
agree.

**Explicit-key helpers (Claude, for the relay & tests).** The live path uses the
no-argument `encrypt()` / `decrypt()` dispatchers that read module globals. But
the transparent MITM relay holds **two** keys at once (key A with the victim, key
B with the target) and must not race on the global `_session_key`. So Claude adds
pure, stateless variants:

```
encrypt_with(packet: bytes, key: bytes, algo: str, salt: bytes) -> bytes
decrypt_with(packet: bytes, key: bytes, algo: str, salt: bytes) -> bytes
```

`encrypt()`/`decrypt()` become thin wrappers over these that fill in the module
globals. `attack.py` / `attack_session.py` use the explicit forms exclusively,
which also fixes the current bug where the attacker's `set_session_key` clobbers a
victim running in the same process (tests).

### 5.4 Key generation & the weak-vs-strong key model — *Claude; hybrid model confirmed by owner*

`generate_key(passphrase)` still returns the symmetric key material. For **AES**
it must yield 16 bytes; for **DES**, 8 bytes. The dispatcher asks for the right
length based on `_algorithm` (Claude). The existing SHA-256-of-passphrase
approach is reused and truncated to the needed length. (Random-key path for
`passphrase is None` unchanged.)

**Key-source model (hybrid — confirmed):** only the **call
initiator's** key matters now, because RSA carries it to the responder (the
responder's typed passphrase is no longer used to derive the key). To keep both
cryptanalysis demos:
- **Passphrase set → weak/derived key.** A short passphrase/PIN gives a small
  search space that `brute_force_key` can crack (the "weak key falls" demo).
- **Passphrase empty → random strong key** (16-byte AES / 8-byte DES) that
  `brute_force_key` cannot crack in the wordlist budget (the "strong key resists"
  demo). The passive attacker then must use the **key-spoof** (4g) to hear audio,
  not brute force — which is the intended lesson.

`brute_force_key(captured_packets)` keeps its signature and reads
`get_algorithm()` from module state to know whether it's attacking AES or DES; its
search space is the bundled wordlist / short-PIN range.

### 5.5 RSA key exchange + algorithm propagation — *Claude*

Replace the clear-text `exchange_key` body with an RSA-protected exchange that
also carries the selected algorithm. Flow (ordered by `is_initiator` to avoid
deadlock):

1. **Responder** generates an RSA keypair, sends `{"rsa_pub": (e,n), "algo":
   <selected>}` to the initiator.
2. **Initiator** adopts `algo`, generates/derives the symmetric key, RSA-encrypts
   it to `rsa_pub`, sends `{"enc_key": <bytes>}`.
3. **Responder** RSA-decrypts to recover the symmetric key.
4. Both call `set_algorithm(algo)` + `set_session_key(key)`; both compute and
   display a short **fingerprint** of the key (for the authentication lesson).

Who picks the algorithm: the **call initiator** is the unambiguous controller, so
its Encryption-tab selector decides; the value rides in the exchange as `algo`
and the responder adopts it (the responder's own selector follows/greys out while
in a call — "the algorithm gets known on the network so all devices use the
same"). `session.py` passes the selected algorithm into the flow and installs it
alongside the key. The per-call CTR salt (§5.2) is generated at this step and
exchanged in the same messages. A MITM is free to rewrite `algo`/`salt` per leg —
expected and fine in the key-spoof, since it runs an independent exchange on each
side.

*(Level-2 authentication — users compare the spoken fingerprint — is the defense
that defeats the key-spoof; included as a toggle so both outcomes are
demonstrable.)*

### 5.6 UI — Encryption tab selector — *Claude*

Add an **Algorithm** segmented control / dropdown (AES | DES) to
`ui/tab_encryption.py`, bound to session state (`set_algorithm`). Show the active
algorithm and the installed-key fingerprint. "Preview generate_key()" stays.

### 5.7 Simulated network-password brute force (#2) — *Claude*

A self-contained, in-app "network join" gate in front of discovery, so the demo
needs no real AP:

- The "network" has a **password** (configurable in the Attack tab, default a
  short weak one from a bundled wordlist).
- The attacker, **without any device IP**, runs `brute_force_network_password()`:
  iterate a bundled wordlist, attempt "join" each guess against the simulated
  AP (a local check), stop on success, then enable discovery/relay.
- UI shows attempts/sec, the guesses tried, and the cracked password — visible
  cryptanalysis for the rubric. A longer password visibly resists (show it not
  finishing in the wordlist) to make the "strong password" point.
- Pure simulation: no real wireless frames; lives in a new small module (e.g.
  `core/net/sim_network.py`) + Attack-tab controls.

### 5.8 MITM rework (#3, #4) — *Claude*

- **Passive (hear the real message):** the relay recovers the key — via the
  **key-spoof** (§5.8 key-spoof) against the unauthenticated RSA exchange, or via
  `brute_force_key` for a weak symmetric key — then decrypts captured packets
  with the real algorithm+key and plays **real audio**. Rework
  `attack_session.py`'s passive-listen path to use the selected algorithm (not
  the old additive cipher) via `crypto.decrypt` with the attacker's recovered
  key/algorithm.
- **Active (recipient hears the sender's real voice):** make the **default**
  active attack a **transparent relay** — decrypt each packet with the key for
  the side it came from, re-encrypt with the other side's key, forward unchanged.
  The recipient hears the genuine sender, proving total but invisible control.
  `spoof_message` (inject attacker audio) and `alter_message` (distort) stay as
  *optional* active sub-modes, not the default.
- **Key-spoof against RSA exchange (`spoof_key_during_handshake`):** the attacker
  runs the §5.5 exchange as responder toward the initiator (its own RSA keypair →
  learns/sets key A) and as initiator toward the responder (key B). Rework the
  existing stub, which assumed the old clear-text exchange, to the RSA flow.
  Returns `(key_a, key_b)` for the transparent relay. **Timing:** the spoof must
  be *armed before the relay starts* (an Attack-tab toggle). When armed,
  `RelaySession.start()` runs the spoof **in place of verbatim control relay for
  the setup phase only**, then relays control normally. Topology mapping: the
  victim is the call **initiator**, the real target is the **responder**, so the
  attacker plays responder toward the victim and initiator toward the target —
  ordering its reads/writes to match §5.5 so neither leg deadlocks.
- **`brute_force_key`:** recover a weak symmetric key from captured packets using
  the known-plaintext structure (clear sequence header + CTR) — demonstrates a
  short DES/AES key falling and a longer one resisting.

---

## 6. The implementation guide (deliverable to the student) — *Claude*

A companion document (`docs/crypto_implementation_guide.md`) with a from-scratch,
step-by-step recipe per primitive — math + structure + the exact byte/endianness
contract from §5.3, **no finished code** (pseudocode/step lists in the house
style of the existing docstrings), so the work stays the student's:

- **AES-128:** state layout, S-box, SubBytes/ShiftRows/MixColumns (+ inverses),
  AddRoundKey, key expansion (Rcon), the 10-round structure, test vectors (FIPS-197).
- **Single DES:** IP/FP, the Feistel round, E-expansion, the eight S-boxes, P
  permutation, PC-1/PC-2 key schedule with rotation schedule, test vectors.
- **RSA:** prime generation (Miller–Rabin), modulus/totient, choosing e, modular
  inverse for d (extended Euclid), encrypt/decrypt (square-and-multiply), and the
  byte⟷int + block-size convention used by the key-exchange wiring.

---

## 7. Files touched

| File | Who | Change |
|------|-----|--------|
| `core/objectives/crypto.py` | student bodies / Claude scaffolds | new primitive stubs + guide docstrings; Claude: CTR wrappers, algorithm state, dispatcher, generate_key sizing, RSA exchange |
| `core/objectives/attack.py` | Claude | transparent active relay default; rework key-spoof to RSA; `brute_force_key`; keep inject/alter as sub-modes |
| `core/attack_session.py` | Claude | passive-listen uses selected algorithm; wire network brute-force + transparent relay |
| `core/session.py` | Claude | thread selected algorithm into exchange/install |
| `core/net/sim_network.py` | Claude | **new** simulated password-gated network join |
| `ui/tab_encryption.py` | Claude | algorithm selector + fingerprint display |
| `ui/tab_attack.py` | Claude | network brute-force controls + active-mode selector |
| `docs/crypto_implementation_guide.md` | Claude | **new** from-scratch guide |
| `tests/test_crypto.py` | Claude | round-trip + test-vector scaffolding (skipped until primitives exist) |
| `README.md` / `TODO.md` | Claude | update objective list for AES/DES/RSA + new attacks |

---

## 8. What's left to the builder

- Exact CTR counter encoding (block-size padding of the 4-byte seq nonce) — pin
  in the guide; AES uses 16-byte blocks, DES 8-byte.
- RSA message framing for `enc_key` (how the symmetric key bytes map to RSA
  blocks; base64 over JSON vs `send_bytes`). Default: `send_bytes` of the raw
  RSA ciphertext.
- Wordlist contents + "AP" check for the simulated network (bundled small list;
  default weak password present, plus a strong one for the resist demo).
- Fingerprint authentication toggle wiring in the UI (default off, to show the
  key-spoof succeeding; on, to show it failing).

---

## 9. Risks & open notes

- **Rubric wording vs. selectable single cipher.** The top band rewards "three
  algorithms in sequential layers." Here RSA + (AES *or* DES) is three algorithms
  but the two symmetric ones aren't layered simultaneously. Mitigation: the
  dispatcher is structured so a later **"layered" option** (DES-then-AES on the
  packet) can be added as a third selector entry with no architecture change, if
  the top band is wanted. Flagged for the owner's call.
- **DES/AES from scratch performance.** Pure-Python per-packet block crypto at
  ~50 pkt/s should be fine for AES/DES (unlike RSA). If a hand-rolled cipher is
  too slow for live audio, fall back to larger packets or a reduced sample path —
  revisit only if measured.
- **RSA-1024 keygen time** (hand-rolled prime search) happens once per call at
  connect; if it's slow, drop to 512-bit for the demo (stated as a teaching
  choice).
- **Attacker must know the algorithm.** It's broadcast in the exchange, so the
  key-spoofing/passive attacker learns it for free — consistent with "the
  algorithm gets known on the network."
```
