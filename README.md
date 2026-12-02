# SecureComm — Secure Communication Project

Encrypted voice calls between two devices on the same local network, plus a
**man-in-the-middle demo** tool — a university Security (CS401) course project.

The app is a single window with **four tabs, one per objective**:

| Tab | Objective |
|-----|-----------|
| **1 · Connect** | Find devices on the LAN and open a secure call |
| **2 · Voice** | The live two-way audio stream |
| **3 · Encryption** | The shared key and the cipher |
| **4 · Attack** | The man-in-the-middle demo tool |

The **UI, networking and audio are provided and work.** The **security science**
lives in `core/objectives/`. The handshake and the attack logic are written as
functions with detailed, code-free TODOs in their docstrings; the three
cryptographic **primitives** — AES-128, single DES and RSA — are written **from
scratch by the project owner** (no crypto libraries), guided by
**`docs/crypto_implementation_guide.md`**. Everything built on top of those
primitives (CTR mode, the RSA key exchange, the cipher selector, the attacks, the
simulated network) is already provided.

> The app always runs. An unimplemented function shows a friendly
> `⚠ implement Objective X` message instead of crashing, so you can build it up
> one objective at a time.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt    # sounddevice + customtkinter
pip install -r requirements-dev.txt   # optional: pytest, to run the tests
```

`tkinter` ships with Python. On macOS the first run asks for **microphone**
permission and may ask to allow **incoming network connections** — allow both.

## Run

```bash
python main.py                 # name defaults to this computer's name
python main.py --name Alice    # or choose the name other devices see
```

Run one copy on each device. To make a call:

1. **Encryption tab** — choose the cipher (**AES-128** or **DES**; the choice is
   sent to the other device during the key exchange) and type a shared
   passphrase (both devices type the *same* one), or leave it blank for a
   strong random key.
2. **Connect tab** — turn on **Ready to pair**.
3. On the other device, pick your name and press **Connect**.
4. **Accept** the incoming request. The call connects (handshake → key exchange → audio).

Use headphones to avoid echo. The full walkthrough (and the Attack tool) is in
**`docs/user_manual.pdf`**.

## What the app does

**Objective 3 — encryption.** Each voice packet is encrypted with a **selectable
symmetric cipher — AES-128 or single DES** — run in **CTR mode** (the 4-byte
sequence number stays in the clear; the audio payload is encrypted). The session
key is exchanged with **RSA**: the responder sends a fresh public key, the
initiator encrypts the session key (plus the chosen algorithm and a per-call
salt) with it, so the key is never sent in clear. Keys follow a **hybrid model**:

- a **typed passphrase** → a weak, derived key (repeatable, brute-forceable — the
  demo target);
- a **blank passphrase** → a strong random key (resists brute force).

**Objective 4 — man in the middle.**

- **Passive** attacker: recovers the key (brute force on a weak key, or the RSA
  key-spoof) and hears the **real, decoded voice**.
- **Active** attacker: defaults to a **transparent relay** — the recipient still
  hears the **sender's real voice** — with alter / spoof / terminate available on
  top.
- **Network-password brute force**: a *simulated* password-protected network
  (in-memory, `core/net/sim_network.py` — nothing touches a real network) that
  the attacker joins by trying a wordlist, with no prior knowledge of device IPs.
  Found in the **Attack tab**.
- **RSA key-spoof** (`spoof_key_during_handshake`): the attacker substitutes its
  own RSA public key in the unauthenticated exchange and ends up holding both
  call keys.

## Where the code goes

The code is in **`core/objectives/`**, tracked in **`TODO.md`**:

| File | Objective | Status |
|------|-----------|--------|
| `core/objectives/connection.py` | 1 · Connect | `perform_handshake` (1d) |
| `core/objectives/voice.py` | 2 · Voice | *(all provided)* |
| `core/objectives/crypto.py` | 3 · Encrypt | **Owner implements (9 primitives):** `aes_key_expansion`, `aes_encrypt_block`, `aes_decrypt_block`, `des_key_schedule`, `des_encrypt_block`, `des_decrypt_block`, `rsa_generate_keypair`, `rsa_encrypt`, `rsa_decrypt`. **Provided:** `generate_key`, `exchange_key` (RSA-protected, propagates algorithm + salt), `encrypt` / `decrypt` and `encrypt_with` / `decrypt_with` (CTR wrappers), key / algorithm / salt state helpers |
| `core/objectives/attack.py` | 4 · Attack | *Provided:* transparent relay (`relay_message`), `spoof_message`, `alter_message`, `terminate_*`, `brute_force_key` (algorithm-aware wordlist), `spoof_key_during_handshake` (RSA key-spoof) |
| `core/net/sim_network.py` | 4 · Attack | *Provided:* simulated password-protected network + `brute_force_network_password` |

**From-scratch guide:** **`docs/crypto_implementation_guide.md`** specifies
AES-128, single DES and RSA step by step (data layout, tables, the exact
bytes↔integer convention, known-answer vectors) so they can be written without
any crypto library. The block-cipher primitives plug straight into the provided
CTR code, and RSA into `exchange_key`.

**Self-check:** `tests/test_crypto.py` contains known-answer tests for AES, DES
and RSA that are **skipped** until the primitives exist. Remove a test's
`@pytest.mark.skip` decorator once you've implemented that primitive, then run
`python -m pytest tests/test_crypto.py`. (Run `python -m pytest tests/ -q` for
the whole suite; install `pytest` from `requirements-dev.txt`.)

Signatures are fixed (the UI and plumbing call them).

## Project layout

```
main.py                   entry point — the tabbed window
core/
  net/                    networking & audio plumbing (provided, don't edit)
    transport.py            TCP control channel (framed JSON/bytes)
    discovery.py            UDP-multicast device discovery
    audio_io.py             mic → packets → UDP → speaker (crypto injected)
    sim_network.py          simulated password-protected network (attack demo)
  objectives/             the functions you implement (one file per objective)
    connection.py  voice.py  crypto.py  attack.py  types.py
    (crypto.py = AES/DES/RSA primitives + CTR + RSA key exchange)
  session.py              call controller (state machine + threads)
  attack_session.py       MITM relay controller
ui/                       CustomTkinter interface
  theme.py  components.py  app_window.py  tab_connect.py  tab_voice.py
  tab_encryption.py  tab_attack.py
tests/                    pytest suite (KATs for the primitives are skipped until implemented)
TODO.md                   the implementation checklist
docs/crypto_implementation_guide.md   from-scratch AES / DES / RSA guide
docs/user_manual.pdf      colorful user manual
```

## The point of the demo

Being in the middle is **not enough** — without the key, the relayed audio is
useless noise. The attacks (Objective 4) only become powerful if the attacker
also gets the key: by **brute force** if the key is weak (a typed passphrase), or
by **spoofing the RSA key exchange** if it isn't authenticated. A blank
passphrase (strong random key) resists brute force. Authenticate the key exchange (a
fingerprint both users verify) and the man in the middle fails. Demonstrating
both sides of that is the whole exercise.

## Notes & limitations

- Discovery uses UDP multicast — works on a normal LAN. Guest Wi-Fi and
  "client isolation" networks may block it.
- The ciphers are teaching implementations (hand-written AES-128 / single DES in
  CTR mode, textbook RSA, no padding or authentication); see the stretch goals
  in `TODO.md` for hardening them (authenticated encryption, replay protection,
  an authenticated key exchange). Single DES is deliberately weak.
- The network brute-force demo is a **simulation** — it never touches a real
  network.
- Run the Attack tool **only on your own calls, on your own network.**

## Building for Windows

A single-file `SecureComm.exe` can be built two ways (PyInstaller spec:
`packaging/SecureComm_windows.spec`):

- **GitHub Actions (no Windows machine needed):** open the repo's *Actions*
  tab, pick **Build Windows exe**, and click *Run workflow* (it also runs on
  any pushed `v*` tag). When it finishes, download the **SecureComm-windows**
  artifact, which contains `SecureComm.exe`.
- **On a Windows machine:** install Python 3.12, then from the project root
  run `.\packaging\build_windows.ps1`. It creates `.venv`, installs the
  dependencies and PyInstaller, and writes `dist\SecureComm.exe`.

The exe is unsigned, so Windows SmartScreen may warn on first launch
(*More info* then *Run anyway*). Allow microphone access and the firewall
prompt (UDP discovery/audio) when asked.
