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
— the handshake, the key generation/exchange, the cipher, and the attacks — is
written by the student as functions in `core/objectives/`. Every function has a
detailed, code-free TODO and an "API available to you" box in its docstring.

> The app always runs. An unimplemented function shows a friendly
> `⚠ implement Objective X` message instead of crashing, so you can build it up
> one objective at a time.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt    # sounddevice + customtkinter
```

`tkinter` ships with Python. On macOS the first run asks for **microphone**
permission and may ask to allow **incoming network connections** — allow both.

## Run

```bash
python main.py                 # name defaults to this computer's name
python main.py --name Alice    # or choose the name other devices see
```

Run one copy on each device. To make a call:

1. **Encryption tab** — type a shared passphrase (both devices type the *same* one).
2. **Connect tab** — turn on **Ready to pair**.
3. On the other device, pick your name and press **Connect**.
4. **Accept** the incoming request. The call connects (handshake → key exchange → audio).

Use headphones to avoid echo. The full walkthrough (and the Attack tool) is in
**`docs/user_manual.pdf`**.

## Where the code goes

All the functions you implement are in **`core/objectives/`**, tracked in
**`TODO.md`**:

| File | Objective | You implement |
|------|-----------|---------------|
| `core/objectives/connection.py` | 1 · Connect | `perform_handshake` (1d) |
| `core/objectives/voice.py` | 2 · Voice | *(all provided)* |
| `core/objectives/crypto.py` | 3 · Encrypt | `generate_key`, `exchange_key`, `encrypt`, `decrypt` |
| `core/objectives/attack.py` | 4 · Attack | `spoof_message`, `terminate_*`, `alter_message`, `brute_force_key`, `spoof_key_during_handshake` |

Signatures are fixed (the UI and plumbing call them); the bodies are yours.

## Project layout

```
main.py                   entry point — the tabbed window
core/
  net/                    networking & audio plumbing (provided, don't edit)
    transport.py            TCP control channel (framed JSON/bytes)
    discovery.py            UDP-multicast device discovery
    audio_io.py             mic → packets → UDP → speaker (crypto injected)
  objectives/             the functions you implement (one file per objective)
    connection.py  voice.py  crypto.py  attack.py  types.py
  session.py              call controller (state machine + threads)
  attack_session.py       MITM relay controller
ui/                       CustomTkinter interface
  theme.py  components.py  app_window.py  tab_connect.py  tab_voice.py
  tab_encryption.py  tab_attack.py
TODO.md                   the implementation checklist
docs/user_manual.pdf      colorful user manual
```

## The point of the demo

Being in the middle is **not enough** — without the key, the relayed audio is
useless noise. The attacks (Objective 4) only become powerful if the attacker
also gets the key: by **brute force** if the key is weak, or by **spoofing the
key exchange** if it isn't authenticated. Authenticate the key exchange (a
fingerprint both users verify) and the man in the middle fails. Demonstrating
both sides of that is the whole exercise.

## Notes & limitations

- Discovery uses UDP multicast — works on a normal LAN. Guest Wi-Fi and
  "client isolation" networks may block it.
- The starter cipher is a teaching placeholder; see the stretch goals in
  `TODO.md` for hardening it (authenticated encryption, replay protection).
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
