# SecureComm wire protocol (authoritative)

Extracted verbatim from the macOS/Python app so the iOS/iPadOS endpoints
interoperate exactly — the macOS app is the man-in-the-middle, so the iOS apps
**must** match this byte-for-byte. Sources: `core/net/discovery.py`,
`core/net/transport.py`, `core/objectives/connection.py`,
`core/objectives/crypto.py`, `core/net/audio_io.py`.

## Roles
Two **endpoints** (iOS / iPadOS) place an encrypted voice call to each other.
One **MITM** (macOS) optionally sits between them. iOS implements only the
endpoint; never the attacker (iOS forbids raw sockets / ARP).

## 1. Discovery

Two transports run at the same time and their peer lists are merged (by `id`).
The Mac app runs **both**; the iOS/iPadOS endpoints run **Bonjour only** (raw
multicast needs an Apple-gated entitlement). So Mac↔iOS discovery happens over
Bonjour, Mac↔Mac over either. `id` is a random UUID hex string, stable for the
app instance; receivers ignore any service/datagram whose `id` is their own.

### 1a. Bonjour / mDNS  (cross-platform, incl. iOS)
- Service type **`_securecomm._tcp`** in domain `local.`
- Port = this device's **TCP control port** (the one a caller connects to).
- TXT record has exactly two UTF-8 keys: **`id`** = the uuid-hex, **`name`** =
  the display name. Peers read `name` from the TXT record, **not** from the
  Bonjour instance name (Bonjour may auto-rename on collision, e.g. "Name (2)").
- A peer = any resolved service whose TXT `id` differs from our own; take its
  first IPv4 address. IPv6-only services are skipped.
- Python side (`core/net/bonjour.py`) uses `zeroconf`; degrades to a no-op if
  that package is absent. iOS side uses `NetService` + `NetServiceBrowser` and
  requires `NSBonjourServices=[_securecomm._tcp]` + the Local Network prompt.

### 1b. UDP multicast  (Mac ↔ Mac / Python ↔ Python)
- Group `239.255.42.99`, port `50000`. Join the multicast group; TTL 1; loopback on.
- A device that is "ready to pair" sends, every **1.0 s**, a JSON datagram:
  `{"app":"secure-voice","type":"hello","id":"<uuid-hex>","name":"<str>","port":<tcp control port>}`
- On going invisible it sends `{"app":"secure-voice","type":"leave","id":"<uuid-hex>"}`.
- Receivers ignore datagrams whose `app` != `"secure-voice"` or whose `id` is their own.
  A peer not heard from for **4.0 s** expires. `name` is clamped to 64 chars.

## 2. Control channel — TCP, length-prefixed JSON
- Caller opens TCP to the peer's advertised `ip:port`.
- Framing: **4-byte big-endian length**, then that many bytes of UTF-8 JSON. Max 1 MiB.
- Call setup messages:
  - caller → callee: `{"type":"request","name":"<caller name>","audio_port":<int>}`
  - callee → caller: `{"type":"accept","audio_port":<int>}` or `{"type":"reject","reason":"<str>"}`
  - either side, to end: `{"type":"bye"}`
- The two **audio UDP ports are exchanged here** (in request/accept), NOT in the handshake.

## 3. Handshake (runs right after `accept`, over the TCP channel)
Order by role so neither side blocks: **initiator sends first, then receives; responder receives first, then sends.**
- Each side sends `{"name":<local name>, "nonce":<uuid-hex>, "proto":"1.0"}`.
- Validate the peer message: must be an object with string `name`, string `nonce`, string `proto`; `proto` must equal `"1.0"` (else abort).
- Shared session id (both compute identically):
  `session_id = SHA256( ":".join(sorted([my_nonce, peer_nonce])) ).hexdigest()`
- No key material in the handshake.

## 4. Key exchange (runs right after the handshake, same TCP channel)
RSA-wrapped; **only the initiator's key becomes the session key.** Order:
- responder → initiator: `{"rsa_pub":[e, n]}` — a fresh RSA keypair (default **1024-bit**; `e=65537`). `e` and `n` are JSON numbers (n is a big integer).
- initiator → responder: `{"enc_key":"<base64>","algo":"AES"|"DES","salt":"<base64>"}`
  - `enc_key` = base64( `RSA_encrypt(local_key, pub)` )
  - `algo` = the initiator's chosen cipher; the responder adopts it.
  - `salt` = base64( fresh **8 random bytes** ); both sides install it.
- Both end with the same key, algo, and salt installed.

### RSA primitives (must match exactly)
- Keypair: n = p·q (two random primes ≈ bits/2 each), phi=(p-1)(q-1), e=65537 (incremented by 2 until coprime), d = e⁻¹ mod phi. Public `(e,n)`, private `(d,n)`.
- `RSA_encrypt(data, (e,n))`: `m = int.from_bytes(b"\x01" + data, "big")`; `c = m^e mod n`;
  return `c` as **big-endian bytes of width `ceil(n.bit_length()/8)`**.
- `RSA_decrypt(c, (d,n))`: `m = c^d mod n`; take **minimal** big-endian bytes; **drop the first byte** (the 0x01 sentinel). The sentinel is what makes the original length recoverable.
- Reject if `len(local_key) >= modulus_width_bytes`.

> NOTE: the exchange is encrypted but **not authenticated** — this is deliberate; it's what the MITM key-spoof (macOS) abuses.

## 5. Voice — UDP, CTR-encrypted PCM
- Audio: **16 kHz, mono, 16-bit signed PCM, little-endian**. Packet = **20 ms** = **320 samples = 640 bytes** payload.
- Packet on the wire = **4-byte big-endian sequence number** (clear) + CTR-transformed 640-byte payload. Total 644 bytes, UDP, to the peer's audio port.
- Receiver drops a packet whose seq ≤ last-seen seq (unless it wrapped), to re-order/dedupe.

### CTR layout (pinned — the MITM reuses it verbatim)
Let `block_size` = 16 (AES) or 8 (DES), `BLOCKS_PER_PACKET = 128`, `modulus = 2**(8*block_size)`:
```
seq       = big-endian uint32 from the 4-byte header
base      = int(salt, big-endian) * 2**32 + (seq & 0xFFFFFFFF)
counter(j)= (base * 128 + j) mod modulus              # j = 0,1,2,...
keystreamJ= E_key( counter(j) as block_size big-endian bytes )   # block-cipher ENCRYPT
keystream = keystream0 || keystream1 || ...  (truncated to 640 bytes)
ciphertext= header || (payload XOR keystream)
```
CTR is symmetric: decrypt == encrypt. The header is never encrypted.

## 6. Key model
- **Strong key** (passphrase empty): `keyLen` random bytes (AES 16, DES 8). Not reproducible → resists brute force.
- **Weak key** (passphrase typed): `SHA256(passphrase_utf8)[:keyLen]`. Reproducible; the macOS brute-forcer targets this.

## Ports summary
- Bonjour `_securecomm._tcp`: advertises the control TCP port (cross-platform discovery).
- `50000/udp` multicast discovery (fixed; Mac↔Mac).
- control TCP port: OS-assigned per device, advertised in both discovery transports.
- audio UDP port: OS-assigned per call, exchanged in request/accept.

## iOS-specific notes (endpoint)
- Needs `Info.plist`: `NSMicrophoneUsageDescription`, `NSLocalNetworkUsageDescription`,
  and `NSBonjourServices = [_securecomm._tcp]`. Discovery on a physical device uses
  **Bonjour** (section 1a) — no Apple-gated multicast entitlement required; the user
  must accept the Local Network prompt on first launch. ("Connect by IP" — open a TCP
  control connection straight to the peer's `ip:port` — remains available as a fallback.)
- Audio via `AVAudioEngine` (or `AVAudioSession` + units) at 16 kHz mono Int16, 20 ms buffers.
- No attacker features on iOS.
