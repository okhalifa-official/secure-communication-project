# SecureComm — iOS / iPadOS endpoint

A native SwiftUI secure-voice **call endpoint** for iPhone and iPad. It
interoperates with the existing macOS/Python SecureComm app over the same wire
protocol, so the macOS app can sit in the middle as the MITM. iOS implements
**only the endpoint** — never the attacker (iOS forbids raw sockets / ARP).

```
ios/
├── PROTOCOL.md          # authoritative wire protocol (the contract all apps share)
├── CryptoVectors.json   # test vectors generated from the Python crypto
├── SecureCommKit/       # pure-Swift crypto (AES-128, DES, RSA, CTR) — `swift test`
└── SecureCommPhone/     # the iOS/iPadOS app (XcodeGen + Xcode project)
```

## What's verified
- **Crypto**: `cd SecureCommKit && swift test` → 8/8 vector tests pass, so AES/DES/RSA/CTR
  match the macOS app byte-for-byte.
- **App**: builds for the iOS Simulator and launches without crashing (see below).
- **Not yet verified**: live end-to-end calls against the macOS app or a second device —
  that needs real devices / the lab (crypto interop is already proven; the remaining
  unknowns are audio quality and the socket paths).

## Build & run in the Simulator
```bash
cd SecureCommPhone
xcodebuild -project SecureCommPhone.xcodeproj -scheme SecureCommPhone \
  -sdk iphonesimulator -destination 'platform=iOS Simulator,name=iPhone 17 Pro' build
```
Or just open `SecureCommPhone.xcodeproj` in Xcode and press Run.

## Put it on your physical iPad / iPhone (your steps — can't be done headlessly)
1. Open `SecureCommPhone/SecureCommPhone.xcodeproj` in Xcode.
2. Target → **Signing & Capabilities** → pick your **Team** (Apple ID). If the bundle id
   `com.securecomm.phone` is taken, change it.
3. Select your device, press **Run**. Accept the **Microphone** and **Local Network** prompts.
4. **Discovery (optional):** auto-discovery uses multicast `239.255.42.99`, which iOS gates
   behind Apple's **multicast entitlement** (request at
   developer.apple.com/contact/request/networking-multicast). Until granted, use
   **Connect by IP** (type the peer's IP + control port) — it always works and needs no
   entitlement. For a 3-device lab this is usually the simpler path.

## Editing the project
The Xcode project is generated from `project.yml` by [XcodeGen](https://github.com/yonaskolb/XcodeGen).
After changing `project.yml`, run `xcodegen generate`. Hand edits to the `.xcodeproj` are
overwritten on regenerate.

## Demo topology
Two iOS devices run this app (endpoints); the macOS app runs the attacker. Start a call
from one device to the other (Connect by IP), pick AES or DES + a passphrase, and the
macOS MITM can intercept/relay per its own tabs. See `PROTOCOL.md` for the exact framing.
