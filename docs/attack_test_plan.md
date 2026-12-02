# SecureComm — attacker test plan

Manual scenarios for demoing the man-in-the-middle attacker on a lab network
(use only on your own devices/network). Each scenario is **setup → steps →
pass condition**.

Roles: **Alice** = caller, **Bob** = callee, **Mallory** = attacker laptop.
"Weak key" = Alice typed a short passphrase (in the wordlist); "strong key" =
passphrase left blank (random). The hard-coded network password is
`MSA LOVES YOU`.

---

## A. Getting onto the network (Requirement 2)

**A1 — Brute-force the network password (no IPs).** Mallory doesn't know the
password; at the login gate click **Brute-force password**. *Pass:* the log
tries `0000, 1234, …` then `MSA LOVES YOU → connecting`, and Mallory enters —
without ever entering a device IP.

**A2 — Legitimate login (control).** Type `MSA LOVES YOU` → **Connect**.
*Pass:* enters directly; a wrong password is refused.

---

## B. Passive eavesdropping (Requirement 4 — hear the real message)

**B1 — Weak key, app relay.** Alice sets a weak passphrase (e.g. `1234`), same
on Bob. Mallory: Appear-as `Bob`, Advertise on, target = real Bob, mode =
**Listen**. Alice connects to "Bob" and talks; click **Brute force key**.
*Pass:* Mallory recovers the key and plays the **real audio**;
`decoded with key` rises.

**B2 — Strong key via key-spoof (headline).** Alice leaves the passphrase
**blank**. Mallory: Appear-as `Bob`, Advertise on, target = Bob, **Arm
key-spoof**, mode = **Listen**. Alice connects and talks. *Pass:* Mallory hears
the **real audio even with a strong key**; the LIVE LOG shows two separate key
exchanges. *(Verified end-to-end.)*

**B3 — Wrong key = noise (control).** Strong key, **Listen**, no key-spoof,
Mallory types a guessed key. *Pass:* Mallory hears **noise** — the encryption
holds without the key.

---

## C. Active interception (Requirement 3 — recipient hears the sender)

**C1 — Transparent relay, real voice.** Mallory in path, **Arm key-spoof**,
mode = **Transparent**. Alice ↔ "Bob" call. *Pass:* **Bob hears Alice's real
voice** (and vice-versa) while Mallory reads it in the middle. *(Verified.)*

**C2 — Spoof: inject attacker audio.** Precondition: Mallory holds the real
call key (weak key brute-forced in B1, or a passphrase Mallory typed). Mode =
**Spoof**. *Pass:* in the `target→victim` direction the victim hears
**Mallory's injected audio**. (If the attacker key ≠ the real call key, the
victim gets noise instead.)

**C3 — Alter: tamper.** Same key precondition as C2, mode = **Alter**.
*Pass:* delivered audio is **modified** vs. sent (no integrity protection).

**C4 — Off (baseline).** Mallory in path, mode = **Off**. *Pass:* relayed
untouched — recipient hears the real sender, Mallory can't read it.

---

## D. Disruption

**D1 — Terminate receiver.** During an active relay, **Terminate receiver**.
*Pass:* Bob's side is dropped.

**D2 — Terminate sender.** **Terminate sender** during a relay. *Pass:* Alice's
side is dropped.

---

## E. Real on-the-wire MITM — ARP poisoning (macOS, needs sudo)

Launch Mallory with `sudo .venv/bin/python main.py` (scapy + root). Alice and
Bob connect **directly** to each other (no lure).

**E1 — Real ARP poisoning + forwarding.** Attack tab → REAL INTERCEPTION →
pick Alice and Bob → **Poison & intercept**. Alice calls Bob directly and they
talk. *Pass:* the call keeps working (forwarded) while `packets intercepted`
climbs — Mallory is genuinely on the wire. Stop and confirm both recover.

**E2 — Real capture → weak-key decrypt.** E1 running, Alice used a weak
passphrase. Let audio flow, then **Brute force key**. *Pass:* Mallory recovers
the key (using the real algo+salt sniffed off the control channel) and plays
the real captured audio.

**E3 — Strong key = ciphertext (crypto works).** E1 running, strong (blank)
key. **Brute force key**. *Pass:* it **fails** — only ciphertext. Correct
result: ARP position alone can't beat strong crypto; use the handshake
key-spoof (B2/C1) for that.

**E4 — Real termination (DoS).** During E1, **Stop intercept** mid-call.
*Pass:* the redirected call stalls/drops.

---

## F. The defense (optional — needs the key-fingerprint check, not yet built)

**F1 — Key-spoof detected.** With an out-of-band key-fingerprint check on, run
B2/C1. *Pass:* Alice's and Bob's fingerprints **differ** (Mallory holds two
keys), so the users detect the MITM and the attack **fails** — contrast with it
succeeding when the check is off.

---

### Coverage map
- **Req 2** (break in, no IPs): A1.
- **Req 4** (passive, hear real): B1 (weak), B2 (strong, key-spoof), E2 (real wire, weak).
- **Req 3** (active, recipient hears real sender): C1.
- Injection C2/C3 · disruption D1/D2/E4 · crypto-holds controls B3/E3 · defense F1.
