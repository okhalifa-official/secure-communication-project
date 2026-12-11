"""
MITM attacker controller (no UI) -- Objective 4 staging.

Advertises on the LAN under a chosen name; when a victim connects, opens a
second connection to the chosen real target and relays the whole call. Every
relayed voice packet goes through tap(), which calls your Objective 4 stubs
(spoof_message / alter_message) or the student's crypto.decrypt() for passive
listening. Button actions call the terminate / brute-force / key-spoof stubs.

This file is the plumbing (4a). The attack logic is in
core/objectives/attack.py and the cipher in core/objectives/crypto.py.
"""

import base64
import collections
import json
import queue
import socket
import threading
import uuid

import sounddevice as sd

from core.net import arp_mitm, netscan, sim_network
from core.net.audio_io import (BYTES_PER_PACKET, CHANNELS, DTYPE, FRAMES_PER_PACKET,
                               HEADER, SAMPLE_RATE, make_audio_socket)
from core.net.transport import Channel
from core.objectives import attack, connection, crypto

OFF, LISTEN, ALTER, SPOOF, RELAY = "off", "listen", "alter", "spoof", "relay"
CAPTURE_LIMIT = 200   # packets kept for the brute-force attempt (4f)
# The classroom network the attacker must be on to relay. The password is the
# single hard-coded network password (sim_network.NETWORK_PASSWORD); you join it
# at the login screen (by knowing it, or by brute-forcing it).
DEFAULT_NETWORK_PASSWORD = sim_network.NETWORK_PASSWORD


class RelaySession:
    """One relayed call: victim <-> attacker <-> target."""

    def __init__(self, tool, victim_ch, victim_audio_port, target, victim_name="Unknown"):
        self.tool = tool
        self.victim_ch = victim_ch
        self.victim_ip = victim_ch.peer_ip
        self.victim_audio_port = victim_audio_port
        self.target = target
        self.victim_name = victim_name
        self.target_ch = None
        self.sock_v = make_audio_socket()   # victim's voice arrives here
        self.sock_t = make_audio_socket()   # target's voice arrives here
        self.running = threading.Event()

    def start(self):
        try:
            self.target_ch = connection.connect_to_ip(self.target["ip"], self.target["port"], 5)
            # ask the real target for a call, forwarding the VICTIM's real name
            # (so the target sees the genuine caller, not our spoof name) and
            # advertising OUR audio port so the target sends its voice to us,
            # not straight to the victim.
            self.target_ch.send_json({"type": "request",
                                      "name": self.victim_name or "Unknown",
                                      "audio_port": self.sock_t.getsockname()[1]})
            self.target_ch.sock.settimeout(60)
            reply = self.target_ch.recv_json()
        except (OSError, ValueError) as e:
            self._reject(f"target unreachable: {e}")
            return False
        if reply.get("type") != "accept" or not isinstance(reply.get("audio_port"), int):
            self._reject(reply.get("reason", "declined"))
            return False
        target_audio_port = reply["audio_port"]
        try:
            # tell the victim to send its voice to US (our sock_v port)
            self.victim_ch.send_json({"type": "accept",
                                      "audio_port": self.sock_v.getsockname()[1]})
        except OSError:
            self.stop(); return False

        self.running.set()
        # NOTE: victim and target now run handshake (1d) + key exchange (3b) over
        # the control channels; we relay those bytes verbatim below. To instead
        # hijack the key exchange, arm the spoof (arm_key_spoof(True)) -- see the
        # block right before the control relays start.
        # audio relays (with tap) in both directions, to the real audio ports
        threading.Thread(target=self._relay_audio, daemon=True, args=(
            self.sock_v, (self.target["ip"], target_audio_port), self.sock_t,
            "victim->target")).start()
        threading.Thread(target=self._relay_audio, daemon=True, args=(
            self.sock_t, (self.victim_ip, self.victim_audio_port), self.sock_v,
            "target->victim")).start()

        # 4g key-spoof arming (best-effort). When armed we stand in the middle of
        # the key-exchange phase (Objective 3b) instead of relaying it verbatim:
        # we run our OWN exchange with each side and keep one key per leg, so the
        # transparent relay (RELAY mode) can bridge the two independent call keys.
        # The handshake (1d) completes BEFORE this, so the live end-to-end path is
        # only validated once the owner implements the RSA primitives; until then
        # spoof_key_during_handshake raises NotImplementedError, which we surface
        # as a friendly log and then fall back to the verbatim control relay below
        # (so the app and the OFF/LISTEN/ALTER/SPOOF paths keep working).
        if self.tool.arm_spoof:
            try:
                self.tool.run_key_spoof_on(self.victim_ch, self.target_ch,
                                           self.victim_name)
                self.tool.log("key spoof armed — holding one key per side")
            except NotImplementedError as e:
                self.tool._report_once(str(e))

        threading.Thread(target=self._relay_control,
                         args=(self.victim_ch, self.target_ch), daemon=True).start()
        threading.Thread(target=self._relay_control,
                         args=(self.target_ch, self.victim_ch), daemon=True).start()
        self.tool.log(f"relaying {self.victim_ip} ↔ {self.target['name']} "
                      f"({self.target['ip']})")
        return True

    def _reject(self, reason):
        try:
            self.victim_ch.send_json({"type": "reject", "reason": reason})
        except OSError:
            pass
        self.stop()

    def _relay_audio(self, src, dst_addr, dst_sock, direction):
        src.settimeout(0.5)
        while self.running.is_set():
            try:
                data, addr = src.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            out = self.tool.tap(data, direction)   # may listen / alter / spoof
            try:
                dst_sock.sendto(out, dst_addr)
            except OSError:
                pass

    def _relay_control(self, src, dst):
        while self.running.is_set():
            try:
                data = src.recv_bytes()
            except (OSError, ValueError, ConnectionError):
                break
            # sniff algo+salt off the (clear) key-exchange frame as it passes
            # (best-effort: a parse failure must never break the verbatim relay)
            try:
                self.tool._observe_control(data)
            except Exception:
                pass
            try:
                dst.send_bytes(data)
            except OSError:
                break
        self.stop()

    def stop(self):
        self.running.clear()
        for ch in (self.victim_ch, self.target_ch):
            if ch is not None:
                ch.close()
        for s in (self.sock_v, self.sock_t):
            try:
                s.close()
            except OSError:
                pass
        self.tool.session_ended(self)


class AttackSession:
    def __init__(self, spoof_name="Bob"):
        self.instance_id = uuid.uuid4().hex
        self.events = queue.Queue()
        self.lock = threading.Lock()

        self.spoof_name = spoof_name
        self.target = None
        self.mode = OFF
        self.attacker_key = b""
        self.intercepted = 0
        self.decoded_ok = 0
        self.advertising = False
        self.session = None
        self._reported = set()
        self._captured = collections.deque(maxlen=CAPTURE_LIMIT)
        # Per-direction key/salt material held after a 4g key-spoof. For
        # "victim->target": decrypt IN with key_a/salt_a, re-encrypt OUT with
        # key_b/salt_b; for "target->victim" the two swap. See _relay_keys().
        self._keys = {"victim->target": None, "target->victim": None}
        self._salts = {"victim->target": None, "target->victim": None}
        self._spoof_algo = "AES"
        self.spoof = None                       # the SpoofResult, once run

        # algo+salt the attacker OBSERVED on the wire (key-exchange is in clear
        # except the RSA-wrapped key); used by passive _listen and brute force.
        self.observed_algo = "AES"
        self.observed_salt = b""

        # Network-join gate: no relay until the attacker cracks the password.
        self.sim_network = sim_network.SimNetwork(DEFAULT_NETWORK_PASSWORD)
        self.joined = False
        self.arm_spoof = False                  # arm the 4g key-spoof before relay

        self.playback = queue.Queue(maxsize=20)
        self.speaker = None

        self.mitm = None                        # real ARP MITM, when running

        self.scanned_hosts = []                 # [{'ip','mac'}] from scan_network()
        self._scanning = False

        self.server, self.control_port = connection.open_listening_port()
        self.discovery = connection.start_discovery(self.instance_id)
        threading.Thread(target=self._accept_loop, daemon=True).start()

    # ------------------------------------------------------------- settings
    def set_spoof_name(self, name):
        self.spoof_name = name.strip() or "Unknown"
        if self.advertising:
            self.discovery.advertise(self.spoof_name, self.control_port)

    def set_target(self, peer):
        self.target = peer

    def set_mode(self, mode):
        self.mode = mode
        self._ensure_speaker(mode == LISTEN) 
        self.log(f"mode: {mode}")

    def set_attacker_key(self, text):
        self.attacker_key = (
            crypto.generate_key(text) if text else b""
        )

    def set_advertising(self, on):
        self.advertising = on
        if on:
            self.discovery.advertise(self.spoof_name, self.control_port)
            self.log(f"advertising as '{self.spoof_name}' — victims can now pick us")
        else:
            self.discovery.stop_advertising()

    def peers(self):
        return [p for p in connection.list_peers(self.discovery)
                if p["id"] != self.instance_id]

    def log(self, line):
        self.events.put(("log", line))

    def scan_network(self):
        """Full LAN host scan (ping sweep + ARP). Runs on a background thread; results
        land in self.scanned_hosts and are logged. Safe to call repeatedly."""
        if self._scanning:
            self.log("network scan already running"); return
        self._scanning = True

        def _run():
            try:
                hosts = netscan.scan_network()
            except Exception as e:
                self.log(f"network scan failed: {e}")
                hosts = []
            finally:
                self._scanning = False
            self.scanned_hosts = hosts
            self.log(f"network scan: found {len(hosts)} host(s)")
            for h in hosts:
                self.log(f"  {h['ip']}  {h['mac']}")

        threading.Thread(target=_run, daemon=True).start()

    # ---------------------------------------------------------------- the tap
    def tap(self, packet, direction):
        """Called for every relayed audio packet; returns bytes to forward."""
        self.intercepted += 1
        self._captured.append(packet)
        if self.mode == OFF:
            return packet
        try:
            if self.mode == LISTEN:
                self._listen(packet, direction)
                # After a key-spoof the two sides hold DIFFERENT keys, so
                # forwarding the ORIGINAL packet makes the receiver decrypt with
                # the wrong key and hear noise. Re-encrypt it for the
                # destination leg so the victims keep hearing each other while
                # we eavesdrop. Without a spoof they share a key -> forward as-is.
                if self.spoof is not None:
                    return self._relay_tap(packet, direction)
                return packet
            if self.mode == ALTER:
                return attack.alter_message(packet, direction, self.attacker_key)   # 4e
            if self.mode == SPOOF:
                return attack.spoof_message(packet, direction, self.attacker_key)   # 4b
            if self.mode == RELAY:
                return self._relay_tap(packet, direction)                           # 4a
        except NotImplementedError as e:
            self._report_once(str(e))
        return packet

    def _relay_keys(self, direction):
        """Map a packet direction to (key_in, key_out, salt_in, salt_out) from a
        4g key-spoof. The packet is decrypted with the SOURCE side's material and
        re-encrypted with the OTHER side's."""
        other = "target->victim" if direction == "victim->target" else "victim->target"
        return (self._keys[direction], self._keys[other],
                self._salts[direction], self._salts[other])

    def _relay_tap(self, packet, direction):
        """[4a] Transparent active relay: decrypt with the source leg's key/salt
        and re-encrypt for the destination leg. With no spoof keys yet, forward
        the packet unchanged."""
        if self.spoof is None:
            return packet
        key_in, key_out, salt_in, salt_out = self._relay_keys(direction)
        return attack.relay_message(packet, key_in, key_out, self._spoof_algo,
                                    salt_in, salt_out, direction)

    def _listen(self, packet, direction):
        """Decrypt a copy of a relayed packet and play it (passive eavesdrop).

        The key/salt/algo depend on how the attacker got the key:
          - after a 4g key-spoof (self.spoof set) we hold one key per leg, so we
            decrypt the packet with the key/salt for the side it CAME from
            (self._keys[direction]/self._salts[direction] -- the same IN key the
            transparent relay uses to decrypt that direction). This makes the
            strong-key passive eavesdrop play the real voice.
          - otherwise (brute-force / manual key path) we use the attacker key
            with the algorithm + salt OBSERVED on the wire -- so it only yields
            real voice if the key AND salt are right.
        """
        if self.spoof is not None:
            key = self._keys[direction]
            salt = self._salts[direction]
            algo = self._spoof_algo
        else:
            key = self.attacker_key
            salt = self.observed_salt
            algo = self.observed_algo
        if not key:                                 # nothing to decrypt with yet
            return
        plain = crypto.decrypt_with(packet, key, algo, salt)
        if plain and len(plain) == HEADER.size + BYTES_PER_PACKET:
            self.decoded_ok += 1
            self._enqueue(plain[HEADER.size:])

    # ------------------------------------------------------ button actions
    def run_terminate_call(self):
        """Hang up the whole relayed call — drop both the receiver and the
        sender side (Objectives 4c + 4d)."""
        with self.lock:
            s = self.session
        if s is None:
            self.log("no active relay to terminate"); return
        try:
            attack.terminate_receiver(s.victim_ch, s.target_ch)   # 4c
            attack.terminate_sender(s.victim_ch, s.target_ch)     # 4d
            self.log("terminated the call — both sides hung up")
        except NotImplementedError as e:
            self._report_once(str(e))

    def run_terminate_receiver(self):
        with self.lock:
            s = self.session
        if s is None:
            self.log("no active relay to terminate"); return
        try:
            attack.terminate_receiver(s.victim_ch, s.target_ch)       # 4c
            self.log("terminate_receiver() ran")
        except NotImplementedError as e:
            self._report_once(str(e))

    def run_terminate_sender(self):
        with self.lock:
            s = self.session
        if s is None:
            self.log("no active relay to terminate"); return
        try:
            attack.terminate_sender(s.victim_ch, s.target_ch)         # 4d
            self.log("terminate_sender() ran")
        except NotImplementedError as e:
            self._report_once(str(e))

    def run_brute_force(self):
        packets = list(self._captured)
        if not packets:
            self.log("no captured packets yet — start a relay first"); return
        self.log(f"brute forcing key from {len(packets)} captured packets…")
        try:
            key = attack.brute_force_key(packets)                     # 4f
        except NotImplementedError as e:
            self._report_once(str(e)); return
        if key is None:
            self.log("brute force failed — key not in the wordlist (strong key?)")
            return
        self.attacker_key = key
        word = self._passphrase_for_key(key)
        # The 'Attacker key' box is a PASSPHRASE field (it re-hashes its text),
        # so hand the UI the cracked passphrase word, not the raw key bytes.
        self.events.put(("key_found", word or ""))
        if word:
            self.log(f"brute force SUCCESS — passphrase {word!r}  (key {key.hex()})")
        else:
            self.log(f"brute force SUCCESS — key {key.hex()}")

    def _passphrase_for_key(self, key):
        """Which wordlist passphrase produced this key (so we can show/refill it)."""
        algo = crypto.get_algorithm()
        for word in sim_network.DEFAULT_WORDLIST:
            if crypto.generate_key(word, algo) == key:
                return word
        return None

    def run_key_spoof(self):
        # Key-spoof can only run DURING call setup (it stands in for the
        # handshake + key exchange). Doing it mid-call races the live relay and
        # breaks the connection, so there is no manual button for it — arm it
        # with "Arm key-spoof before relay" before the victim connects.
        self.log("key-spoof runs during setup — enable 'Arm key-spoof before "
                 "relay' BEFORE the victim connects, not mid-call")

    def run_key_spoof_on(self, victim_ch, target_ch, victim_name="Unknown"):
        """Proxy the SETUP on each leg, then hold one key per side.

        Both real sides run perform_handshake() THEN exchange_key(), so we must
        stand in for the handshake on each leg before the key spoof — otherwise
        the victim's hello is read as our RSA message and both sides desync.
        Toward the victim we play the target (our spoof name); toward the target
        we play the victim (its real name)."""
        connection.perform_handshake(victim_ch, is_initiator=False,
                                     local_name=self.spoof_name or "Unknown")
        connection.perform_handshake(target_ch, is_initiator=True,
                                     local_name=victim_name or "Unknown")
        result = attack.spoof_key_during_handshake(victim_ch, target_ch)     # 4g
        self.spoof = result
        self._keys = {"victim->target": result.key_a,
                      "target->victim": result.key_b}
        self._salts = {"victim->target": result.salt_a,
                       "target->victim": result.salt_b}
        self._spoof_algo = result.algo
        return result

    # ---------------------------------------------------- network-join gate
    def set_network_password(self, pw):
        """Point the join gate at a (new) network password; leaves us un-joined."""
        self.sim_network = sim_network.SimNetwork(pw)
        self.joined = False

    def crack_network(self):
        """Brute-force the simulated network password with no prior IP knowledge
        (classroom simulation). On success mark us joined. Returns the password
        or None."""
        self.log("cracking network password (no prior IP knowledge)…")
        pw = sim_network.brute_force_network_password(
            self.sim_network,
            on_try=lambda candidate, n: self.log(f"  try #{n}: {candidate!r}"))
        if pw is not None:
            self.joined = True
            self.log(f"network password cracked: {pw!r} — joined the network")
        else:
            self.log("network password not in wordlist — could not join")
        return pw

    def _check_join_gate(self, ch):
        """Gate the relay on having joined the network. If not joined, drop the
        victim and return True (blocked); otherwise return False (allowed)."""
        if not self.joined:
            self._drop(ch, "attacker has not joined the network yet — "
                           "crack the password first")
            return True
        return False

    def arm_key_spoof(self, on):
        """Arm (or disarm) the 4g key-spoof so RelaySession.start() hijacks the
        key-exchange phase instead of relaying it verbatim."""
        self.arm_spoof = bool(on)

    # -------------------------------------------- REAL ARP man-in-the-middle
    def real_mitm_readiness(self):
        """Human string: 'ready', or why the real attack can't run."""
        return arp_mitm.readiness()

    def real_mitm_running(self):
        return self.mitm is not None

    def start_real_mitm(self, victim_a_ip, victim_b_ip):
        """Start REAL ARP poisoning between two LAN devices. Captured audio
        packets feed the brute-force buffer. Returns True on success."""
        if self.mitm is not None:
            self.log("real MITM already running"); return False
        if victim_a_ip == victim_b_ip or not victim_a_ip or not victim_b_ip:
            self.log("pick two different devices to intercept between"); return False
        try:
            m = arp_mitm.ArpMitm(victim_a_ip, victim_b_ip, on_log=self.log,
                                 on_packet=self._captured.append,
                                 on_control=self._observe_sniffed_control)
            m.start()
        except Exception as e:
            self.log(f"real MITM failed: {e}")
            return False
        self.mitm = m
        self.log(f"REAL ARP MITM active: {victim_a_ip} <-> {victim_b_ip} "
                 f"(capturing; brute-force a weak key from the capture)")
        return True

    def stop_real_mitm(self):
        if self.mitm is None:
            return
        try:
            self.mitm.stop()
        except Exception as e:
            self.log(f"error stopping MITM: {e}")
        self.mitm = None

    def _observe_sniffed_control(self, tcp_payload):
        """A raw TCP payload sniffed off the ARP-poisoned control channel. The
        control protocol is length-prefixed frames (4-byte big-endian length +
        JSON); pull each frame out and feed it to _observe_control, which picks
        up the clear algo + salt so a brute force uses the right parameters."""
        for frame in self._unframe(tcp_payload):
            try:
                self._observe_control(frame)
            except Exception:
                pass

    @staticmethod
    def _unframe(payload):
        """Yield candidate frame bodies from a length-prefixed TCP payload. Also
        yields the whole payload as a fallback (a segment may not align to a
        frame boundary); _observe_control ignores anything that isn't the
        key-exchange JSON."""
        frames = []
        i, n = 0, len(payload)
        while i + 4 <= n:
            length = int.from_bytes(payload[i:i + 4], "big")
            if 0 < length <= 4096 and i + 4 + length <= n:
                frames.append(payload[i + 4:i + 4 + length])
                i += 4 + length
            else:
                break
        frames.append(payload)
        return frames

    def _observe_control(self, data):
        """Sniff a relayed control frame: if it is the key-exchange JSON (carries
        a clear algo + base64 salt), remember them and mirror them into the crypto
        globals so brute force / passive listen can reuse them. Most frames are
        not JSON -- those are ignored."""
        try:
            msg = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, AttributeError):
            return
        if not (isinstance(msg, dict) and "algo" in msg and "salt" in msg):
            return
        try:
            algo = msg["algo"]
            salt = base64.b64decode(msg["salt"])
            crypto.set_algorithm(algo)          # validates "AES"/"DES"
        except (ValueError, TypeError):
            return
        self.observed_algo = algo
        self.observed_salt = salt
        crypto.set_call_salt(salt)

    # ---------------------------------------------------------- relay server
    def _accept_loop(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._handle_victim, args=(conn,), daemon=True).start()

    def _handle_victim(self, conn):
        try:
            ch = Channel(conn)
            conn.settimeout(5)
            msg = ch.recv_json()
            if msg.get("type") != "request" or not isinstance(msg.get("audio_port"), int):
                raise ValueError
            conn.settimeout(None)
        except (OSError, ValueError):
            conn.close(); return

        # No relay until the attacker has joined the network (cracked its
        # password with no prior IP knowledge).
        if self._check_join_gate(ch):
            return

        target = self.target
        with self.lock:
            busy = self.session is not None
        if target is None:
            self._drop(ch, "no target chosen in the Attack tab")
            return
        if busy:
            self._drop(ch, "busy"); return

        victim_name = str(msg.get("name", "Unknown"))[:64]
        self.log(f"victim {ch.peer_ip} ('{victim_name}') connected "
                 f"→ forwarding to {target['name']} as '{victim_name}'")
        session = RelaySession(self, ch, msg["audio_port"], target, victim_name)
        with self.lock:
            self.session = session
        if not session.start():
            with self.lock:
                if self.session is session:
                    self.session = None

    def _drop(self, ch, reason):
        try:
            ch.send_json({"type": "reject", "reason": reason})
        except OSError:
            pass
        ch.close()
        self.log(f"dropped victim {ch.peer_ip}: {reason}")

    def session_ended(self, session):
        with self.lock:
            if self.session is session:
                self.session = None
        self.log("relay ended")

    # ------------------------------------------------------------- playback
    def _enqueue(self, pcm):
        if self.playback.full():
            try:
                self.playback.get_nowait()
            except queue.Empty:
                pass
        try:
            self.playback.put_nowait(pcm)
        except queue.Full:
            pass

    def _speaker_cb(self, outdata, frames, time_info, status):
        try:
            outdata[:] = self.playback.get_nowait()
        except queue.Empty:
            outdata[:] = b"\x00" * len(outdata)

    def _ensure_speaker(self, on):
        if on and self.speaker is None:
            try:
                self.speaker = sd.RawOutputStream(
                    samplerate=SAMPLE_RATE, channels=CHANNELS, dtype=DTYPE,
                    blocksize=FRAMES_PER_PACKET, callback=self._speaker_cb)
                self.speaker.start()
            except Exception as e:
                self.log(f"could not open speaker: {e}")
        elif not on and self.speaker is not None:
            try:
                self.speaker.stop(); self.speaker.close()
            except Exception:
                pass
            self.speaker = None

    # ---------------------------------------------------------------- misc
    def _report_once(self, message):
        if message not in self._reported:
            self._reported.add(message)
            self.events.put(("log", f"⚠ {message}"))

    def close(self):
        self.stop_real_mitm()
        with self.lock:
            s = self.session
        if s is not None:
            s.stop()
        self._ensure_speaker(False)
        self.discovery.close()
        self.server.close()
