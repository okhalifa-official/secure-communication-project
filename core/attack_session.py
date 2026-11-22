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

import collections
import queue
import socket
import threading
import uuid

import sounddevice as sd

from core.net.audio_io import (BYTES_PER_PACKET, CHANNELS, DTYPE, FRAMES_PER_PACKET,
                               HEADER, SAMPLE_RATE, make_audio_socket)
from core.net.transport import Channel
from core.objectives import attack, connection, crypto

OFF, LISTEN, ALTER, SPOOF = "off", "listen", "alter", "spoof"
CAPTURE_LIMIT = 200   # packets kept for the brute-force attempt (4f)


class RelaySession:
    """One relayed call: victim <-> attacker <-> target."""

    def __init__(self, tool, victim_ch, victim_audio_port, target):
        self.tool = tool
        self.victim_ch = victim_ch
        self.victim_ip = victim_ch.peer_ip
        self.victim_audio_port = victim_audio_port
        self.target = target
        self.target_ch = None
        self.sock_v = make_audio_socket()   # victim's voice arrives here
        self.sock_t = make_audio_socket()   # target's voice arrives here
        self.running = threading.Event()

    def start(self):
        try:
            self.target_ch = connection.connect_to_ip(self.target["ip"], self.target["port"], 5)
            # ask the real target for a call, advertising OUR audio port so the
            # target sends its voice to us, not straight to the victim
            self.target_ch.send_json({"type": "request",
                                      "name": self.tool.spoof_name or "Unknown",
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
        # hijack the key exchange, implement Objective 4g and call run_key_spoof().
        # audio relays (with tap) in both directions, to the real audio ports
        threading.Thread(target=self._relay_audio, daemon=True, args=(
            self.sock_v, (self.target["ip"], target_audio_port), self.sock_t,
            "victim->target")).start()
        threading.Thread(target=self._relay_audio, daemon=True, args=(
            self.sock_t, (self.victim_ip, self.victim_audio_port), self.sock_v,
            "target->victim")).start()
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
        self._keys = {"victim->target": None, "target->victim": None}  # from 4g

        self.playback = queue.Queue(maxsize=20)
        self.speaker = None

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

    # ---------------------------------------------------------------- the tap
    def tap(self, packet, direction):
        """Called for every relayed audio packet; returns bytes to forward."""
        self.intercepted += 1
        self._captured.append(packet)
        if self.mode == OFF:
            return packet
        try:
            if self.mode == LISTEN:
                self._listen(packet)
                return packet                                   # read-only
            if self.mode == ALTER:
                return attack.alter_message(packet, direction, self.attacker_key)   # 4e
            if self.mode == SPOOF:
                return attack.spoof_message(packet, direction, self.attacker_key)   # 4b
        except NotImplementedError as e:
            self._report_once(str(e))
        return packet

    def _listen(self, packet):
        """Decrypt a copy with the attacker key and play it (passive eavesdrop).
        Uses the student's crypto.decrypt (Objective 3d) with the attacker key
        installed -- so it only works if the key is right."""
        crypto.set_session_key(self.attacker_key)
        plain = crypto.decrypt(packet)      # may raise NotImplementedError -> caught in tap
        if plain and len(plain) == HEADER.size + BYTES_PER_PACKET:
            self.decoded_ok += 1
            self._enqueue(plain[HEADER.size:])

    # ------------------------------------------------------ button actions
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
            self.log("brute force failed — no key found")
        else:
            self.attacker_key = key
            self.events.put(("key_found", key))
            self.log(f"brute force SUCCESS — recovered key ({len(key)} bytes)")

    def run_key_spoof(self):
        with self.lock:
            s = self.session
        if s is None:
            self.log("no active relay — key spoof runs during a call"); return
        try:
            key_a, key_b = attack.spoof_key_during_handshake(s.victim_ch, s.target_ch)  # 4g
        except NotImplementedError as e:
            self._report_once(str(e)); return
        self._keys["target->victim"] = key_a
        self._keys["victim->target"] = key_b
        # self.log("key spoof ran — now holding one key per side")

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

        target = self.target
        with self.lock:
            busy = self.session is not None
        if target is None:
            self._drop(ch, "no target chosen in the Attack tab")
            return
        if busy:
            self._drop(ch, "busy"); return

        self.log(f"victim {ch.peer_ip} ('{msg.get('name')}') connected "
                 f"→ forwarding to {target['name']}")
        session = RelaySession(self, ch, msg["audio_port"], target)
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
        with self.lock:
            s = self.session
        if s is not None:
            s.stop()
        self._ensure_speaker(False)
        self.discovery.close()
        self.server.close()
