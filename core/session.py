"""
Call session controller (no UI).

This is the glue that drives one device: discovery, the control server, the
call state machine and the worker threads. It ORCHESTRATES the objective
functions you write -- it never does the science itself:

    connect  ->  (control request/accept)  ->  connection.perform_handshake  (1d)
             ->  crypto.generate_key / exchange_key / set_session_key        (3a/3b)
             ->  voice.start_voice_link(encrypt=crypto.encrypt, ...)         (2 + 3c/3d)

Any stub that still raises NotImplementedError is caught here and turned into a
friendly status message naming the objective to implement, so the app always
runs. The UI (ui/*) reads state through the accessors and the event queue.
"""

import queue
import select
import socket
import threading
import traceback
import uuid

from core import trace
from core.net.transport import Channel
from core.objectives import connection, crypto, voice

# ---- call states ----
IDLE = "idle"
OUTGOING = "outgoing"      # we sent a request, waiting for an answer
INCOMING = "incoming"      # someone sent us a request, waiting for the user
CONNECTING = "connecting"  # accepted: handshake + key exchange running
IN_CALL = "in_call"

# map a call state to a UI pill (text, phase-color-name)
PILL = {
    IDLE:       ("Idle", "idle"),
    OUTGOING:   ("Calling…", "pending"),
    INCOMING:   ("Incoming", "pending"),
    CONNECTING: ("Connecting…", "connecting"),
    IN_CALL:    ("In call", "active"),
}

CONNECT_TIMEOUT = 5     # seconds to reach the other device
REQUEST_TIMEOUT = 60    # seconds the other person has to accept
SETUP_TIMEOUT = 15      # seconds for handshake + key exchange


class CallSession:
    def __init__(self, name):
        self.instance_id = uuid.uuid4().hex
        self.events = queue.Queue()      # worker threads -> UI
        self.lock = threading.Lock()

        self.state = IDLE
        self.channel = None              # control connection of the current call
        self.link = None                 # audio link of the current call

        self.name = name or connection.suggest_device_name()
        self.ready = False
        self.muted = False
        self.passphrase = ""             # from the Encryption tab (may be empty)
        self.algorithm = "AES"           # voice cipher chosen on the Encryption tab

        # Voice changer (SeedVC) -- optional. When armed, the outgoing mic is
        # replaced by the AI-converted (cloned) voice. See core.objectives.voice_clone.
        self.cloner = None
        self.clone_active = False
        self.clone_reference = None

        self._incoming = None            # (channel, info) awaiting the user

        self.server, self.control_port = connection.open_listening_port()
        self.discovery = connection.start_discovery(self.instance_id)
        threading.Thread(target=self._accept_loop, daemon=True).start()

    # ------------------------------------------------------------------ info
    def local_ip(self):
        return connection.get_local_ip()

    def peers(self):
        return [p for p in connection.list_peers(self.discovery)
                if p["id"] != self.instance_id]

    def pill(self):
        return PILL[self.state]

    def emit(self, kind, *args):
        self.events.put((kind, *args))

    # --------------------------------------------------------------- settings
    def set_name(self, name):
        self.name = name.strip() or connection.suggest_device_name()
        if self.ready:
            self.discovery.advertise(self.name, self.control_port)

    def set_passphrase(self, text):
        self.passphrase = text

    def set_algorithm(self, name):
        crypto.set_algorithm(name)       # validates; raises ValueError if unknown
        self.algorithm = name

    def set_ready(self, on):
        self.ready = on
        if on:
            self.discovery.advertise(self.name, self.control_port)
        else:
            self.discovery.stop_advertising()

    def set_muted(self, on):
        self.muted = on
        with self.lock:
            if self.link is not None:
                self.link.muted = on

    # ------------------------------------------------------ voice changer (SeedVC)
    def voice_clone_available(self):
        """(ok, reason) -- whether the SeedVC AI stack is installed on this machine."""
        from core.objectives.voice_clone import VoiceCloneEngine
        return VoiceCloneEngine.available()

    def start_voice_clone(self, reference_wav, steps=6):
        """Arm the voice changer: your mic comes out in the voice sampled from
        `reference_wav`. Takes effect on the live call immediately, or on the next
        call if you aren't in one yet. Returns True if the converter started."""
        from core.objectives.voice_clone import VoiceCloneEngine
        if self.cloner is None:
            self.cloner = VoiceCloneEngine()
        ok = self.cloner.start(reference_wav, steps=steps)
        self.clone_active = ok
        self.clone_reference = reference_wav if ok else None
        if ok:
            with self.lock:
                if self.link is not None:
                    self.link.mic_source = self.cloner.next_frame
        return ok

    def stop_voice_clone(self):
        """Disarm the voice changer and return to the real microphone."""
        self.clone_active = False
        self.clone_reference = None
        with self.lock:
            if self.link is not None:
                self.link.mic_source = None
        if self.cloner is not None:
            self.cloner.stop()

    # ------------------------------------------------------------ outgoing
    def connect(self, peer):
        with self.lock:
            if peer is None or self.state != IDLE:
                return
            self.state = OUTGOING
        trace.emit(trace.NET, f"calling {peer['name']} @ {peer['ip']}:{peer['port']} "
                              f"(my cipher: {self.algorithm}, "
                              f"key: {'passphrase' if self.passphrase else 'random/strong'})")
        self.emit("status", f"Sending request to {peer['name']}…")
        threading.Thread(target=self._call, args=(peer,), daemon=True).start()

    def _call(self, peer):
        ch = None
        audio_sock = voice.open_voice_socket()
        local_audio_port = audio_sock.getsockname()[1]
        try:
            ch = connection.connect_to_ip(peer["ip"], peer["port"], CONNECT_TIMEOUT)
            with self.lock:
                if self.state != OUTGOING:       # cancelled while connecting
                    raise ConnectionAbortedError
                self.channel = ch
            ch.send_json({"type": "request", "name": self.name,
                          "audio_port": local_audio_port})
            self.emit("status", f"Waiting for {peer['name']} to accept…")
            ch.sock.settimeout(REQUEST_TIMEOUT)
            reply = ch.recv_json()
        except (OSError, ValueError) as e:
            audio_sock.close()
            if ch is not None:
                ch.close()
            msg = (f"{peer['name']} did not answer." if isinstance(e, socket.timeout)
                   else f"Could not connect to {peer['name']}: {e}")
            self._finish(ch, msg, outgoing=True)
            return

        if reply.get("type") == "accept" and isinstance(reply.get("audio_port"), int):
            self._run_call(ch, peer["name"], audio_sock, reply["audio_port"],
                           is_initiator=True)
        else:
            audio_sock.close()
            ch.close()
            self._finish(ch, f"{peer['name']} rejected the request "
                             f"({reply.get('reason', 'declined')}).")

    # ------------------------------------------------------------ incoming
    def _accept_loop(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._handle_incoming, args=(conn,),
                             daemon=True).start()

    def _handle_incoming(self, conn):
        try:
            ch = Channel(conn)
            conn.settimeout(CONNECT_TIMEOUT)
            msg = ch.recv_json()
            if msg.get("type") != "request" or not isinstance(msg.get("audio_port"), int):
                raise ValueError("not a request")
            conn.settimeout(None)
        except (OSError, ValueError):
            conn.close()
            return

        with self.lock:
            available = self.ready and self.state == IDLE
            if available:
                self.state = INCOMING
                self.channel = ch
                self._incoming = (ch, {"name": str(msg.get("name", "Unknown"))[:64],
                                       "ip": ch.peer_ip,
                                       "audio_port": msg["audio_port"]})
        if not available:
            try:
                ch.send_json({"type": "reject",
                              "reason": "busy" if self.ready else "not accepting"})
            except OSError:
                pass
            ch.close()
            return

        self.emit("incoming", self._incoming[1])

        # while the user decides, notice if the caller gives up
        while True:
            with self.lock:
                if self.channel is not ch or self.state != INCOMING:
                    return
            try:
                readable, _, _ = select.select([conn], [], [], 0.3)
                if readable:
                    with self.lock:
                        # if we've accepted, the readable bytes are the handshake,
                        # not a cancellation -- stop watching and let it proceed
                        if self.channel is not ch or self.state != INCOMING:
                            return
                    raise ConnectionError
            except (OSError, ValueError):
                ch.close()
                self.emit("request_closed")
                self._finish(ch, f"{self._incoming[1]['name']} cancelled the request.")
                return

    def accept_incoming(self):
        with self.lock:
            if self.state != INCOMING or self._incoming is None:
                return
            ch, info = self._incoming
            self.state = CONNECTING
        self.emit("request_closed")
        trace.emit(trace.NET, f"accepted call from {info['name']} @ {info['ip']}")
        self.emit("status", f"Connecting to {info['name']}…")
        audio_sock = voice.open_voice_socket()
        try:
            ch.send_json({"type": "accept", "audio_port": audio_sock.getsockname()[1]})
        except OSError as e:
            audio_sock.close()
            ch.close()
            self._finish(ch, f"Could not connect to {info['name']}: {e}")
            return
        threading.Thread(target=self._run_call,
                         args=(ch, info["name"], audio_sock, info["audio_port"], False),
                         daemon=True).start()

    def decline_incoming(self):
        with self.lock:
            if self.state != INCOMING or self._incoming is None:
                return
            ch, info = self._incoming
        self.emit("request_closed")
        try:
            ch.send_json({"type": "reject", "reason": "declined"})
        except OSError:
            pass
        ch.close()
        self._finish(ch, f"Declined request from {info['name']}.")

    # --------------------------------------------------------------- the call
    def _run_call(self, ch, name, audio_sock, peer_audio_port, is_initiator):
        """Worker thread: handshake (1d) + key exchange (3) + audio (2), then
        wait until someone hangs up. Unimplemented stubs are reported, not
        crashed."""
        link = None
        message = f"Call with {name} ended."
        try:
            with self.lock:
                if self.channel is not ch:
                    return
                self.state = CONNECTING
            ch.sock.settimeout(SETUP_TIMEOUT)

            role = "caller" if is_initiator else "responder"
            # --- handshake ---
            self.emit("status", f"Handshaking with {name}…")
            trace.emit(trace.NET, f"handshaking with {name} as {role}…")
            hs = connection.perform_handshake(ch, is_initiator, self.name)
            trace.emit(trace.NET, f"handshake OK · session {hs.session_id or '?'}")

            # --- key generation + exchange (RSA-protected) ---
            self.emit("status", f"Exchanging keys with {name}…")
            crypto.reset_voice_trace()
            if is_initiator:
                # the initiator's choice is propagated to the responder by exchange_key
                crypto.set_algorithm(self.algorithm)
            local_key = crypto.generate_key(self.passphrase or None)
            if is_initiator:
                trace.emit(trace.KEY, "caller: generated "
                           f"{'passphrase-derived (weak)' if self.passphrase else 'random (strong)'}"
                           f" key → {trace.hx(local_key)}")
            session_key = crypto.exchange_key(ch, is_initiator, local_key)
            crypto.set_session_key(session_key)

            ch.sock.settimeout(None)

            # --- Objective 2 (+3c/3d injected): start the voice link ---
            link = voice.start_voice_link(audio_sock, ch.peer_ip, peer_audio_port,
                                          encrypt=crypto.encrypt, decrypt=crypto.decrypt)
            link.muted = self.muted
            with self.lock:
                if self.channel is not ch:
                    link.stop()
                    return
                self.state = IN_CALL
                self.link = link
                # If the voice changer is already armed, route this call's mic
                # through it from the first packet.
                if self.clone_active and self.cloner is not None and self.cloner.is_running():
                    link.mic_source = self.cloner.next_frame
            trace.emit(trace.NET, f"call live with {name} @ {ch.peer_ip} · "
                                  f"voice streaming under {crypto.get_algorithm()}")
            self.emit("status", f"In call with {name} ({ch.peer_ip}). "
                                f"session {hs.session_id or '?'}")

            while ch.recv_json().get("type") != "bye":
                pass
            message = f"{name} hung up."
        except NotImplementedError as e:
            message = f"⚠ {e}"
        except (OSError, ValueError):
            message = f"Call with {name} ended (connection lost)."
        except Exception as e:
            traceback.print_exc()
            message = f"Call with {name} failed: {e}"
        finally:
            if link is not None:
                link.stop()
            else:
                audio_sock.close()
            crypto.clear_session_key()
            ch.close()
            self._finish(ch, message)

    # --------------------------------------------------------------- teardown
    def _finish(self, ch, message, outgoing=False):
        with self.lock:
            if outgoing and ch is None:
                current = self.state == OUTGOING and self.channel is None
            else:
                current = self.channel is ch
            if not current:
                return
            self.state = IDLE
            self.channel = None
            self.link = None
            self._incoming = None
        trace.emit(trace.NET, message)
        self.emit("status", message)

    def hang_up(self):
        with self.lock:
            state, ch = self.state, self.channel
            self.state = IDLE
            self.channel = None
            self.link = None
            self._incoming = None
        if ch is not None:
            try:
                ch.send_json({"type": "bye"})
            except OSError:
                pass
            ch.close()
        if state == OUTGOING:
            self.emit("status", "Request cancelled.")
        elif state in (CONNECTING, IN_CALL):
            self.emit("status", "You hung up.")

    def close(self):
        self.stop_voice_clone()
        self.hang_up()
        self.discovery.close()
        self.server.close()
