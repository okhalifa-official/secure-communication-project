"""
The main application window: a header, four tabs, and a live activity log
pinned to the right so you can watch exactly what the app does.

    Connect     name/visibility, the cipher + key to use, who's on the network
    Voice       the live audio stream + packet geometry
    Encryption  the session key status + key preview
    Attack      the man-in-the-middle tool

The Connect / Voice / Encryption tabs share one CallSession (this device as a
caller/callee). The Attack tab drives its own AttackSession (this device acting
as the man in the middle). A single poll loop drains both controllers' event
queues and the core.trace bus, refreshes the tabs, and streams every step into
the LIVE LOG sidebar, so all UI updates happen on the Tk thread.
"""

import queue

import customtkinter as ctk

from core import trace
from core.attack_session import AttackSession
from core.session import CallSession
from ui import components as c
from ui import theme as t
from ui.login import LoginGate
from ui.tab_attack import AttackTab
from ui.tab_connect import ConnectTab
from ui.tab_encryption import EncryptionTab
from ui.tab_voice import VoiceTab
from ui.tab_wifi import WifiTab


class AppWindow(ctk.CTk):
    def __init__(self, name=None):
        super().__init__()
        t.init(self)
        self.configure(fg_color=t.BG)
        self.title("SecureComm — Secure Communication Project")
        self.minsize(1000, 760)
        self.geometry("1060x900")

        self._name = name
        self.session = None
        self.attack = None
        self._polling = False

        self.protocol("WM_DELETE_WINDOW", self._on_close)

        # Gate the whole app behind the network login. The main UI is only
        # built once the user joins (by password, or by brute force = MITM).
        self._gate = LoginGate(self, on_success=self._enter_app)
        self._gate.pack(fill="both", expand=True)

    # ----------------------------------------------------- post-login startup
    def _enter_app(self, via_bruteforce):
        self._gate.destroy()
        self._gate = None

        self.session = CallSession(self._name)
        self.attack = AttackSession()
        # Being past the login means we are ON the network, so the attacker is
        # already joined and may relay immediately (no second gate in-app).
        self.attack.joined = True

        # One shared passphrase variable so the cipher+key set on the Connect
        # tab and the preview on the Encryption tab always agree.
        self.key_var = ctk.StringVar(value="")
        self.key_var.trace_add(
            "write", lambda *_: self.session.set_passphrase(self.key_var.get()))

        self._build_header()
        self._build_body()

        how = "brute-forced the network password" if via_bruteforce else "network password accepted"
        trace.emit(trace.SYSTEM, f"connected · {how}")
        trace.emit(trace.SYSTEM, f"SecureComm ready · this device: "
                                 f"{self.session.name} @ {self.session.local_ip()}")

        self._polling = True
        self._poll()

    # --------------------------------------------------------------- header
    def _build_header(self):
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", padx=20, pady=(18, 6))
        left = ctk.CTkFrame(bar, fg_color="transparent")
        left.pack(side="left", anchor="w")
        ctk.CTkLabel(left, text="SecureComm", font=t.font(22, "bold"),
                     text_color=t.HEAD).pack(anchor="w")
        ctk.CTkLabel(left, text="Encrypted live voice over the local network",
                     font=t.font(12), text_color=t.MUTED).pack(anchor="w")
        self.pill = c.StatusPill(bar, "Idle", "idle")
        self.pill.pack(side="right", anchor="e")

    # ----------------------------------------------------------------- body
    def _build_body(self):
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=20, pady=(6, 18))
        body.columnconfigure(0, weight=1)   # tabs grow
        body.columnconfigure(1, weight=0)   # log sidebar fixed width
        body.rowconfigure(0, weight=1)
        self._build_tabs(body)
        self.logbar = c.LogSidebar(body, width=320)
        self.logbar.grid(row=0, column=1, sticky="ns", padx=(14, 0))

    def _build_tabs(self, parent):
        self.tabs = ctk.CTkTabview(
            parent, fg_color=t.CARD, segmented_button_fg_color=t.FIELD,
            segmented_button_selected_color=t.ACCENT,
            segmented_button_selected_hover_color=t.ACCENT_HI,
            segmented_button_unselected_color=t.FIELD,
            segmented_button_unselected_hover_color=t.FIELD_HI,
            text_color=t.HEAD, border_color=t.BORDER, border_width=1,
            corner_radius=14)
        self.tabs.grid(row=0, column=0, sticky="nsew")
        for name in ("Connect", "Voice", "Encryption", "Attack", "Wi-Fi"):
            self.tabs.add(name)

        self.connect_tab = ConnectTab(self.tabs.tab("Connect"), self.session, self.key_var)
        self.voice_tab = VoiceTab(self.tabs.tab("Voice"), self.session)
        self.crypto_tab = EncryptionTab(self.tabs.tab("Encryption"), self.session, self.key_var)
        self.attack_tab = AttackTab(self.tabs.tab("Attack"), self.attack)
        self.wifi_tab = WifiTab(self.tabs.tab("Wi-Fi"))
        for widget in (self.connect_tab, self.voice_tab, self.crypto_tab,
                       self.attack_tab, self.wifi_tab):
            widget.pack(fill="both", expand=True)

    # ----------------------------------------------------------------- loop
    def _poll(self):
        self.after(120, self._poll)
        # drain the call-session events
        while True:
            try:
                kind, *args = self.session.events.get_nowait()
            except Exception:
                break
            if kind == "status":
                self.connect_tab.on_status(args[0])
            elif kind == "incoming":
                self.connect_tab.on_incoming(args[0])
            elif kind == "request_closed":
                self.connect_tab.on_request_closed()
        # drain the attack-session events
        while True:
            try:
                kind, *args = self.attack.events.get_nowait()
            except Exception:
                break
            if kind == "log":
                self.attack_tab.on_log(args[0])
                self.logbar.append(_now(), trace.ATTACK, args[0])
            elif kind == "key_found":
                self.attack_tab.on_key_found(args[0])
        # drain the global trace bus into the sidebar
        while True:
            try:
                ts, category, message = trace.EVENTS.get_nowait()
            except queue.Empty:
                break
            except Exception:
                break
            self.logbar.append(ts, category, message)

        text, phase = self.session.pill()
        self.pill.set(text, phase)
        self.connect_tab.refresh()
        self.voice_tab.refresh()
        self.crypto_tab.refresh()
        self.attack_tab.refresh()

    def _on_close(self):
        try:
            if self.session is not None:
                self.session.close()
            if self.attack is not None:
                self.attack.close()
        finally:
            self.destroy()


def _now():
    import time
    return time.strftime("%H:%M:%S")
