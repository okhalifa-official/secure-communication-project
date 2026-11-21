"""
The main application window: a single window with four tabs, one per project
objective:

    Connect     Objective 1  -- find devices and open a call
    Voice       Objective 2  -- the live audio stream + packet view
    Encryption  Objective 3  -- the key and the cipher
    Attack      Objective 4  -- the man-in-the-middle tool

The Connect / Voice / Encryption tabs share one CallSession (this device as a
caller/callee). The Attack tab drives its own AttackSession (this device acting
as the man in the middle). A single poll loop drains both controllers' event
queues and refreshes the tabs, so all UI updates happen on the Tk thread.
"""

import customtkinter as ctk

from core.attack_session import AttackSession
from core.session import CallSession
from ui import components as c
from ui import theme as t
from ui.tab_attack import AttackTab
from ui.tab_connect import ConnectTab
from ui.tab_encryption import EncryptionTab
from ui.tab_voice import VoiceTab


class AppWindow(ctk.CTk):
    def __init__(self, name=None):
        super().__init__()
        t.init(self)
        self.configure(fg_color=t.BG)
        self.title("SecureComm — Secure Communication Project")
        self.minsize(560, 720)
        self.geometry("600x820")

        self.session = CallSession(name)
        self.attack = AttackSession()

        self._build_header()
        self._build_tabs()

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._poll()

    # --------------------------------------------------------------- header
    def _build_header(self):
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", padx=20, pady=(18, 6))
        left = ctk.CTkFrame(bar, fg_color="transparent")
        left.pack(side="left", anchor="w")
        ctk.CTkLabel(left, text="SecureComm", font=t.font(22, "bold"),
                     text_color=t.HEAD).pack(anchor="w")
        ctk.CTkLabel(left, text="Encrypted voice over the local network · "
                               "security course project",
                     font=t.font(12), text_color=t.MUTED).pack(anchor="w")
        self.pill = c.StatusPill(bar, "Idle", "idle")
        self.pill.pack(side="right", anchor="e")

    # ----------------------------------------------------------------- tabs
    def _build_tabs(self):
        self.tabs = ctk.CTkTabview(
            self, fg_color=t.CARD, segmented_button_fg_color=t.FIELD,
            segmented_button_selected_color=t.ACCENT,
            segmented_button_selected_hover_color=t.ACCENT_HI,
            segmented_button_unselected_color=t.FIELD,
            segmented_button_unselected_hover_color=t.FIELD_HI,
            text_color=t.HEAD, border_color=t.BORDER, border_width=1,
            corner_radius=14)
        self.tabs.pack(fill="both", expand=True, padx=20, pady=(6, 18))
        for name in ("1 · Connect", "2 · Voice", "3 · Encryption", "4 · Attack"):
            self.tabs.add(name)

        self.connect_tab = ConnectTab(self.tabs.tab("1 · Connect"), self.session)
        self.voice_tab = VoiceTab(self.tabs.tab("2 · Voice"), self.session)
        self.crypto_tab = EncryptionTab(self.tabs.tab("3 · Encryption"), self.session)
        self.attack_tab = AttackTab(self.tabs.tab("4 · Attack"), self.attack)
        for widget in (self.connect_tab, self.voice_tab, self.crypto_tab, self.attack_tab):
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
            elif kind == "key_found":
                self.attack_tab.on_key_found(args[0])

        text, phase = self.session.pill()
        self.pill.set(text, phase)
        self.connect_tab.refresh()
        self.voice_tab.refresh()
        self.crypto_tab.refresh()
        self.attack_tab.refresh()

    def _on_close(self):
        try:
            self.session.close()
            self.attack.close()
        finally:
            self.destroy()
