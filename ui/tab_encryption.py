"""
Encryption tab. A read-only view of the crypto in use: the selected cipher,
a preview of the key your passphrase derives, and whether a live session key is
installed. The cipher and key are CHOSEN on the Connect tab (before a call);
this tab just shows what they resolve to. The ciphers live in
core/objectives/crypto.py.
"""

import hashlib

import customtkinter as ctk

from core.objectives import crypto
from core.session import IDLE
from ui import components as c
from ui import theme as t


class EncryptionTab(ctk.CTkFrame):
    def __init__(self, master, session, key_var):
        super().__init__(master, fg_color="transparent")
        self.s = session
        self.key_var = key_var
        self._build()

    def _build(self):
        self.columnconfigure(0, weight=1)

        # ---- selected cipher ----
        algo = c.Card(self)
        algo.grid(row=0, column=0, sticky="ew", pady=(12, 10))
        algo.columnconfigure(0, weight=1)
        c.caption(algo, "SELECTED CIPHER", 11, t.FAINT).grid(row=0, column=0, sticky="w",
                                                            padx=14, pady=(12, 2))
        self.algo_label = ctk.CTkLabel(algo, text="AES", font=t.font(16, "bold"),
                                       text_color=t.HEAD, anchor="w")
        self.algo_label.grid(row=1, column=0, sticky="w", padx=14, pady=(0, 2))
        ctk.CTkLabel(algo, text="Chosen on the Connect tab. The caller's choice is sent to "
                               "the other device during the RSA key exchange, so both "
                               "devices use the same cipher. Locked during a call.",
                     font=t.font(11), text_color=t.FAINT, wraplength=430, justify="left",
                     anchor="w").grid(row=2, column=0, sticky="w", padx=14, pady=(0, 12))

        # ---- key preview ----
        key = c.Card(self)
        key.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        key.columnconfigure(0, weight=1)
        c.caption(key, "KEY PREVIEW", 11, t.FAINT).grid(row=0, column=0, sticky="w",
                                                       padx=14, pady=(12, 2))
        self.preview = ctk.CTkLabel(key, text="", font=t.mono(11), text_color=t.MUTED,
                                    anchor="w", justify="left", wraplength=430)
        self.preview.grid(row=1, column=0, sticky="w", padx=14, pady=(0, 12))

        # ---- session key status ----
        status = c.Card(self)
        status.grid(row=2, column=0, sticky="ew")
        status.columnconfigure(0, weight=1)
        c.caption(status, "SESSION KEY", 11, t.FAINT).grid(row=0, column=0, sticky="w",
                                                          padx=14, pady=(12, 2))
        self.key_status = ctk.CTkLabel(status, text="No session key installed yet.",
                                       font=t.font(13, "bold"), text_color=t.MUTED, anchor="w")
        self.key_status.grid(row=1, column=0, sticky="w", padx=14, pady=(0, 2))
        ctk.CTkLabel(status, text="Installed automatically once a call's key exchange "
                               "finishes; cleared when the call ends. Watch the LIVE LOG "
                               "to see the exchange step by step.",
                     font=t.font(11), text_color=t.FAINT, wraplength=430, justify="left",
                     anchor="w").grid(row=2, column=0, sticky="w", padx=14, pady=(0, 12))

    def _preview_text(self):
        idle = self.s.state == IDLE
        algo = self.s.algorithm if idle else crypto.get_algorithm()
        phrase = self.key_var.get() or None
        if phrase is None:
            length = crypto.ALGO_KEYLEN[algo]
            return (f"strong random {algo} key · {length} bytes · new each call",
                    t.GREEN)
        try:
            k = crypto.generate_key(phrase, algo)
        except NotImplementedError:
            return ("generate_key() not implemented yet.", t.AMBER)
        fp = hashlib.sha256(k).hexdigest()[:16]
        return (f"weak {algo} key · {len(k)} bytes · {k.hex()}\nfingerprint {fp}", t.AMBER)

    def refresh(self):
        idle = self.s.state == IDLE
        shown = self.s.algorithm if idle else crypto.get_algorithm()
        self.algo_label.configure(text=shown)
        text, color = self._preview_text()
        self.preview.configure(text=text, text_color=color)
        if crypto.has_session_key():
            fp = hashlib.sha256(crypto.get_session_key()).hexdigest()[:16]
            self.key_status.configure(text=f"\U0001F512  Key installed · fingerprint {fp}",
                                      text_color=t.GREEN)
        else:
            self.key_status.configure(text="No session key installed yet.", text_color=t.MUTED)
