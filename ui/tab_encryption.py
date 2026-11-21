"""
Tab 3 -- Encryption (Objective 3). Holds the shared passphrase used to derive
the session key, previews your generate_key(), and shows whether a key is
currently installed. The actual cipher lives in core/objectives/crypto.py.
"""

import hashlib

import customtkinter as ctk

from core.objectives import crypto
from ui import components as c
from ui import theme as t


class EncryptionTab(ctk.CTkFrame):
    def __init__(self, master, session):
        super().__init__(master, fg_color="transparent")
        self.s = session
        self._build()

    def _build(self):
        self.columnconfigure(0, weight=1)

        # ---- shared key card ----
        key = c.Card(self)
        key.grid(row=0, column=0, sticky="ew", pady=(12, 10))
        key.columnconfigure(0, weight=1)
        c.caption(key, "SHARED KEY", 11, t.FAINT).grid(row=0, column=0, sticky="w",
                                                       padx=14, pady=(12, 2))
        ctk.CTkLabel(key, text="Both devices must enter the SAME passphrase (for the "
                              "simple pre-shared scheme). It is fed to generate_key().",
                     font=t.font(12), text_color=t.MUTED, anchor="w", justify="left",
                     wraplength=520).grid(row=1, column=0, sticky="w", padx=14, pady=(0, 8))
        self.key_var = ctk.StringVar(value="")
        self.key_var.trace_add("write", lambda *_: self.s.set_passphrase(self.key_var.get()))
        c.KeyField(key, self.key_var, placeholder="Shared passphrase").grid(
            row=2, column=0, sticky="ew", padx=14, pady=(0, 10))
        c.primary_button(key, "Preview generate_key()", self._preview).grid(
            row=3, column=0, sticky="w", padx=14, pady=(0, 6))
        self.preview = ctk.CTkLabel(key, text="", font=t.mono(11), text_color=t.MUTED,
                                    anchor="w", justify="left", wraplength=520)
        self.preview.grid(row=4, column=0, sticky="w", padx=14, pady=(0, 12))

        # ---- key status ----
        status = c.Card(self)
        status.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        status.columnconfigure(0, weight=1)
        c.caption(status, "SESSION KEY", 11, t.FAINT).grid(row=0, column=0, sticky="w",
                                                          padx=14, pady=(12, 2))
        self.key_status = ctk.CTkLabel(status, text="No session key installed.",
                                       font=t.font(13, "bold"), text_color=t.MUTED, anchor="w")
        self.key_status.grid(row=1, column=0, sticky="w", padx=14, pady=(0, 12))

        # ---- objective steps ----
        steps = c.Card(self)
        steps.grid(row=2, column=0, sticky="ew")
        c.caption(steps, "OBJECTIVE 3 · ENCRYPT & DECRYPT", 11, t.FAINT).pack(
            anchor="w", padx=14, pady=(12, 6))
        for code, title in (
            ("3a", "Generate an encryption key"),
            ("3b", "Send / exchange the key after the handshake"),
            ("3c", "Encryption algorithm"),
            ("3d", "Decryption on the receiver"),
        ):
            c.StepBadge(steps, code, title, "todo").pack(anchor="w", padx=14, pady=1)
        ctk.CTkLabel(steps, text="Flow:  handshake (1d) → exchange_key (3b) → "
                                "set_session_key → every packet uses encrypt()/decrypt().",
                     font=t.font(11), text_color=t.FAINT, wraplength=520, justify="left",
                     anchor="w").pack(anchor="w", padx=14, pady=(6, 12))

    def _preview(self):
        phrase = self.key_var.get() or None
        try:
            k = crypto.generate_key(phrase)
        except NotImplementedError:
            self.preview.configure(
                text="generate_key() is not implemented yet (Objective 3a).",
                text_color=t.AMBER)
            return
        fp = hashlib.sha256(k).hexdigest()[:16]
        self.preview.configure(
            text=f"key: {len(k)} bytes   fingerprint: {fp}", text_color=t.GREEN)

    def refresh(self):
        if crypto.has_session_key():
            fp = hashlib.sha256(crypto.get_session_key()).hexdigest()[:16]
            self.key_status.configure(text=f"\U0001F512  Key installed · fingerprint {fp}",
                                      text_color=t.GREEN)
        else:
            self.key_status.configure(text="No session key installed.", text_color=t.MUTED)
