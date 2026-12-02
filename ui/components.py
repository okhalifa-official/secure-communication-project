"""
Reusable CustomTkinter widgets shared by the tabs: cards, labels, status
pills, a device picker, a key field, a log panel, and the live-log sidebar.

Keeping them here means every tab looks the same and no tab re-implements a
scrollable list or a styled button.
"""

import customtkinter as ctk

from ui import theme as t


# --------------------------------------------------------------------------
# containers & text
# --------------------------------------------------------------------------

class Card(ctk.CTkFrame):
    """A rounded panel with a hairline border -- the basic grouping block."""

    def __init__(self, master, **kw):
        kw.setdefault("fg_color", t.CARD)
        kw.setdefault("border_color", t.BORDER)
        kw.setdefault("border_width", 1)
        kw.setdefault("corner_radius", 14)
        super().__init__(master, **kw)


def heading(master, text, size=15):
    return ctk.CTkLabel(master, text=text, font=t.font(size, "bold"),
                        text_color=t.HEAD, anchor="w")


def caption(master, text, size=12, color=None):
    return ctk.CTkLabel(master, text=text, font=t.font(size), anchor="w",
                        text_color=color or t.MUTED, justify="left")


def field_label(master, text):
    return ctk.CTkLabel(master, text=text, font=t.font(12, "bold"),
                        text_color=t.MUTED, anchor="w")


# --------------------------------------------------------------------------
# buttons
# --------------------------------------------------------------------------

def _button(master, text, command, fg, hover, text_color="#FFFFFF", **kw):
    kw.setdefault("height", 38)
    kw.setdefault("corner_radius", 10)
    kw.setdefault("font", t.font(13, "bold"))
    return ctk.CTkButton(master, text=text, command=command, fg_color=fg,
                         hover_color=hover, text_color=text_color, **kw)


def primary_button(master, text, command, **kw):
    # orange is light, so use dark espresso text for contrast
    kw.setdefault("text_color", t.HEAD)
    return _button(master, text, command, t.ACCENT, t.ACCENT_HI, **kw)


def success_button(master, text, command, **kw):
    return _button(master, text, command, t.GREEN, t.GREEN_HI, **kw)


def danger_button(master, text, command, **kw):
    return _button(master, text, command, t.RED, t.RED_HI, **kw)


def ghost_button(master, text, command, **kw):
    kw.setdefault("text_color", t.TEXT)
    kw.setdefault("border_width", 1)
    kw.setdefault("border_color", t.BORDER_HI)
    return _button(master, text, command, t.FIELD, t.FIELD_HI, **kw)


# --------------------------------------------------------------------------
# status pill (idle / pending / active / error ...)
# --------------------------------------------------------------------------

class StatusPill(ctk.CTkFrame):
    """A small rounded label with a colored dot: the phase of a tab."""

    def __init__(self, master, text="Idle", phase="idle"):
        super().__init__(master, fg_color=t.FIELD, corner_radius=20,
                         border_width=1, border_color=t.BORDER)
        self._dot = ctk.CTkLabel(self, text="●", font=t.font(12),
                                 text_color=t.STATUS_COLORS["idle"], width=10)
        self._dot.pack(side="left", padx=(12, 6), pady=5)
        self._label = ctk.CTkLabel(self, text=text, font=t.font(12, "bold"),
                                   text_color=t.MUTED)
        self._label.pack(side="left", padx=(0, 14))

    def set(self, text, phase="idle"):
        color = t.STATUS_COLORS.get(phase, t.FAINT)
        self._dot.configure(text_color=color)
        self._label.configure(text=text, text_color=color if phase != "idle" else t.MUTED)


# --------------------------------------------------------------------------
# key field (entry + show/hide)
# --------------------------------------------------------------------------

class KeyField(ctk.CTkFrame):
    def __init__(self, master, textvariable, placeholder="Shared key"):
        super().__init__(master, fg_color="transparent")
        self.columnconfigure(0, weight=1)
        self._var = textvariable
        self._hidden = True
        self._entry = ctk.CTkEntry(self, textvariable=textvariable, show="•",
                                   placeholder_text=placeholder, font=t.font(13),
                                   height=36, fg_color=t.FIELD, border_color=t.BORDER,
                                   text_color=t.TEXT)
        self._entry.grid(row=0, column=0, sticky="ew")
        self._toggle = ghost_button(self, "Show", self._flip, width=64, height=36)
        self._toggle.grid(row=0, column=1, padx=(8, 0))

    def _flip(self):
        self._hidden = not self._hidden
        self._entry.configure(show="•" if self._hidden else "")
        self._toggle.configure(text="Show" if self._hidden else "Hide")


# --------------------------------------------------------------------------
# device picker (scrollable, selectable rows)
# --------------------------------------------------------------------------

class DeviceList(ctk.CTkScrollableFrame):
    """A scrollable list of {id,name,ip} rows; one can be selected.

    on_select(peer_id) is called on single click; on_activate(peer_id) on
    double click (used as a shortcut for "connect").
    """

    def __init__(self, master, on_select=None, on_activate=None,
                 accent=t.ACCENT, empty_text="No devices yet.", height=220):
        super().__init__(master, fg_color=t.CARD, corner_radius=10, height=height)
        self._on_select = on_select
        self._on_activate = on_activate
        self._accent = accent
        self._empty_text = empty_text
        self._rows = {}
        self._selected = None
        self._empty = ctk.CTkLabel(self, text=empty_text, font=t.font(12),
                                   text_color=t.FAINT, justify="center")
        self._empty.pack(pady=28)

    @property
    def selected(self):
        return self._selected

    def set_selected(self, peer_id):
        self._selected = peer_id
        self._restyle()

    def update_peers(self, peers):
        """peers: list of dicts with id, name, ip. Rebuilds rows if changed."""
        signature = [(p["id"], p["name"], p["ip"]) for p in peers]
        if signature == getattr(self, "_sig", None):
            return
        self._sig = signature
        if self._selected not in {p["id"] for p in peers}:
            self._selected = None

        for child in list(self.winfo_children()):
            child.destroy()
        self._rows = {}
        if not peers:
            self._empty = ctk.CTkLabel(self, text=self._empty_text, font=t.font(12),
                                       text_color=t.FAINT, justify="center")
            self._empty.pack(pady=28)
            return
        for p in peers:
            self._make_row(p)
        self._restyle()

    def _make_row(self, p):
        row = ctk.CTkFrame(self, fg_color=t.FIELD, corner_radius=10)
        row.pack(fill="x", padx=4, pady=4)
        bar = ctk.CTkFrame(row, fg_color=t.FIELD, width=4, corner_radius=4)
        bar.pack(side="left", fill="y", padx=(6, 0), pady=6)
        inner = ctk.CTkFrame(row, fg_color="transparent")
        inner.pack(side="left", fill="x", expand=True, padx=12, pady=8)
        name = ctk.CTkLabel(inner, text=p["name"], font=t.font(14, "bold"),
                            text_color=t.HEAD, anchor="w")
        name.pack(anchor="w")
        ip = ctk.CTkLabel(inner, text=p["ip"], font=t.mono(11), text_color=t.MUTED,
                          anchor="w")
        ip.pack(anchor="w")

        def click(_=None, pid=p["id"]):
            self.set_selected(pid)
            if self._on_select:
                self._on_select(pid)

        def activate(_=None, pid=p["id"]):
            self.set_selected(pid)
            if self._on_activate:
                self._on_activate(pid)

        for wdg in (row, bar, inner, name, ip):
            wdg.bind("<Button-1>", click)
            wdg.bind("<Double-Button-1>", activate)
            wdg.configure(cursor="hand2")
        self._rows[p["id"]] = (row, bar)

    def _restyle(self):
        for pid, (row, bar) in self._rows.items():
            on = pid == self._selected
            row.configure(fg_color=t.FIELD_HI if on else t.FIELD)
            bar.configure(fg_color=self._accent if on else (t.FIELD_HI if on else t.FIELD))


# --------------------------------------------------------------------------
# log panel
# --------------------------------------------------------------------------

class LogPanel(ctk.CTkTextbox):
    """A read-only, scrolling log. Call append(line) from the UI thread."""

    def __init__(self, master, height=130):
        super().__init__(master, height=height, fg_color=t.BG, text_color=t.MUTED,
                         font=t.mono(11), corner_radius=10, border_width=1,
                         border_color=t.BORDER, wrap="word")
        self.configure(state="disabled")

    def append(self, line):
        self.configure(state="normal")
        self.insert("end", line + "\n")
        self.see("end")
        self.configure(state="disabled")

    def clear(self):
        self.configure(state="normal")
        self.delete("1.0", "end")
        self.configure(state="disabled")


# --------------------------------------------------------------------------
# live-log sidebar (global activity trace, colored by category)
# --------------------------------------------------------------------------

# category -> line color (keys match core.trace categories)
_LOG_COLORS = {
    "SYSTEM": t.FAINT,
    "NET": t.CYAN,
    "KEX": t.ACCENT,
    "KEY": t.GREEN,
    "CIPHER": t.AMBER,
    "VOICE": t.MUTED,
    "ATTACK": t.RED,
}


class LogSidebar(ctk.CTkFrame):
    """A tall, scrolling activity log shown beside the tabs. Each line is
    timestamp + category + message, colored by category. append() is called
    from the UI thread as the trace queue is drained."""

    def __init__(self, master, width=330):
        super().__init__(master, fg_color=t.CARD, border_color=t.BORDER,
                         border_width=1, corner_radius=14, width=width)
        self.grid_propagate(False)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        head = ctk.CTkFrame(self, fg_color="transparent")
        head.grid(row=0, column=0, sticky="ew", padx=12, pady=(12, 6))
        head.columnconfigure(0, weight=1)
        ctk.CTkLabel(head, text="LIVE LOG", font=t.font(12, "bold"),
                     text_color=t.HEAD, anchor="w").grid(row=0, column=0, sticky="w")
        ghost_button(head, "Clear", self.clear, width=58, height=26).grid(row=0, column=1)

        self.box = ctk.CTkTextbox(self, fg_color=t.BG, text_color=t.MUTED,
                                  font=t.mono(10), corner_radius=10, border_width=1,
                                  border_color=t.BORDER, wrap="word")
        self.box.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 12))
        for cat, color in _LOG_COLORS.items():
            try:
                self.box.tag_config(cat, foreground=color)
            except Exception:
                pass
        self.box.configure(state="disabled")

        self._empty = True

    def append(self, ts, category, message):
        self.box.configure(state="normal")
        if self._empty:
            self._empty = False
        line = f"{ts}  {category:<6} {message}\n"
        try:
            self.box.insert("end", line, category)
        except Exception:
            self.box.insert("end", line)
        self.box.see("end")
        self.box.configure(state="disabled")

    def clear(self):
        self.box.configure(state="normal")
        self.box.delete("1.0", "end")
        self.box.configure(state="disabled")
        self._empty = True
