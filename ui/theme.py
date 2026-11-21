"""
Visual theme for the whole UI: colors, fonts and a few CustomTkinter
defaults. Everything visual lives here so the look stays consistent and is
easy to change in one place.

Palette: a warm, light scheme (ColorHunt FFEAD3-BFE7EA-E89B5B-D46743) --
cream paper, soft mint, a friendly orange and a terracotta red. Dark
espresso-brown text keeps contrast high on the cream surfaces.
"""

import tkinter.font as tkfont

import customtkinter as ctk

# ---- raw palette (the four source colors) ----
CREAM      = "#FFEAD3"
MINT       = "#BFE7EA"
ORANGE     = "#E89B5B"
TERRACOTTA = "#D46743"

# ---- surfaces (light, back-to-front) ----
BG        = "#FBEAD8"   # window background (warm cream paper)
CARD      = "#FFF9F1"   # panel / card background (lifts off the page)
CARD_HI   = "#FFFFFF"   # raised header / strongest surface
FIELD     = "#FFEAD3"   # input + list-row background (the palette cream)
FIELD_HI  = "#F7DCC0"   # hover / selected row (deeper cream)
BORDER    = "#F0D9BE"   # hairline borders
BORDER_HI = "#E3BE97"   # stronger borders / focus ring

# ---- accents ----
ACCENT    = "#E89B5B"   # orange -- primary actions, selection
ACCENT_HI = "#E08A42"
GREEN     = "#2E9AA3"   # teal (from the mint) -- secure / connected / active
GREEN_HI  = "#277F87"
RED       = "#D46743"   # terracotta -- danger / hang up / attack
RED_HI    = "#C0532F"
AMBER     = "#E0872E"   # deeper orange -- pending / warning
AMBER_HI  = "#CB7723"
CYAN      = "#2E9AA3"   # info / voice (teal)
MINT_SOFT = "#BFE7EA"   # soft info surface / selected-info background

# ---- text (warm browns for strong contrast on cream) ----
HEAD   = "#2E2015"   # headings (darkest espresso)
TEXT   = "#4A3728"   # body text
MUTED  = "#7A6150"   # secondary text
FAINT  = "#A98F79"   # tertiary / placeholders

# status colors by phase name (shared by pills across tabs)
STATUS_COLORS = {
    "idle":       "#9C8369",
    "pending":    AMBER,
    "connecting": AMBER,
    "active":     GREEN,
    "error":      RED,
    "attack":     RED,
}

# Resolved at runtime by init(): the best font family actually installed.
FAMILY = "Helvetica Neue"
MONO = "Menlo"

_FAMILY_PREFS = ["Inter", "SF Pro Text", "Helvetica Neue", "Segoe UI", "Arial"]
_MONO_PREFS = ["JetBrains Mono", "SF Mono", "Menlo", "Consolas", "Courier New"]


def init(root):
    """Pick installed fonts and set global CustomTkinter appearance. Call once
    after the root window exists."""
    global FAMILY, MONO
    available = set(tkfont.families(root))
    FAMILY = next((f for f in _FAMILY_PREFS if f in available), FAMILY)
    MONO = next((f for f in _MONO_PREFS if f in available), MONO)
    ctk.set_appearance_mode("light")
    ctk.set_default_color_theme("blue")


def font(size=13, weight="normal"):
    return ctk.CTkFont(family=FAMILY, size=size, weight=weight)


def mono(size=12, weight="normal"):
    return ctk.CTkFont(family=MONO, size=size, weight=weight)
