#!/usr/bin/env python3
"""Generate docs/user_manual.pdf for SecureComm (ReportLab / platypus).

Run:  ./.venv/bin/python docs/build_manual.py
"""
import os

from reportlab.lib.colors import HexColor, white
from reportlab.lib.enums import TA_LEFT, TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate, PageTemplate, Frame, Paragraph, Spacer, Table,
    TableStyle, PageBreak, KeepTogether, NextPageTemplate,
)

# ---------------------------------------------------------------- palette
CREAM = HexColor("#FFF7EC")
MINT = HexColor("#BFE7EA")
MINT_LIGHT = HexColor("#E6F5F6")
ORANGE = HexColor("#E89B5B")
TERRA = HexColor("#D46743")
TEAL = HexColor("#2E9AA3")
ESPRESSO = HexColor("#2E2015")
BODY = HexColor("#4A3728")
MUTED = HexColor("#7A6150")
ROW_ALT = HexColor("#FFFBF5")
LINE = HexColor("#F0DCC4")
WARN_BG = HexColor("#FBE3D6")

PAGE_W, PAGE_H = A4
MARGIN = 20 * mm
CONTENT_W = PAGE_W - 2 * MARGIN

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "user_manual.pdf")

# ---------------------------------------------------------------- fonts
# Prefer embedded TrueType fonts (reliable bold + check mark glyphs); fall back
# to the built-in PDF base-14 fonts if they are not installed.
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

SANS, SANS_B, SANS_I, MONO = "Helvetica", "Helvetica-Bold", "Helvetica-Oblique", "Courier"
CHECK, CIRCLE = None, None  # inline markup for the status glyphs
_sup = "/System/Library/Fonts/Supplemental/"
try:
    pdfmetrics.registerFont(TTFont("UI", _sup + "Arial.ttf"))
    pdfmetrics.registerFont(TTFont("UI-B", _sup + "Arial Bold.ttf"))
    pdfmetrics.registerFont(TTFont("UI-I", _sup + "Arial Italic.ttf"))
    pdfmetrics.registerFont(TTFont("UI-BI", _sup + "Arial Bold Italic.ttf"))
    pdfmetrics.registerFontFamily("UI", normal="UI", bold="UI-B", italic="UI-I",
                                  boldItalic="UI-BI")
    pdfmetrics.registerFont(TTFont("UI-U", _sup + "Arial Unicode.ttf"))
    pdfmetrics.registerFont(TTFont("MONO", _sup + "Courier New.ttf"))
    pdfmetrics.registerFont(TTFont("MONO-B", _sup + "Courier New Bold.ttf"))
    pdfmetrics.registerFontFamily("MONO", normal="MONO", bold="MONO-B",
                                  italic="MONO", boldItalic="MONO-B")
    SANS, SANS_B, SANS_I, MONO = "UI", "UI-B", "UI-I", "MONO"
    CHECK = '<font name="UI-U">\u2713</font>'
    CIRCLE = '<font name="UI-U">\u25CB</font>'
except Exception:
    CHECK = '<font name="ZapfDingbats">4</font>'
    CIRCLE = '<font name="ZapfDingbats">m</font>'

# ---------------------------------------------------------------- styles
def S(name, **kw):
    base = dict(fontName=SANS, fontSize=10.5, leading=15, textColor=BODY,
                alignment=TA_LEFT)
    base.update(kw)
    return ParagraphStyle(name, **base)

st_body = S("body", spaceAfter=6)
st_small = S("small", fontSize=9, leading=12.5, textColor=MUTED)
st_h1 = S("h1", fontName=SANS_B, fontSize=17, leading=21, textColor=white)
st_num = S("num", fontName=SANS_B, fontSize=17, leading=21, textColor=ESPRESSO,
           alignment=TA_CENTER)
st_h2 = S("h2", fontName=SANS_B, fontSize=13, leading=17, textColor=TERRA,
          spaceBefore=8, spaceAfter=4)
st_cell = S("cell", fontSize=9.2, leading=12.5)
st_cell_b = S("cellb", fontSize=9.2, leading=12.5, fontName=SANS_B, textColor=ESPRESSO)
st_cell_code = S("cellc", fontName=MONO, fontSize=8.4, leading=11.5, textColor=ESPRESSO)
st_th = S("th", fontName=SANS_B, fontSize=9.2, leading=12, textColor=white)
st_tag = S("tag", fontName=SANS_B, fontSize=8, leading=10, textColor=white,
           alignment=TA_CENTER)
st_code = S("code", fontName=MONO, fontSize=9.4, leading=14, textColor=ESPRESSO)
st_code_note = S("codenote", fontName=SANS_I, fontSize=8.6, leading=14,
                 textColor=MUTED)
st_callout_title = S("ct", fontName=SANS_B, fontSize=10.5, leading=14,
                     textColor=ESPRESSO, spaceAfter=2)
st_callout = S("co", fontSize=9.8, leading=14, textColor=BODY)
st_step_n = S("stepn", fontName=SANS_B, fontSize=12, leading=14, textColor=white,
              alignment=TA_CENTER)
st_step = S("step", fontSize=10.3, leading=14.5)
st_bullet = S("bullet", fontSize=10, leading=14)

P = Paragraph


# ---------------------------------------------------------------- helpers
def section_header(num, title):
    """Colored bar: number block + title."""
    t = Table([[P(str(num), st_num), P(title, st_h1)]],
              colWidths=[16 * mm, CONTENT_W - 16 * mm], rowHeights=[12 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), ORANGE),
        ("BACKGROUND", (1, 0), (1, 0), TERRA),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (1, 0), (1, 0), 10),
        ("ROUNDEDCORNERS", [4, 4, 4, 4]),
    ]))
    return KeepTogether([Spacer(1, 4 * mm), t, Spacer(1, 4 * mm)])


def callout(title, body, kind="tip"):
    if kind == "tip":
        bg, bar, ttl = MINT_LIGHT, TEAL, "TIP  "
    elif kind == "warn":
        bg, bar, ttl = WARN_BG, TERRA, "SAFETY WARNING  "
    else:  # lesson
        bg, bar, ttl = CREAM, ORANGE, "THE LESSON  "
    inner = [P(f'<font color="{bar.hexval().replace("0x", "#")}">{ttl}</font>{title}',
               st_callout_title)]
    for b in (body if isinstance(body, list) else [body]):
        inner.append(P(b, st_callout))
    t = Table([["", inner]], colWidths=[3 * mm, CONTENT_W - 3 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), bg),
        ("BACKGROUND", (0, 0), (0, 0), bar),
        ("BOX", (0, 0), (-1, -1), 0.6, bar),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (1, 0), (1, 0), 10),
        ("RIGHTPADDING", (1, 0), (1, 0), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (0, 0), 0),
        ("RIGHTPADDING", (0, 0), (0, 0), 0),
    ]))
    return KeepTogether([Spacer(1, 3 * mm), t, Spacer(1, 3 * mm)])


def code_box(lines):
    """lines: list of (command, note) tuples."""
    rows = []
    for cmd, note in lines:
        txt = P(f'<font color="#D46743">$</font>&nbsp;&nbsp;{cmd}', st_code)
        rows.append([txt, P(note, st_code_note) if note else ""])
    t = Table(rows, colWidths=[CONTENT_W * 0.58, CONTENT_W * 0.42])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), CREAM),
        ("BOX", (0, 0), (-1, -1), 0.8, ORANGE),
        ("LINEBEFORE", (0, 0), (0, -1), 3, TEAL),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
    ]))
    return KeepTogether([t, Spacer(1, 3 * mm)])


def steps(items, color=TERRA):
    rows = []
    for i, txt in enumerate(items, 1):
        rows.append([P(str(i), st_step_n), P(txt, st_step)])
    t = Table(rows, colWidths=[9 * mm, CONTENT_W - 9 * mm])
    style = [
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LINEBELOW", (1, 0), (1, -2), 0.4, LINE),
        ("LEFTPADDING", (1, 0), (1, -1), 10),
    ]
    palette = [TERRA, ORANGE, TEAL]
    for i in range(len(items)):
        style.append(("BACKGROUND", (0, i), (0, i), palette[i % 3] if color is None else color))
    t.setStyle(TableStyle(style))
    return t


def call_flow():
    chips = [("Passphrase", TEAL), ("Ready to pair", ORANGE), ("Connect", TERRA),
             ("Key exchange", TEAL), ("Audio", ORANGE)]
    cs = S("chip", fontName=SANS_B, fontSize=9, leading=11, textColor=white,
           alignment=TA_CENTER)
    row, widths = [], []
    arrow = S("arr", fontName=SANS_B, fontSize=12, leading=14, textColor=MUTED,
              alignment=TA_CENTER)
    cw = (CONTENT_W - 4 * 6 * mm) / 5
    for i, (txt, _) in enumerate(chips):
        row.append(P(txt, cs)); widths.append(cw)
        if i < len(chips) - 1:
            row.append(P("\u2192", arrow)); widths.append(6 * mm)
    t = Table([row], colWidths=widths, rowHeights=[10 * mm])
    style = [("VALIGN", (0, 0), (-1, -1), "MIDDLE")]
    for i, (_, colr) in enumerate(chips):
        style.append(("BACKGROUND", (2 * i, 0), (2 * i, 0), colr))
    t.setStyle(TableStyle(style))
    return KeepTogether([t, Spacer(1, 5 * mm)])


def tag(kind):
    if kind == "provided":
        return P(f'{CHECK}&nbsp;PROVIDED',
                 S("tp", fontName=SANS_B, fontSize=8, leading=10,
                   textColor=TEAL, alignment=TA_LEFT))
    return P(f'{CIRCLE}&nbsp;TODO',
             S("tt", fontName=SANS_B, fontSize=8, leading=10,
               textColor=ORANGE, alignment=TA_LEFT))


def objective_table(title, subtitle, rows, accent):
    """rows: (step, what, status, func)"""
    hdr = [P(h, st_th) for h in ("Step", "What it does", "Status", "File / function")]
    data = [hdr]
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), accent),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LINEBELOW", (0, 1), (-1, -1), 0.4, LINE),
        ("BOX", (0, 0), (-1, -1), 0.8, accent),
    ]
    for i, (step, what, status, func) in enumerate(rows, 1):
        data.append([P(step, st_cell_b), P(what, st_cell), tag(status),
                     P(func, st_cell_code)])
        style.append(("BACKGROUND", (0, i), (-1, i), ROW_ALT if i % 2 else white))
    t = Table(data, colWidths=[12 * mm, 52 * mm, 28 * mm, CONTENT_W - 92 * mm],
              repeatRows=1)
    t.setStyle(TableStyle(style))
    head = [P(title, S("oh", fontName=SANS_B, fontSize=12, leading=15,
                       textColor=ESPRESSO)),
            P(subtitle, S("os", fontName=MONO, fontSize=8.8, leading=12,
                          textColor=MUTED))]
    return KeepTogether([Spacer(1, 2 * mm)] + head + [Spacer(1, 1.5 * mm), t,
                                                      Spacer(1, 3 * mm)])


def simple_table(header, rows, widths, accent=TERRA, code_cols=()):
    data = [[P(h, st_th) for h in header]]
    for r in rows:
        data.append([P(c, st_cell_code if j in code_cols else
                       (st_cell_b if j == 0 else st_cell))
                     for j, c in enumerate(r)])
    t = Table(data, colWidths=widths, repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), accent),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LINEBELOW", (0, 1), (-1, -1), 0.4, LINE),
        ("BOX", (0, 0), (-1, -1), 0.8, accent),
    ]
    for i in range(1, len(data)):
        style.append(("BACKGROUND", (0, i), (-1, i), ROW_ALT if i % 2 else white))
    t.setStyle(TableStyle(style))
    return t


# ---------------------------------------------------------------- page decor
def draw_cover(c, doc):
    c.saveState()
    # big warm band
    c.setFillColor(CREAM)
    c.rect(0, 0, PAGE_W, PAGE_H, stroke=0, fill=1)
    c.setFillColor(TERRA)
    c.rect(0, PAGE_H - 120 * mm, PAGE_W, 120 * mm, stroke=0, fill=1)
    c.setFillColor(ORANGE)
    c.rect(0, PAGE_H - 128 * mm, PAGE_W, 8 * mm, stroke=0, fill=1)
    c.setFillColor(MINT)
    c.rect(0, PAGE_H - 132 * mm, PAGE_W, 4 * mm, stroke=0, fill=1)
    # decorative circles
    c.setFillColor(ORANGE)
    c.circle(PAGE_W - 25 * mm, PAGE_H - 30 * mm, 38 * mm, stroke=0, fill=1)
    c.setFillColor(MINT)
    c.circle(PAGE_W - 8 * mm, PAGE_H - 78 * mm, 16 * mm, stroke=0, fill=1)
    c.setFillColor(TEAL)
    c.circle(20 * mm, 40 * mm, 22 * mm, stroke=0, fill=1)
    c.setFillColor(MINT)
    c.circle(48 * mm, 22 * mm, 10 * mm, stroke=0, fill=1)

    # title text
    c.setFillColor(white)
    c.setFont(SANS_B, 56)
    c.drawString(MARGIN, PAGE_H - 62 * mm, "SecureComm")
    c.setFont(SANS_B, 17)
    c.drawString(MARGIN, PAGE_H - 78 * mm, "Secure Communication Project — User Manual")
    c.setFillColor(CREAM)
    c.setFont(SANS, 12)
    c.drawString(MARGIN, PAGE_H - 92 * mm,
                 "Encrypted voice over the local network + man-in-the-middle demo")
    c.setFont(SANS_I, 10)
    c.drawString(MARGIN, PAGE_H - 106 * mm, "Security course project")
    c.restoreState()


def draw_page(c, doc):
    c.saveState()
    # top accent stripe
    c.setFillColor(TERRA)
    c.rect(0, PAGE_H - 4 * mm, PAGE_W * 0.5, 4 * mm, stroke=0, fill=1)
    c.setFillColor(ORANGE)
    c.rect(PAGE_W * 0.5, PAGE_H - 4 * mm, PAGE_W * 0.3, 4 * mm, stroke=0, fill=1)
    c.setFillColor(MINT)
    c.rect(PAGE_W * 0.8, PAGE_H - 4 * mm, PAGE_W * 0.2, 4 * mm, stroke=0, fill=1)
    # footer
    c.setStrokeColor(LINE)
    c.setLineWidth(0.8)
    c.line(MARGIN, 14 * mm, PAGE_W - MARGIN, 14 * mm)
    c.setFont(SANS, 8.5)
    c.setFillColor(MUTED)
    c.drawString(MARGIN, 9 * mm, "SecureComm — Secure Communication Project")
    c.setFillColor(TERRA)
    c.setFont(SANS_B, 9)
    c.drawRightString(PAGE_W - MARGIN, 9 * mm, f"Page {doc.page}")
    c.restoreState()


# ---------------------------------------------------------------- content
def build():
    doc = BaseDocTemplate(
        OUT, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN,
        topMargin=MARGIN, bottomMargin=22 * mm,
        title="SecureComm — User Manual",
        author="Security course project",
        subject="Secure Communication Project",
    )
    cover_frame = Frame(MARGIN, 30 * mm, CONTENT_W, PAGE_H - 170 * mm, id="cover",
                        leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    body_frame = Frame(MARGIN, 22 * mm, CONTENT_W, PAGE_H - 22 * mm - MARGIN, id="body",
                       leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    doc.addPageTemplates([
        PageTemplate(id="cover", frames=[cover_frame], onPage=draw_cover),
        PageTemplate(id="body", frames=[body_frame], onPage=draw_page),
    ])

    f = []

    # ---- cover (contents list under the colored band)
    toc_items = [
        ("1", "What this app is"), ("2", "Requirements & install"),
        ("3", "Running it"), ("4", "Making a call"),
        ("5", "The man-in-the-middle tool"), ("6", "The four objectives"),
        ("7", "Project layout"), ("8", "Troubleshooting"),
    ]
    f.append(P("Contents", S("tochead", fontName=SANS_B, fontSize=15,
                             leading=20, textColor=TERRA, spaceAfter=6)))
    toc_rows = []
    cols = [TERRA, ORANGE, TEAL, TERRA, ORANGE, TEAL, TERRA, ORANGE]
    for (n, t), colr in zip(toc_items, cols):
        toc_rows.append([P(n, st_step_n), P(t, S("toct", fontSize=11, leading=14,
                                                 textColor=ESPRESSO))])
    toc = Table(toc_rows, colWidths=[8 * mm, 80 * mm])
    ts = [("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
          ("LEFTPADDING", (1, 0), (1, -1), 8),
          ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    for i, colr in enumerate(cols):
        ts.append(("BACKGROUND", (0, i), (0, i), colr))
        ts.append(("LINEBELOW", (0, i), (-1, i), 3, CREAM))
    toc.hAlign = "LEFT"
    toc.setStyle(TableStyle(ts))
    f.append(toc)
    f.append(NextPageTemplate("body"))
    f.append(PageBreak())

    # ---- 1 What this app is
    f.append(section_header(1, "What this app is"))
    f.append(P("SecureComm is a single window with <b>four tabs</b>, one per project "
               "objective:", st_body))
    tabs = [
        ("1", "Connect", "Find devices on the LAN and open a secure call", TERRA),
        ("2", "Voice", "The live two-way audio stream", ORANGE),
        ("3", "Encryption", "The shared key and the cipher", TEAL),
        ("4", "Attack", "The man-in-the-middle demo tool", TERRA),
    ]
    cells = []
    for n, name, desc, colr in tabs:
        box = Table([[P(f'<font color="white">{n}&nbsp;&nbsp;{name}</font>',
                        S("tabt", fontName=SANS_B, fontSize=12, leading=15,
                          textColor=white))],
                     [P(desc, S("tabd", fontSize=9.5, leading=13, textColor=BODY))]],
                    colWidths=[CONTENT_W / 2 - 3 * mm])
        box.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), colr),
            ("BACKGROUND", (0, 1), (0, 1), CREAM),
            ("BOX", (0, 0), (-1, -1), 0.8, colr),
            ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ]))
        cells.append(box)
    grid = Table([[cells[0], cells[1]], [cells[2], cells[3]]],
                 colWidths=[CONTENT_W / 2, CONTENT_W / 2])
    grid.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"),
                              ("LEFTPADDING", (0, 0), (-1, -1), 0),
                              ("RIGHTPADDING", (0, 0), (-1, -1), 3 * mm),
                              ("BOTTOMPADDING", (0, 0), (-1, -1), 3 * mm)]))
    f.append(grid)
    f.append(P("The networking and audio UI is <b>provided and works</b>. The "
               "<b>security science</b> is written by the student as functions in "
               "<font name='" + MONO + "'>core/objectives/</font> (see "
               "<font name='" + MONO + "'>TODO.md</font>). Until a function is implemented "
               "the app still runs and shows a friendly "
               "<i>“implement Objective X”</i> message.", st_body))

    # ---- 2 Requirements
    f.append(section_header(2, "Requirements & install"))
    f.append(P("<b>You need</b>", st_h2))
    for b in ["Python <b>3.10+</b> (tkinter ships with Python)",
              "A <b>microphone</b>, and <b>two devices on the same local network</b> "
              "(Wi-Fi / LAN). Use headphones to avoid echo."]:
        f.append(P(f'<font color="#E89B5B">■</font>&nbsp;&nbsp;{b}', st_bullet,))
    f.append(Spacer(1, 3 * mm))
    f.append(P("<b>Install</b>", st_h2))
    f.append(code_box([
        ("python3 -m venv .venv", ""),
        ("source .venv/bin/activate", "Windows: .venv\\Scripts\\activate"),
        ("pip install -r requirements.txt", "installs sounddevice + customtkinter"),
    ]))
    f.append(callout("macOS permissions",
                     "On macOS the first run asks for <b>Microphone</b> permission and "
                     "may ask to allow <b>incoming network connections</b>. Allow both.",
                     "tip"))

    # ---- 3 Running it
    f.append(section_header(3, "Running it"))
    f.append(code_box([
        ("python main.py", "device name defaults to this computer's name"),
        ("python main.py --name Alice", "choose the name other devices see"),
    ]))
    f.append(P("Run <b>one copy on each device</b>.", st_body))

    # ---- 4 Making a call
    f.append(PageBreak())
    f.append(section_header(4, "Making a call"))
    f.append(call_flow())
    f.append(steps([
        "Open the <b>Encryption</b> tab and type a shared passphrase. <b>Both devices must "
        "type the SAME passphrase</b> (for the simple pre-shared scheme).",
        "On the <b>Connect</b> tab, turn on <b>“Ready to pair”</b> to become visible.",
        "On the other device, click your name in the device list and press <b>Connect</b>.",
        "Accept the incoming request banner. The call connects "
        "(<i>handshake → key exchange → audio</i>).",
        "Use the <b>mic switch</b> on the Voice tab to mute / unmute. Press <b>Hang up</b> "
        "to end.",
    ]))
    f.append(callout("Headphones and Wi-Fi",
                     ["Use headphones so the mic doesn't pick up the speaker (echo).",
                      "Some guest / “client isolation” Wi-Fi blocks the multicast "
                      "discovery and peer-to-peer traffic."], "tip"))

    # ---- 5 MITM
    f.append(section_header(5, "The man-in-the-middle tool (Attack tab)"))
    f.append(callout("Use ONLY on your own calls, on your own network.",
                     "This is a teaching tool to demonstrate the attack and the defence.",
                     "warn"))
    f.append(P("How to use it", st_h2))
    f.append(steps([
        "<b>“Appear as”</b>: the name the tool advertises (e.g. <i>Bob</i>, to "
        "impersonate someone).",
        "<b>“Forward victims to”</b>: pick the <b>real target</b> device the call "
        "should reach.",
        "Turn on <b>“Advertise on the network”</b> so a victim can pick the tool "
        "instead of the real device. When they connect, the tool relays the call and sits "
        "in the middle: <b>victim ↔ attacker ↔ real target</b>.",
        "Enter an <b>“Attacker key”</b> and choose a mode (below).",
    ], color=None))
    f.append(Spacer(1, 3 * mm))
    modes_head = P("Modes", st_h2)
    modes_tbl = (simple_table(
        ["Mode", "What happens"],
        [("Off", "Relay untouched, don't listen."),
         ("Listen", "Decrypt a COPY and play it (passive). Right key → you hear the "
                    "voice; wrong key → noise."),
         ("Alter", "Tamper with the audio (distort / noise / silence), re-encrypt, forward."),
         ("Spoof", "Replace the audio with forged content.")],
        [28 * mm, CONTENT_W - 28 * mm], accent=TEAL))
    f.append(KeepTogether([modes_head, modes_tbl]))
    f.append(Spacer(1, 3 * mm))
    f.append(P("<b>Action buttons:</b> Terminate receiver · Terminate sender · "
               "Brute force key · Spoof key.", st_body))
    f.append(callout("Being in the middle is not enough.",
                     ["Without the key the traffic is useless noise. The attack only "
                      "becomes powerful if the attacker <b>also gets the key</b> — "
                      "brute-force a weak key, or spoof an unauthenticated key exchange.",
                      "<b>Authenticate the key exchange and the MITM fails.</b>"],
                     "lesson"))

    # ---- 6 Objectives
    f.append(PageBreak())
    f.append(section_header(6, "The four objectives & where the code goes"))
    f.append(P("<b>PROVIDED</b> items work out of the box. <b>TODO</b> items are the "
               "student's functions to implement (see <font name='" + MONO + "'>TODO.md</font>).",
               st_body))
    f.append(objective_table(
        "Objective 1 — Connect two devices", "core/objectives/connection.py", [
            ("1a", "Get / set IP & name", "provided", "get_local_ip(), suggest_device_name()"),
            ("1b", "Open a port", "provided", "open_listening_port()"),
            ("1c", "Find devices / connect by IP", "provided",
             "start_discovery(), list_peers(), connect_to_ip()"),
            ("1d", "Handshake", "todo", "perform_handshake()"),
        ], TERRA))
    f.append(objective_table(
        "Objective 2 — Voice packets",
        "core/objectives/voice.py  (plumbing in core/net/audio_io.py)", [
            ("2a", "Divide audio into packets", "provided", "packetize()"),
            ("2b", "Send in order", "provided", "AudioLink"),
            ("2c", "Receive in order", "provided", "AudioLink"),
            ("2d", "Reassemble to voice", "provided", "depacketize() / AudioLink"),
        ], ORANGE))
    f.append(objective_table(
        "Objective 3 — Encrypt & decrypt", "core/objectives/crypto.py", [
            ("3a", "Generate key", "todo", "generate_key()"),
            ("3b", "Exchange key after handshake", "todo", "exchange_key()"),
            ("3c", "Encrypt", "todo", "encrypt()"),
            ("3d", "Decrypt", "todo", "decrypt()"),
        ], TEAL))
    f.append(objective_table(
        "Objective 4 — Man in the middle",
        "core/objectives/attack.py  (4a relay is in core/attack_session.py)", [
            ("4a", "Third device on the channel", "provided", "(the relay)"),
            ("4b", "Spoof the message", "todo", "spoof_message()"),
            ("4c", "Terminate receiver", "todo", "terminate_receiver()"),
            ("4d", "Terminate sender", "todo", "terminate_sender()"),
            ("4e", "Alter the message", "todo", "alter_message()"),
            ("4f", "Brute force the key", "todo", "brute_force_key()"),
            ("4g", "Spoof the key on the handshake", "todo",
             "spoof_key_during_handshake()"),
        ], TERRA))

    # ---- 7 Layout
    f.append(section_header(7, "Project layout"))
    f.append(simple_table(
        ["Path", "What it is"],
        [("main.py", "Entry point (the tabbed window)"),
         ("core/net/", "Networking & audio plumbing (provided): transport.py, "
                       "discovery.py, audio_io.py"),
         ("core/objectives/", "The objective functions you implement: connection.py, "
                              "voice.py, crypto.py, attack.py (+ types.py)"),
         ("core/session.py", "Call controller (glue)"),
         ("core/attack_session.py", "MITM controller (glue)"),
         ("ui/", "CustomTkinter UI: theme.py, components.py, app_window.py, tab_*.py"),
         ("TODO.md", "The checklist of functions to implement"),
         ("docs/user_manual.pdf", "This manual")],
        [48 * mm, CONTENT_W - 48 * mm], accent=ORANGE, code_cols=(0,)))

    # ---- 8 Troubleshooting
    f.append(section_header(8, "Troubleshooting"))
    f.append(simple_table(
        ["Symptom", "What to check"],
        [("No devices appear",
          "Are both devices on the same network? Is “Ready to pair” on? "
          "Guest Wi-Fi may block multicast."),
         ("Call says “implement Objective 1d / 3…”",
          "That stub isn't written yet — see TODO.md and core/objectives/."),
         ("No audio / mic error",
          "Grant microphone permission; use headphones to avoid echo."),
         ("They hear noise",
          "Both devices must use the SAME passphrase / key.")],
        [55 * mm, CONTENT_W - 55 * mm], accent=TERRA))

    doc.build(f)
    print("wrote", OUT)


if __name__ == "__main__":
    build()
