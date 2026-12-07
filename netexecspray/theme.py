"""The "redline" theme: palette, glyphs, and colour/gradient primitives.

Colours are *always* real escape codes here; ``--no-color`` is handled at the
output chokepoint in :mod:`ui` via :func:`paint`, which simply strips ANSI SGR
codes when :data:`USE_COLOR` is off. Keeping the constants immutable means every
module can use the bare names in f-strings without the import-rebinding trap.
"""

import re

from . import state

# ── Palette ─────────────────────────────────────────────────────────────────
# A refined two-tone red scheme (no neon, no white emblem): a deep oxblood
# "ink" and a soft rose-red "glow" carry everything, with a warm off-white kept
# only for credential text so hits stay readable. Semantic names are unchanged
# so the rest of the package keeps using the bare constants.
WHITE   = "\033[38;2;240;234;234m"   # warm off-white — credential text / emphasis
GREEN   = "\033[38;2;240;234;234m"   # "success" → same warm off-white
YELLOW  = "\033[38;2;210;150;110m"   # warn → muted amber (reads apart from the reds)
RED     = "\033[38;2;190;45;52m"     # refined red (was neon 255,58,68)
CYAN    = "\033[38;2;222;110;112m"   # accent / valid → soft rose-red (GLOW)
BLUE    = "\033[38;2;222;110;112m"
MAGENTA = "\033[38;2;240;234;234m"
GRAY    = "\033[38;2;168;120;122m"   # secondary text → muted mauve (in-family)
BOLD    = "\033[1m"
DIM     = "\033[2m"
RESET   = "\033[0m"

# ── Glyphs (kept even with --no-color) ──────────────────────────────────────
G_OK   = "✦"   # access / pwned
G_HIT  = "›"   # valid auth-only
G_LOCK = "⊘"   # locked out
G_ERR  = "·"   # error
G_WARN = "!"   # must-change
G_INFO = "·"   # info
G_SKIP = "○"   # skipped
G_SECT = "▎"   # section accent
G_RND  = "✦"   # password round
SPIN   = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

ANSI = re.compile(r"\033\[[0-9;]*m")   # SGR colour codes only (not cursor moves)

# ── Truecolor gradient endpoints (deep ink → rose glow, two-tone red) ────────
GRAD_A    = (138, 21, 28)     # #8A151C deep oxblood  (ink)
GRAD_B    = (222, 110, 112)   # #DE6E70 soft rose-red (glow)
GRAD_DARK = (54, 20, 22)      # near-black red tail for fading rules
TRACK     = "\033[38;2;54;20;22m"   # dim-red bar track

# ── Colour enable / disable ─────────────────────────────────────────────────
USE_COLOR = True


def set_no_color():
    """Disable all colour output for the rest of the run."""
    global USE_COLOR
    USE_COLOR = False


def paint(text):
    """Return `text` as-is, or with colour stripped when colour is disabled."""
    return text if USE_COLOR else ANSI.sub("", text)


def truecolor():
    """True when we may emit 24-bit colour (a real terminal, colour enabled)."""
    return state.is_tty and USE_COLOR


# ── Low-level colour maths ────────────────────────────────────────────────────
def rgb(r, g, b):
    return f"\033[38;2;{int(r)};{int(g)};{int(b)}m"


def mix(c1, c2, t):
    return tuple(c1[i] + (c2[i] - c1[i]) * t for i in range(3))


def gradient_text(text, c1=GRAD_A, c2=GRAD_B, bold=True):
    """Static per-character gradient. Falls back to bold/plain without truecolor."""
    if not truecolor():
        return (BOLD + text + RESET) if bold else text
    n = max(len(text) - 1, 1)
    b = BOLD if bold else ""
    out = [b + rgb(*mix(c1, c2, i / n)) + ch for i, ch in enumerate(text)]
    return "".join(out) + RESET


def rule(n):
    """A short rule that fades from the accent into the dark-red tail."""
    n = max(n, 0)
    if not truecolor():
        return f"{GRAY}{'─' * n}{RESET}"
    cells = []
    for i in range(n):
        t = i / max(n - 1, 1)
        r, g, b = mix(GRAD_A, GRAD_DARK, min(t * 1.4, 1.0))
        cells.append(rgb(r, g, b) + "─")
    return "".join(cells) + RESET
