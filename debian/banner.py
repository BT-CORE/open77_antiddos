"""RS77 startup banner: the official logo in true colours plus the website."""

import os
import sys

from logo_art import PIXEL_ROWS, WIDTH
from version import __version__

WEBSITE = "https://www.rs77.fr"
TITLE = "RS77 Anti-DDoS"

# Brand palette from documentations/chartes/charte-visuelle.md
CYAN = (0x5A, 0xF6, 0xFF)
RED = (0xFF, 0x59, 0x68)
TEXT = (0xD7, 0xED, 0xF0)

_TRANSPARENT = "."
_RESET = "\x1b[0m"
_TEXT_COLUMN_GAP = 3


def _fg(rgb: tuple) -> str:
    return f"\x1b[38;2;{rgb[0]};{rgb[1]};{rgb[2]}m"


def _bg(rgb: tuple) -> str:
    return f"\x1b[48;2;{rgb[0]};{rgb[1]};{rgb[2]}m"


def _paint(text: str, rgb: tuple, color: bool, bold: bool = False) -> str:
    if not color:
        return text
    return f"{_fg(rgb)}{chr(27) + '[1m' if bold else ''}{text}{_RESET}"


def _rgb(hexpixel: str):
    if hexpixel[0] == _TRANSPARENT:
        return None
    return int(hexpixel[0:2], 16), int(hexpixel[2:4], 16), int(hexpixel[4:6], 16)


def _cell(top, bottom) -> str:
    """One console cell showing two stacked pixels with a half block."""
    if top is None and bottom is None:
        return " "
    if top is None:
        return f"{_fg(bottom)}▄{_RESET}"
    if bottom is None:
        return f"{_fg(top)}▀{_RESET}"
    return f"{_fg(top)}{_bg(bottom)}▀{_RESET}"


def _art_lines() -> list:
    lines = []
    for index in range(0, len(PIXEL_ROWS), 2):
        upper, lower = PIXEL_ROWS[index], PIXEL_ROWS[index + 1]
        cells = (_cell(_rgb(upper[x * 6:x * 6 + 6]), _rgb(lower[x * 6:x * 6 + 6])) for x in range(WIDTH))
        lines.append("".join(cells))
    return lines


def _text_lines(color: bool) -> list:
    title = (_paint("R", CYAN, color, bold=True) + _paint("S", RED, color, bold=True)
             + _paint("77", TEXT, color, bold=True))
    return [
        title,
        _paint("ANTI-DDOS GUARD", RED, color, bold=True),
        _paint(f"v{__version__}", TEXT, color),
        _paint("Rêve Synthétique", TEXT, color),
        "",
        _paint(WEBSITE, CYAN, color, bold=True),
    ]


def render_banner(color: bool) -> str:
    text = _text_lines(color)
    if not color:
        return "\n" + "\n".join(f"  {line}" for line in text) + "\n"
    art = _art_lines()
    first_text_row = (len(art) - len(text)) // 2
    gap = " " * _TEXT_COLUMN_GAP
    rows = []
    for index, art_line in enumerate(art):
        offset = index - first_text_row
        label = text[offset] if 0 <= offset < len(text) else ""
        rows.append(f"  {art_line}{gap}{label}")
    return "\n" + "\n".join(rows) + "\n"


def _prepare_windows_console() -> bool:
    """Enable UTF-8 and ANSI colours on a Windows console; False when not a console."""
    import ctypes
    kernel32 = ctypes.windll.kernel32
    kernel32.SetConsoleOutputCP(65001)
    kernel32.SetConsoleTitleW(TITLE)
    handle = kernel32.GetStdHandle(-11)
    mode = ctypes.c_ulong()
    if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
        return False
    return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))  # VIRTUAL_TERMINAL_PROCESSING


def wants_color() -> bool:
    """Colours on a terminal; OPEN77_DDOS_COLOR=always/never overrides, NO_COLOR disables."""
    forced = os.environ.get("OPEN77_DDOS_COLOR", "").lower()
    if forced == "always":
        return True
    if forced == "never" or "NO_COLOR" in os.environ:
        return False
    return sys.stdout.isatty()


def print_banner() -> None:
    color = wants_color()
    if sys.platform == "win32":
        color = _prepare_windows_console() and color
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # the logo uses block characters
    print(render_banner(color), flush=True)
