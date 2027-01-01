"""Terminal colors shared by the credman prompt and vault listings."""

import os
import sys

from colorama import AnsiToWin32, Fore


def _supports_rgb() -> bool:
    if os.name == "nt" and sys.stdout is not None:
        # Older Windows consoles need Colorama's 16-color translation.
        return not AnsiToWin32(sys.stdout).convert
    return os.getenv("COLORTERM", "").lower() in {"truecolor", "24bit"}


_RGB = _supports_rgb()


def _color(red: int, green: int, blue: int, fallback: str) -> str:
    if _RGB:
        return f"\033[38;2;{red};{green};{blue}m"
    return fallback


CREAM = _color(255, 240, 210, Fore.LIGHTWHITE_EX)
AMBER = _color(255, 193, 99, Fore.LIGHTYELLOW_EX)
CLAY = _color(242, 151, 105, Fore.YELLOW)
SAGE = _color(174, 218, 141, Fore.LIGHTGREEN_EX)
STONE = _color(199, 196, 174, Fore.WHITE)
MUTED = _color(165, 163, 145, Fore.LIGHTBLACK_EX)
ERROR = _color(255, 127, 105, Fore.LIGHTRED_EX)

BANNER = (
    CREAM,
    _color(255, 226, 170, Fore.LIGHTWHITE_EX),
    _color(255, 210, 131, Fore.LIGHTYELLOW_EX),
    AMBER,
    _color(249, 172, 99, Fore.YELLOW),
    CLAY,
)
