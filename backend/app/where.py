"""Where the files are: next to the code in a checkout, inside the package once installed."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKOUT = (ROOT / "frontend" / "index.html").is_file()


def folder(in_checkout: str, installed: str) -> Path:
    return ROOT / in_checkout if CHECKOUT else Path(__file__).with_name(installed)


# Never keep evidence or keys inside Python's own folders: an upgrade would throw them away.
STATE = ROOT / "var" if CHECKOUT else Path.home() / ".cyclops"
