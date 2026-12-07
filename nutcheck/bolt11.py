"""Just enough BOLT-11 to read an invoice's amount (the mint quotes in its own unit, the wallet pays sats)."""
from __future__ import annotations

import re

_MSAT_PER = {"m": 100_000_000, "u": 100_000, "n": 100, "": 100_000_000_000}


def invoice_msat(invoice: str) -> int | None:
    """Amount of a BOLT-11 invoice in millisatoshi, or None if it has none or can't be read."""
    inv = invoice.strip().lower().removeprefix("lightning:")
    hrp = inv[: inv.rfind("1")] if "1" in inv else ""
    m = re.fullmatch(r"ln[a-z]+?(\d+)([munp]?)", hrp)
    if not m:
        return None
    digits, mult = int(m.group(1)), m.group(2)
    if mult == "p":
        return digits // 10
    return digits * _MSAT_PER[mult]


def invoice_sat(invoice: str) -> int | None:
    """Amount in whole sats, rounded up (what a wallet ends up paying), or None if it has none."""
    msat = invoice_msat(invoice)
    return None if msat is None else -(-msat // 1000)
