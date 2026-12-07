"""NutCheck — grade Cashu mints on whether they behave as the NUTs require.

    nutcheck <mint-url> [options]          test one mint
    nutcheck sweep scorecard.json          test every mint in a config, saving dated reports
    nutcheck site scorecard.json -o site/  build the static scorecard from saved reports
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from . import __version__, checks_free, checks_funded
from .bolt11 import invoice_sat
from .client import Inconclusive, MintClient
from .grade import grade
from .model import Result, Severity, Status
from .wallet import Wallet

ICON = {Status.PASS: "✔", Status.FAIL: "✘", Status.WARN: "!", Status.SKIP: "·", Status.ERROR: "?"}
COLOR = {Status.PASS: "32", Status.FAIL: "31", Status.WARN: "33", Status.SKIP: "90", Status.ERROR: "35"}


def _c(code, s, on):
    return f"\033[{code}m{s}\033[0m" if on else s


def mint_slug(url: str) -> str:
    """Stable filesystem name for a mint: host[_port][_path]."""
    u = urlparse(url if "://" in url else "https://" + url)
    s = u.hostname or url
    if u.port:
        s += f"_{u.port}"
    if u.path.strip("/"):
        s += "_" + u.path.strip("/").replace("/", "_")
    return s.lower()


def audit(url: str, *, free_only=False, fund=64, wait=600.0, on_invoice=None, preload=None, expect_payment=False,
          unit: str | None = None):
    """Run every check against one mint. Returns (report dict, wallet holding leftover proofs).
    unit: test in this unit; None picks sat, or the mint's Lightning-issued unit if it has no sat keyset."""
    client = MintClient(url)
    wallet = Wallet(client, unit=unit or "sat", auto_unit=unit is None)
    started = time.time()
    results: list[Result] = []
    info: dict = {}
    on_invoice = on_invoice or (lambda inv, amt: None)
    paid_phase = False  # a timeout during the paid checks belongs to the paid half, not the free one
    try:
        free, info = checks_free.run(client, wallet)
        results += free
        if "nutshell" in str(info.get("version", "")).lower():
            client.slow = True  # Nutshell limits transactions to 20/min per IP by default
        if preload and wallet.keysets:
            wallet.proofs += preload  # change kept from an earlier run; paid back with this run's leftovers
        if not free_only and wallet.keysets:
            paid_phase = True
            results += checks_funded.run(client, wallet, info, fund, wait, on_invoice, expect_payment)
    except Inconclusive as e:
        results.append(Result(
            "nutcheck.inconclusive", "Mint answered every request", "-", Severity.INFO, Status.ERROR,
            f"Run incomplete: {e}. The remaining checks were not run. This is not a mark against the mint; "
            "it usually means the mint was busy or limits how fast one client may send requests.",
            funded=paid_phase))
    except Exception as e:  # noqa: BLE001
        results.append(Result("nutcheck.crash", "NutCheck completed", "-", Severity.INFO, Status.ERROR,
                              f"{type(e).__name__}: {e}", evidence={"trace": traceback.format_exc()[-2000:]},
                              funded=paid_phase))
    g = grade(results)
    issued = any(r.id == "mint.issue" for r in results)  # ecash was actually minted from a paid quote
    preloaded = sum(p.amount for p in (preload or []))
    reachable = not any(r.id == "info.wellformed" and r.summary.startswith("GET /v1/info failed") for r in results)
    report = {
        "nutcheck": __version__,
        "mint": url,
        "slug": mint_slug(url),
        "started": datetime.fromtimestamp(started, timezone.utc).isoformat(timespec="seconds"),
        "duration_s": round(time.time() - started, 1),
        "reachable": reachable,
        **g,
        "unit": wallet.unit,
        "lightning_melt": checks_funded.lightning_melt(info, wallet.unit),
        "spent_sat": (fund + preloaded - wallet.balance) if issued else 0,  # in `unit` (sat for most mints)
        "requests": len(client.log),
        "rate_limited": client.rate_limited,
        "mint_info": {
            "name": info.get("name"), "pubkey": info.get("pubkey"), "version": info.get("version"),
            "description": info.get("description"), "contact": info.get("contact"),
            "nuts": sorted(info.get("nuts", {}), key=lambda x: int(x) if str(x).isdigit() else 999),
            "keysets": [{"id": k.id, "unit": k.unit, "active": k.active, "input_fee_ppk": k.input_fee_ppk}
                        for k in wallet.keysets.values()],
        },
        "results": [r.to_dict() for r in results],
    }
    return report, wallet


def print_report(report: dict, color: bool):
    print(f"\nNutCheck {report['nutcheck']} · {report['mint']}\n")
    for r in report["results"]:
        st = Status(r["status"])
        line = f"  {_c(COLOR[st], ICON[st], color)} {r['title']:<46} "
        nut = f"NUT-{r['nut']}" if r["nut"] != "-" else ""
        line += _c("90", f"{nut:<7} {r['severity']:<8}", color)
        print(line)
        if st in (Status.FAIL, Status.WARN, Status.ERROR):
            print(f"      {r['summary']}")
    g = report["grade"]
    gcol = "32" if g.startswith("A") else "33" if g in ("B", "C") else "31"
    print(f"\n  Grade: {_c(gcol + ';1', g, color)}" + ("  (partial: funded checks not run)" if report["partial"] else ""))
    for reason in report["reasons"]:
        print(f"    - {reason}")


def save_report(report: dict, reports_dir: Path) -> Path:
    d = reports_dir / report["slug"]
    d.mkdir(parents=True, exist_ok=True)
    stamp = report["started"].replace(":", "").replace("-", "").replace("+0000", "Z")
    p = d / f"{stamp}.json"
    p.write_text(json.dumps(report, indent=2))
    return p


def last_funded(mint_dir: Path) -> str:
    """When this mint last got paid checks with real sats ('' if never, which sorts first)."""
    for p in sorted(mint_dir.glob("*.json"), reverse=True)[:60]:
        try:
            r = json.loads(p.read_text())
        except (OSError, ValueError):
            continue
        if (r.get("funding") or {}).get("paid_in"):
            return r["started"]
    return ""


def save_leftover(wallet: Wallet, path: Path):
    """Leftover ecash is spendable by whoever holds the file: never inside a published directory."""
    if wallet.proofs:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a") as f:
            f.write(wallet.export_token() + "\n")


# ---- commands -------------------------------------------------------------------------------

def cmd_check(argv):
    ap = argparse.ArgumentParser(prog="nutcheck", description="Grade one Cashu mint.")
    ap.add_argument("mint", help="mint URL, e.g. https://mint.example.com")
    ap.add_argument("--fund", type=int, default=64, metavar="SATS",
                    help="sats to mint for funded checks (default 64; most comes back as leftover ecash)")
    ap.add_argument("--free-only", action="store_true", help="run only checks that cost nothing")
    ap.add_argument("--unit", help="unit to test in (default: sat, or the mint's own unit if it has no sat keyset)")
    ap.add_argument("--wait", type=float, default=600, help="seconds to wait for the funding invoice")
    ap.add_argument("--json", metavar="FILE", help="write the full report (with evidence) as JSON")
    ap.add_argument("--save", metavar="DIR", help="also save the report under DIR/<mint>/<timestamp>.json")
    ap.add_argument("--leftover", metavar="FILE", default="nutcheck-leftover.token",
                    help="where to save remaining ecash (default: nutcheck-leftover.token)")
    ap.add_argument("--no-color", action="store_true")
    a = ap.parse_args(argv)

    def on_invoice(invoice, amount):
        sats = invoice_sat(invoice)
        print(f"\nPay this invoice ({sats if sats is not None else amount} sat) to run the funded checks:"
              f"\n\n{invoice}\n", flush=True)

    host = urlparse(a.mint if "://" in a.mint else "https://" + a.mint).hostname or ""
    local = host in ("localhost", "127.0.0.1", "::1") or host.endswith(".local")  # a dev mint on FakeWallet
    report, wallet = audit(a.mint, free_only=a.free_only, fund=a.fund, wait=a.wait, on_invoice=on_invoice,
                           expect_payment=not local, unit=a.unit)
    print_report(report, sys.stdout.isatty() and not a.no_color)
    if wallet.proofs and a.leftover != "/dev/null":
        Path(a.leftover).write_text(wallet.export_token() + "\n")
        print(f"\n  {wallet.balance} {wallet.unit} of leftover ecash saved to {a.leftover}")
    if a.json:
        Path(a.json).write_text(json.dumps(report, indent=2))
        print(f"  Report written to {a.json}")
    if a.save:
        print(f"  Saved to {save_report(report, Path(a.save))}")
    return 0 if report["grade"].startswith("A") else 1


def load_config(path: str) -> tuple[dict, Path]:
    p = Path(path)
    cfg = json.loads(p.read_text())
    return cfg, p.parent


def cmd_sweep(argv):
    import os
    ap = argparse.ArgumentParser(prog="nutcheck sweep", description="Test every mint in a scorecard config.")
    ap.add_argument("config")
    ap.add_argument("--only", metavar="SLUG", action="append", help="test only these mints")
    ap.add_argument("--nwc", action="store_true",
                    help='fund mints marked "funded": "nwc" from the wallet in the NWC_URL environment variable')
    ap.add_argument("--funding-alerts", metavar="FILE", help="write funding problems here (one per line)")
    ap.add_argument("--free-only", action="store_true",
                    help="run only the free checks on every mint (no sats, even for funded mints)")
    ap.add_argument("--jobs", type=int, default=1, metavar="N", help="test N mints at a time (default 1)")
    a = ap.parse_args(argv)
    free_run = a.free_only
    cfg, base = load_config(a.config)
    reports_dir = base / cfg.get("reports_dir", "reports")
    wallet_dir = base / cfg.get("wallet_dir", "wallet")
    funder = None
    if a.nwc and a.free_only:
        print("--nwc and --free-only together: running the free checks only", file=sys.stderr)
    if a.nwc and not a.free_only:
        from .funding import Funder
        from .nwc import NWC
        uri = os.environ.get("NWC_URL", "")
        if not uri:
            print("--nwc given but NWC_URL is not set", file=sys.stderr)
            return 2
        funder = Funder(NWC(uri), int(cfg.get("nwc_max_sat_per_run", 1000)),
                        stash_dir=base / cfg.get("stash_dir", "stash"))
        for line in funder.recover():
            print(f"stash: {line}")
            if "cannot decrypt" in line:  # still-failing stashes are summed up weekly, below
                funder.alerts.append(f"stash: {line}")
    crashed: list[str] = []

    def run_one(m: dict):
        slug = mint_slug(m["url"])
        mode = m.get("funded", False)
        paid = [0]  # what funding this mint cost, fees included (other mints may be paying at the same time)
        held = 0
        if mode == "nwc":
            use_nwc = funder is not None and not funder.stopped
            free_only = not use_nwc or free_run
            if use_nwc and not free_only:
                held = funder.pending(m["url"])  # still owed from a pay-back that failed: don't send more
                free_only = held > 0

            def pay(inv, amt):
                paid[0] += funder.pay(inv, amt)
        else:
            use_nwc, free_only, pay = False, (not mode) or free_run, None
        on_invoice = (pay if use_nwc else None) or (
            lambda inv, amt, s=slug: print(f"  [{s}] invoice for {amt} sat not paid automatically", flush=True))
        preload = funder.take_stash(m["url"]) if (funder and mode == "nwc" and not free_only) else []
        wallet = None
        try:
            report, wallet = audit(m["url"], free_only=free_only, fund=m.get("fund", 64), wait=m.get("wait", 60),
                                   on_invoice=on_invoice, preload=preload, expect_payment=(mode == "nwc"),
                                   unit=m.get("unit"))
            if mode == "nwc" and funder is not None and not free_run and not held and not use_nwc:
                report["results"].append(Result(
                    "mint.funded", "Funding invoice paid", "04", Severity.INFO, Status.SKIP,
                    f"Not funded: funding stopped earlier in this run ({funder.stopped})", funded=True).to_dict())
            if held:
                report["results"].append(Result(
                    "mint.funded", "Funding invoice paid", "04", Severity.INFO, Status.SKIP,
                    f"Not funded: {held} sat from an earlier run are still waiting to be paid back from this mint "
                    "(its Lightning payment to NutCheck's wallet failed). Paid checks resume once they come back.",
                    funded=True).to_dict())
                report["payback_pending"] = held
            if funder and mode == "nwc" and not free_only:  # never pay a test mint's fake ecash into the real wallet
                report["funding"] = {"source": "nwc", "paid_in": paid[0], "funded": paid[0] > 0,
                                     "carried_in": sum(p.amount for p in preload), "unit": wallet.unit,
                                     **funder.pay_back(wallet, slug, can_melt=report.get("lightning_melt", True))}
            path = save_report(report, reports_dir)
            save_leftover(wallet, wallet_dir / f"{slug}.tokens")
        except Exception as e:  # noqa: BLE001  one mint must never stop the sweep or lose its ecash
            traceback.print_exc()
            note = f"{slug}: NutCheck crashed ({type(e).__name__}: {e})"
            if funder and mode == "nwc" and wallet is not None and wallet.proofs and funder.stash_dir:
                try:
                    note += f"; {wallet.balance} sat stashed in {funder.stash(wallet, slug).name}"
                except Exception as e2:  # noqa: BLE001
                    note += f"; could not stash {wallet.balance} sat ({e2})"
            print(f"ERR {slug:<40} {note}", flush=True)
            if funder:
                funder.alerts.append(note)
            crashed.append(slug)
            return
        fund_note = ""
        if report.get("funding"):
            f = report["funding"]
            fund_note = (f" [nwc: kept {f['kept']} {f.get('unit', 'sat')} for the next run (no Lightning melt)]"
                         if f.get("kept") else
                         f" [nwc: returned {f['returned']} of {f['leftover']} sat{'' if f['ok'] else ', PAY-BACK FAILED'}]")
        print(f"{report['grade']:<3} {slug:<40} {'partial ' if report['partial'] else ''}→ {path}{fund_note}", flush=True)

    todo = [m for m in cfg["mints"] if not a.only or mint_slug(m["url"]) in a.only]
    if funder:  # mints that have waited longest for paid checks go first, so a stop never starves the same ones
        todo.sort(key=lambda m: last_funded(reports_dir / mint_slug(m["url"])))
    if a.jobs > 1:  # each mint is a different server, so testing several at once doesn't load any one of them
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=a.jobs) as pool:
            list(pool.map(run_one, todo))
    else:
        for m in todo:
            run_one(m)
    if funder:
        print(f"NWC: paid out {funder.paid_out} sat, paid back {funder.paid_back} sat"
              + (f"; funding stopped: {funder.stopped}" if funder.stopped else ""))
        if funder.stopped:
            funder.alerts.append("funding stopped, so no further mints were funded in this run. "
                                 "Check the NWC wallet's balance and history.")
        from .funding import STUCK_REMINDER_WEEKDAY
        reminder = funder.stuck_reminder()
        if reminder:
            print(f"stash: {reminder}")
            if datetime.now(timezone.utc).weekday() == STUCK_REMINDER_WEEKDAY:
                funder.alerts.append(reminder)
        if a.funding_alerts:
            Path(a.funding_alerts).write_text("".join(f"Funding: {x}\n" for x in funder.alerts))
    if crashed:
        print(f"::warning::NutCheck crashed on {', '.join(crashed)}; the other mints were tested and saved")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "sweep":
        return cmd_sweep(argv[1:])
    if argv and argv[0] == "nostr":
        from .publish import main as nostr_main
        return nostr_main(argv[1:])
    if argv and argv[0] == "site":
        from .site import cmd_site
        return cmd_site(argv[1:])
    return cmd_check(argv)


if __name__ == "__main__":
    sys.exit(main())
