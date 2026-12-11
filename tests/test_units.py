"""Mints that don't sell sats, or never pay out over Lightning (issue #3, e.g. mint.hashu.io: unit tih, melts only
to hashrate). NutCheck must test them in their own unit, call the Lightning melt checks not applicable, test
NUT-20 on the funding quote instead, and keep their leftovers for the next run rather than trying to melt them.

The end-to-end tests need the local stack (see README): the naughty proxy on :3339 in front of a sat mint, and a
second FakeWallet mint on :3348 whose only keyset is usd (run/mint2.env).
"""
import httpx
import pytest

from nutcheck import checks_free, checks_funded, funding
from nutcheck.bolt11 import invoice_msat, invoice_sat
from nutcheck.cli import audit
from nutcheck.client import MintClient
from nutcheck.grade import grade
from nutcheck.wallet import Keyset, Wallet

PROXY = "http://127.0.0.1:3339"
USD_MINT = "http://127.0.0.1:3348"

HASHU_INFO = {"nuts": {  # mint.hashu.io's info page on 7 Dec 2026, trimmed
    "4": {"methods": [{"method": "bolt11", "unit": "tih", "min_amount": 1024, "max_amount": 4294967296}]},
    "5": {"methods": [{"method": "hashrate", "unit": "tih", "min_amount": 1024},
                      {"method": "epoch", "unit": "tih", "min_amount": 1}]},
    "20": {"supported": True}}}


def _wallet(*units, active=True):
    w = Wallet(MintClient("https://mint.example"), auto_unit=True)
    for i, u in enumerate(units):
        w.keysets[f"0{i}"] = Keyset(id=f"0{i}", unit=u, active=active, input_fee_ppk=0, keys={})
    return w


# ---- choosing the unit --------------------------------------------------------------------------

def test_sat_is_preferred_when_the_mint_has_it():
    assert _wallet("usd", "sat").choose_unit({"nuts": {"4": {"methods": [
        {"method": "bolt11", "unit": "usd"}, {"method": "bolt11", "unit": "sat"}]}}}) == "sat"


def test_a_mint_without_sat_is_tested_in_its_lightning_unit():
    assert _wallet("tih").choose_unit(HASHU_INFO) == "tih"
    # an inactive sat keyset doesn't count; the unit Lightning issues wins over one it doesn't
    w = _wallet("thh", "tih")
    w.keysets["old"] = Keyset(id="old", unit="sat", active=False, input_fee_ppk=0, keys={})
    assert w.choose_unit(HASHU_INFO) == "tih"


def test_no_active_keyset_keeps_the_default():
    assert _wallet("tih", active=False).choose_unit(HASHU_INFO) == "sat"


# ---- Lightning melt or not ----------------------------------------------------------------------

def test_lightning_melt_is_read_from_nut05():
    assert checks_funded.lightning_melt(HASHU_INFO, "tih") is False
    assert checks_funded.lightning_melt({"nuts": {"5": {"methods": [{"method": "bolt11", "unit": "sat"}]}}}, "sat")
    assert not checks_funded.lightning_melt({"nuts": {"5": {"methods": [{"method": "bolt11", "unit": "sat"}]}}}, "usd")
    # a mint that lists no methods at all is assumed to melt over Lightning, as before
    assert checks_funded.lightning_melt({"nuts": {"5": {"disabled": False}}}, "sat")
    assert checks_funded.lightning_melt({"nuts": {}}, "sat")


# ---- invoice amounts ----------------------------------------------------------------------------

def test_invoice_amounts():
    assert invoice_sat("lnbc640n1pxyz") == 64
    assert invoice_sat("lnbc2500u1pvjluez") == 250_000
    assert invoice_msat("lnbc6000p1qqq") == 600 and invoice_sat("lnbc6000p1qqq") == 1  # 1,024 tih ≈ 600 msat
    assert invoice_sat("LIGHTNING:LNBC10N1QQQ") == 1
    assert invoice_sat("lnbcrt1500n1qqq") == 150
    assert invoice_sat("lnbc1pvjluez") is None  # no amount
    assert invoice_sat("not an invoice") is None


class _NWC:
    def __init__(self):
        self.paid = []

    def pay_invoice(self, invoice):
        self.paid.append(invoice)
        return {"fees_paid": 0}


def test_the_cap_counts_the_sats_an_invoice_costs_not_the_quote_amount():
    f = funding.Funder(_NWC(), max_sat_per_run=10)
    assert f.pay("lnbc6000p1qqq", 1088) == 1  # a 1,088 tih quote costing 600 msat
    assert f.paid_out == 1
    with pytest.raises(funding.FundingStopped, match="cap"):
        f.pay("lnbc100n1qqq", 1)  # 10 sat, although the quote says 1


# ---- leftovers on a mint that can't melt --------------------------------------------------------

class _LeftoverWallet:
    unit, balance, proofs = "tih", 1088, []

    class client:
        url = "https://mint.hashu.io"


def test_leftover_is_kept_not_melted(monkeypatch, tmp_path):
    f = funding.Funder(nwc=None, stash_dir=tmp_path)
    monkeypatch.setattr(f, "_melt_back", lambda *a: pytest.fail("must not melt on a mint without Lightning melt"))
    kept = []
    monkeypatch.setattr(f, "stash", lambda wallet, label, keep=False: kept.append(keep) or tmp_path / "x.nutstash")
    out = f.pay_back(_LeftoverWallet(), "mint.hashu.io", can_melt=False)
    assert out["ok"] and out["kept"] == 1088 and out["returned"] == 0
    assert kept == [True] and f.alerts == [] and f.stopped is None


def test_kept_stash_neither_blocks_funding_nor_counts_as_stuck(monkeypatch, tmp_path):
    f = funding.Funder(nwc=None, stash_dir=tmp_path)
    monkeypatch.setattr(f, "_key", lambda: b"k" * 32)
    w = _LeftoverWallet()
    w.proofs = []
    f.stash(w, "mint.hashu.io", keep=True)
    assert f.pending("https://mint.hashu.io") == 0  # funded again next run
    monkeypatch.setattr(f, "_open", lambda path: pytest.fail("recover() must leave kept ecash alone"))
    assert f.recover() == [] and f.stuck == [] and f.stuck_reminder() is None
    assert len(list(tmp_path.glob("*.nutstash"))) == 1  # still there for take_stash() in the mint's next run


# ---- end to end ---------------------------------------------------------------------------------

def _up(url, path="/v1/info"):
    try:
        return httpx.get(url + path, timeout=2).status_code == 200
    except httpx.HTTPError:
        return False


@pytest.mark.skipif(not _up(PROXY, "/__naughty"), reason="naughty proxy not running on :3339")
@pytest.mark.parametrize("extra", [[], ["quote_lock_ignore"]])
def test_mint_without_lightning_melt(extra):
    httpx.post(PROXY + "/__naughty", json={"modes": ["no_ln_melt", *extra]})
    try:
        c = MintClient(PROXY)
        w = Wallet(c)
        res, info = checks_free.run(c, w)
        res += checks_funded.run(c, w, info, 64, 10, lambda *a: None)
    finally:
        httpx.post(PROXY + "/__naughty", json={"modes": []})
    by_id = {r.id: r for r in res}
    for cid in ("melt.pays", "melt.fee_return"):
        assert by_id[cid].status.value == "skip" and by_id[cid].evidence.get("not_applicable"), cid
        assert "voucher (sat)" in by_id[cid].summary
    assert by_id["mint.issue"].status.value == "pass"
    if extra:  # the lock is now tested on the funding quote, so ignoring it is still caught
        assert by_id["mint.quote_lock"].status.value == "fail"
        assert grade(res)["grade"] == "C"
    else:
        assert by_id["mint.quote_lock"].status.value == "pass"
        assert not [r.id for r in res if r.status.value in ("fail", "warn", "error")]
        g = grade(res)
        assert g["grade"] == "A" and not g["partial"]


@pytest.mark.skipif(not _up(USD_MINT), reason="usd-only test mint not running on :3348")
def test_mint_without_a_sat_keyset_is_tested_in_its_own_unit():
    report, wallet = audit(USD_MINT, fund=64, wait=10)
    assert report["unit"] == "usd" and wallet.unit == "usd"
    assert report["lightning_melt"] is True
    statuses = {r["id"]: r["status"] for r in report["results"]}
    assert statuses["swap.rejects_forgery"] == "pass"
    assert statuses["mint.issue"] == "pass" and statuses["melt.fee_return"] == "pass"
    assert not [i for i, s in statuses.items() if s in ("fail", "error")]
    assert report["grade"] == "A" and not report["partial"]
    assert report["spent_sat"] > 0  # in usd cents here, which the mint page labels with the unit
