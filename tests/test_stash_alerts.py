"""A stash that still can't be paid back is retried every funded run, but alerted only once a week."""
from nutcheck import funding
from nutcheck.client import MintError


class _Wallet:
    balance = 64


def _funder(monkeypatch, fail_with):
    f = funding.Funder(nwc=None, retry_waits=())

    def melt_back(wallet, label):
        raise fail_with
    monkeypatch.setattr(f, "_melt_back", melt_back)
    return f


def test_retried_stash_that_still_fails_raises_no_alert(monkeypatch):
    f = _funder(monkeypatch, MintError(400, {"code": 20004, "detail": "Payment failed"}))
    out = f.pay_back(_Wallet(), "mint.example", stash_on_failure=False)
    assert out["ok"] is False and "Payment failed" in out["why"]
    assert f.alerts == [] and f.stopped is None


def test_new_payback_failure_still_alerts(monkeypatch, tmp_path):
    f = _funder(monkeypatch, MintError(400, {"code": 20004, "detail": "Payment failed"}))
    f.stash_dir = tmp_path
    monkeypatch.setattr(f, "stash", lambda wallet, label: tmp_path / f"{label}.nutstash")
    f.pay_back(_Wallet(), "mint.example", stash_on_failure=True)
    assert f.stopped is None and len(f.alerts) == 1 and "Payment failed" in f.alerts[0]


def test_stuck_reminder_sums_up_stashes():
    f = funding.Funder(nwc=None)
    assert f.stuck_reminder() is None
    f.stuck = [{"file": "a", "mint": "https://mint.a", "amount": 64, "created": "2026-11-23T03:27:08+00:00", "why": ""},
               {"file": "b", "mint": "https://mint.b", "amount": 51, "created": "2026-11-23T03:28:15+00:00", "why": ""}]
    line = f.stuck_reminder()
    assert "2 stash(es), 115 sat" in line and "mint.a 64 sat since 2026-11-23" in line and "weekly" in line
