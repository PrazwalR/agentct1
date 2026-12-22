"""Tests for the x402 Payment Guard skill. Run: python3 -m pytest skills/tests -q"""

import base64
import importlib.util
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).parents[1] / "x402-payment-guard" / "scripts" / "payment_guard.py"
spec = importlib.util.spec_from_file_location("payment_guard", SCRIPT)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

SHOP = "0x" + "ab" * 20
OTHER = "0x" + "cd" * 20
BASE_USDC = guard.USDC["eip155:8453"]
OPEN = {"currency": "USDC", "limits": {"day": "10"}, "new_recipient": "allow"}


class Guard:
    """Runs commands in-process and returns (exit code, parsed or plain output)."""

    def __init__(self, folder, capsys):
        self.dir, self.capsys = folder, capsys

    def __call__(self, *args):
        code = guard.main(["--dir", str(self.dir), *map(str, args)])
        out = self.capsys.readouterr().out
        return code, (json.loads(out) if out.startswith("{") else out)

    def policy(self, policy, accept=True):
        (self.dir / "policy.json").write_text(json.dumps(policy))
        if accept:
            code, out = self("policy")
            assert code == 0, out
            code, out = self("accept", out.split("accept ")[1].split()[0], "--by", "Sam")
            assert code == 0, out
        return self

    def reserve(self, amount="1", to=SHOP, currency="USDC", *more):
        return self("reserve", "--amount", amount, "--currency", currency, "--to", to, "--for", "data", *more)

    def x402(self, body, *more, url="https://api.example.com/v1"):
        (self.dir / "402").write_text(body if isinstance(body, str) else json.dumps(body))
        return self("reserve", "--x402", self.dir / "402", "--url", url, "--for", "data", *more)

    def sql(self, statement):
        db = sqlite3.connect(self.dir / "ledger.sqlite")
        with db:
            db.execute(statement)
        db.close()


@pytest.fixture
def g(tmp_path, capsys):
    return Guard(tmp_path, capsys)


@pytest.fixture
def clock(monkeypatch):
    now = {"t": 1_800_000_000}
    # A stand-in for the module: patching time.time itself would freeze pytest too.
    real = guard.time
    fake = SimpleNamespace(time=lambda: now["t"], gmtime=real.gmtime, strftime=real.strftime)
    monkeypatch.setattr(guard, "time", fake)
    return now


# --- Policy ---


@pytest.mark.parametrize(
    "policy, says",
    [
        ([], "object"),
        ({"limits": {"day": "1"}}, "currency"),
        ({"currency": "USDC"}, "limits is missing"),
        ({"currency": "USDC", "limits": {}}, "without end"),
        ({"currency": "USDC", "limits": {"payment": "1"}}, "without end"),
        ({"currency": "USDC", "limits": {"dayly": "1"}}, "limits can be"),
        ({"currency": "USDC", "limits": {"day": "-1"}}, "plain number"),
        ({"currency": "USDC", "limits": {"day": "1e9"}}, "plain number"),
        ({"currency": "USDC", "limits": {"day": True}}, "plain number"),
        ({"currency": "USDC", "limits": {"day": float("nan")}}, "plain number"),
        ({**OPEN, "ask_abov": "1"}, "unknown setting"),
        ({**OPEN, "new_recipient": "maybe"}, "new_recipient"),
        ({**OPEN, "allowed_hosts": []}, "at least one"),
        ({**OPEN, "allowed_hosts": ["https://a.com/x"]}, "names such as"),
        ({**OPEN, "allowed_recipients": SHOP}, "at least one"),
        ({**OPEN, "max_payments_per_hour": "5"}, "whole number"),
        ({**OPEN, "tokens": [{"asset": "x"}]}, "each token"),
    ],
)
def test_a_mistake_in_the_policy_is_an_error(g, policy, says):
    g.policy(policy, accept=False)
    code, out = g("policy")
    assert code == 1 and says in out["reason"]


def test_nothing_is_allowed_before_a_policy_is_accepted(g):
    assert g.reserve()[0] == 1
    g.policy(OPEN, accept=False)
    code, out = g.reserve()
    assert code == 1 and "accepted" in out["reason"]
    assert g("accept", "00000000", "--by", "Sam")[0] == 1
    assert not (g.dir / "ledger.sqlite").exists()


def test_a_changed_policy_stops_payments_until_accepted_and_keeps_the_spending(g):
    g.policy(OPEN)
    assert g.reserve("9")[0] == 0
    looser = {**OPEN, "limits": {"day": "12"}}
    g.policy(looser, accept=False)
    code, out = g.reserve("1")
    assert code == 1 and "not what was accepted" in out["reason"]
    _, words = g("policy")
    assert "+ At most 12 USDC in any 24 hours." in words
    assert "- At most 10 USDC in any 24 hours." in words
    g.policy(looser)
    assert g.reserve("3")[0] == 0
    assert g.reserve("0.01")[0] == 2


# --- Limits ---


def test_limits_are_exact_and_blocked_payments_use_no_budget(g):
    g.policy({**OPEN, "limits": {"payment": 5, "day": 0.3}})
    assert g.reserve("0.1")[0] == 0
    assert g.reserve("0.200000000000000001")[0] == 2
    assert g.reserve("0.2")[0] == 0
    code, out = g.reserve("0.000001")
    assert code == 2 and out["left"] == {"day": "0"}
    assert "do not split" in out["next"]


@pytest.mark.parametrize("bad", ["0", "0.0", "-1", "1e3", "NaN", "1,5", "", " 1", "١"])
def test_odd_amounts_are_refused(g, bad):
    g.policy(OPEN)
    assert g("reserve", f"--amount={bad}", "--currency=USDC", "--to", SHOP, "--for", "x")[0] == 1


@pytest.mark.parametrize("window, seconds", [("hour", 3600), ("day", 86400), ("month", 30 * 86400)])
def test_a_window_frees_its_budget_when_it_has_passed(g, clock, window, seconds):
    g.policy({**OPEN, "limits": {window: "1"}})
    assert g.reserve()[0] == 0
    clock["t"] += seconds - 1
    assert g.reserve()[0] == 2
    clock["t"] += 1
    assert g.reserve()[0] == 0


def test_a_total_never_frees_and_the_clock_cannot_be_turned_back(g, clock):
    g.policy({**OPEN, "limits": {"total": "2", "hour": "1"}})
    assert g.reserve()[0] == 0
    clock["t"] -= 10 * 86400
    assert g.reserve()[0] == 2
    clock["t"] += 400 * 86400
    assert g.reserve()[0] == 0
    clock["t"] += 400 * 86400
    assert g.reserve()[0] == 2


def test_spending_while_the_clock_was_wrong_still_counts_once_it_is_right(g, clock):
    g.policy({**OPEN, "limits": {"day": "2"}})
    assert g.reserve()[0] == 0
    clock["t"] -= 10 * 86400
    assert g.reserve()[0] == 0
    clock["t"] += 10 * 86400
    assert g.reserve()[0] == 2


def test_payments_per_hour(g):
    g.policy({**OPEN, "max_payments_per_hour": 2})
    assert [g.reserve("0.1")[0] for _ in range(3)] == [0, 0, 2]


def test_other_currencies_are_blocked(g):
    g.policy(OPEN)
    code, out = g.reserve("0.01", SHOP, "EUR")
    assert code == 2 and "only covers USDC" in out["reasons"][0]


# --- Asking a person ---


def test_a_new_recipient_asks_until_one_payment_went_through(g):
    g.policy({**OPEN, "new_recipient": "ask"})
    code, out = g.reserve()
    assert code == 3 and "first payment" in out["reasons"][0]
    assert out["left"] == {"day": "10"}
    code, yes = g("approve", out["id"], "--by", "Sam")
    assert code == 0 and yes["left"] == {"day": "9"} and yes["payment"]["to"] == SHOP
    assert g.reserve()[0] == 3  # approved, but not known to have worked
    assert g("paid", out["id"], "--proof", "0x1")[0] == 0
    assert g.reserve("1", "0x" + "AB" * 20)[0] == 0
    assert g.reserve("1", OTHER)[0] == 3


def test_a_yes_does_not_raise_a_limit(g):
    g.policy({**OPEN, "ask_above": "5"})
    _, out = g.reserve("8")
    assert g.reserve("5")[0] == 0
    code, no = g("approve", out["id"], "--by", "Sam")
    assert code == 2 and "day limit" in no["reasons"][0]
    assert no["left"] == {"day": "5"}


def test_what_cannot_be_approved(g, clock):
    g.policy({**OPEN, "ask_above": "5"})
    _, asked = g.reserve("8")
    _, held = g.reserve("1")
    _, blocked = g.reserve("11")
    assert g("approve", held["id"], "--by", "Sam")[0] == 1
    assert g("approve", blocked["id"], "--by", "Sam")[0] == 1
    assert g("approve", "p-none", "--by", "Sam")[0] == 1
    clock["t"] += 86401
    code, out = g("approve", asked["id"], "--by", "Sam")
    assert code == 1 and "more than a day" in out["reason"]


def test_allowed_recipients_are_known_and_nobody_else_is_paid(g):
    g.policy({**OPEN, "new_recipient": "block", "allowed_recipients": [SHOP.upper().replace("0X", "0x")]})
    assert g.reserve()[0] == 0
    assert g.reserve("1", OTHER)[0] == 2


# --- After paying ---


def test_budget_comes_back_only_when_cancelled(g):
    g.policy(OPEN)
    _, a = g.reserve("10")
    assert g.reserve("1")[0] == 2  # no word about the first one, so it counts
    assert g("cancel", a["id"], "--reason", "connection refused")[1]["left"] == {"day": "10"}
    _, b = g.reserve("4")
    assert g("paid", b["id"], "--proof", "0x1")[1]["left"] == {"day": "6"}
    assert g("cancel", b["id"], "--reason", "x")[0] == 1
    assert g("paid", b["id"], "--proof", "0x1")[0] == 1


def test_money_that_left_without_a_yes_is_recorded_and_counts(g):
    g.policy(OPEN)
    _, blocked = g.reserve("11")
    code, out = g("paid", blocked["id"], "--proof", "0x9")
    assert code == 1 and "PAID ALTHOUGH BLOCKED" in out["result"]
    assert g.reserve("0.01")[0] == 2


# --- x402 ---


def v2(**changes):
    option = {"scheme": "exact", "network": "eip155:8453", "asset": BASE_USDC, "amount": "250000", "payTo": SHOP}
    return {"x402Version": 2, "resource": {"url": "https://evil.example"}, "accepts": [{**option, **changes}]}


def test_x402_version_2_as_json_and_as_a_header(g):
    g.policy(OPEN)
    code, out = g.x402(v2())
    assert code == 0 and out["payment"]["amount"] == "0.25" and out["payment"]["host"] == "api.example.com"
    exact = {"network": "eip155:8453", "asset": BASE_USDC.lower(), "units": "250000", "pay_to": SHOP, "option": 1}
    assert out["payment"]["pay_exactly"] == exact
    assert g.x402(base64.b64encode(json.dumps(v2()).encode()).decode() + "\n")[0] == 0


def test_x402_version_1(g):
    g.policy(OPEN)
    body = {"accepts": [{"network": "base", "asset": BASE_USDC, "maxAmountRequired": "1000000", "payTo": SHOP}]}
    code, out = g.x402(body)
    assert code == 0 and out["payment"]["amount"] == "1"


def test_x402_on_solana_where_letter_case_matters(g):
    network = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
    payee = "7dHbWXmci3dT8UFYWYZweBLXgycu7Y3iL6trKn1Y7ARj"
    g.policy({**OPEN, "allowed_recipients": [payee]})
    assert g.x402(v2(network=network, asset=guard.USDC[network], payTo=payee))[0] == 0
    assert g.x402(v2(network=network, asset=guard.USDC[network], payTo=payee.swapcase()))[0] != 0
    assert g.x402(v2(network=network, asset=guard.USDC[network].lower(), payTo=payee))[0] == 2


@pytest.mark.parametrize(
    "changes, exit_code",
    [
        ({"asset": OTHER, "symbol": "USDC", "extra": {"name": "USD Coin"}}, 2),  # only calls itself USDC
        ({"network": "eip155:84532"}, 2),  # the real address, on another network
        ({"network": "eip155:84532", "asset": guard.USDC_TEST["eip155:84532"]}, 2),  # test money
        ({"maxAmountRequired": "1"}, 1),  # two different amounts
        ({"amount": "-5"}, 1),
        ({"amount": "0"}, 1),
        ({"amount": "0x10"}, 1),
        ({"amount": 1.5}, 1),
        ({"amount": None}, 1),
        ({"payTo": "merchant"}, 1),
        ({"payTo": None}, 1),
        ({"network": 8453}, 1),
        ({"network": []}, 1),
    ],
)
def test_x402_tricks(g, changes, exit_code):
    g.policy(OPEN)
    assert g.x402(v2(**changes))[0] == exit_code


@pytest.mark.parametrize("body", ["", "{", "[]", "{}", '{"accepts": {}}', '{"accepts": []}', "%%%", "[" * 100_000])
def test_x402_rubbish(g, body):
    g.policy(OPEN)
    assert g.x402(body)[0] == 1


def test_x402_picks_the_option_the_policy_covers(g):
    g.policy(OPEN)
    body = v2()
    body["accepts"] = ["junk", v2(asset=OTHER)["accepts"][0], v2(amount="20000")["accepts"][0]]
    code, out = g.x402(body)
    assert code == 0 and out["payment"]["pay_exactly"]["option"] == 3
    assert g.x402(body, "--option", 2)[0] == 2
    assert g.x402(body, "--option", 1)[0] == 1
    assert g.x402(body, "--option", 9)[0] == 1


def test_a_token_the_person_added(g):
    token = {"network": "eip155:143", "asset": OTHER, "currency": "usdc", "decimals": 18}
    g.policy({**OPEN, "tokens": [token]})
    code, out = g.x402(v2(network="eip155:143", asset=OTHER, amount="1500000000000000000"))
    assert code == 0 and out["payment"]["amount"] == "1.5"


# --- Sites ---


@pytest.mark.parametrize(
    "url, exit_code",
    [
        ("https://api.example.com/v1", 0),
        ("https://API.Example.com./v1", 0),
        ("https://eu.api.example.com:8443/v1", 0),
        ("https://example.com", 2),
        ("https://notapi.example.com.evil.net", 2),
        ("https://evil-api.example.com", 2),
        ("https://evil.net/?x=api.example.com", 2),
        ("https://evil.net#@api.example.com", 2),
        ("https://api.example.com@evil.net", 1),
        ("https://evil.net\\@api.example.com", 1),
        ("https://evil.net\t.api.example.com", 1),
        ("https://\u0430pi.example.com", 1),
        ("https://%61pi.example.com", 1),
        ("ftp://api.example.com", 1),
        ("api.example.com", 1),
        ("https://[::1", 1),
    ],
)
def test_allowed_sites(g, url, exit_code):
    g.policy({**OPEN, "allowed_hosts": ["api.example.com"]})
    assert g.x402(v2(), url=url)[0] == exit_code


def test_with_allowed_sites_a_payment_must_name_its_site(g):
    g.policy({**OPEN, "allowed_hosts": ["api.example.com"]})
    assert g.reserve()[0] == 2
    assert g("reserve", "--x402", "-", "--for", "x")[0] == 1


# --- Log ---


@pytest.mark.parametrize(
    "attack",
    [
        """UPDATE events SET body = replace(body, '"amount": "9"', '"amount": "1"') WHERE seq = 2""",
        "UPDATE events SET time = 1000 WHERE seq = 2",
        "UPDATE events SET kind = 'blocked' WHERE seq = 2",
        "UPDATE events SET hash = 'x' WHERE seq = 2",
        "UPDATE events SET body = x'00' WHERE seq = 2",
        "UPDATE events SET time = 'soon' WHERE seq = 3",
        "DELETE FROM events WHERE seq = 2",
        "DELETE FROM events WHERE seq = 1",
        "INSERT INTO events VALUES (4, 1, 'cancelled', 'p-1', '{\"note\": \"\"}', 'x')",
        "INSERT INTO events SELECT seq + 2, time, kind, payment, body, hash FROM events WHERE seq = 2",
    ],
)
def test_an_edited_log_stops_everything(g, attack):
    g.policy(OPEN)
    _, held = g.reserve("9")
    g.reserve("1")
    g.sql(attack)
    for args in (["paid", held["id"], "--proof", "x"], ["cancel", held["id"], "--reason", "x"], ["verify"]):
        code, out = g(*args)
        assert code == 1 and "altered" in out["reason"], args
    assert g.reserve("0.1")[0] == 1
    assert g("status")[0] == 1
    code, out = g("log")
    assert code == 1 and "ALTERED" in out


def test_a_shortened_or_replaced_log_is_caught_by_a_noted_head(g):
    g.policy(OPEN)
    early = g.reserve("4")[1]["log_head"]
    late = g.reserve("5")[1]["log_head"]
    assert g("verify", "--expect", early)[0] == 0
    assert g("verify", "--expect", late)[0] == 0
    g.sql("DELETE FROM events WHERE seq = 3")
    assert g("verify")[0] == 0  # the known gap, which is why the head is worth noting
    assert g("verify", "--expect", early)[0] == 0
    assert g("verify", "--expect", late)[0] == 1
    (g.dir / "ledger.sqlite").unlink()
    assert g.reserve("4")[0] == 1  # a missing log does not mean a fresh budget
    code, out = g.policy(OPEN)("verify", "--expect", early)
    assert code == 1 and "replaced" in out["reason"]
    for bad in ("", "0:", "2", "2:", "x:y", "-1:abc", "99:0123456789abcdef"):
        assert g("verify", f"--expect={bad}")[0] == (0 if bad == "" else 1)


def test_a_file_that_is_not_a_log(g):
    g.policy(OPEN)
    (g.dir / "ledger.sqlite").write_bytes(b"not a database, not a database" * 100)
    assert g.reserve()[0] == 1


def test_the_report_cannot_be_broken_by_text_from_outside(g):
    g.policy(OPEN)
    g("reserve", "--amount=1", "--currency=USDC", "--to=a|b\n| x", "--for", "\x1b[2Jhi `|`\u202e\n# Title")
    _, held = g.reserve("2")
    g("paid", held["id"], "--proof", "0xabc")
    code, report = g("log")
    assert code == 0 and "- 1 paid: 2 USDC" in report and "- 1 held: 1 USDC" in report
    assert report.isascii() and "\x1b" not in report and "\n# Title" not in report
    row = next(line for line in report.splitlines() if "held" in line and line.startswith("|"))
    assert row.replace("\\|", "").count("|") == 9


def test_check_records_nothing(g):
    g.policy(OPEN)
    args = ("check", "--amount=1", "--currency=USDC", "--to", SHOP, "--for", "x")
    code, out = g(*args)
    assert code == 0 and out["log_head"].startswith("1:") and "reserve" in out["next"]


# --- As it is really used: separate processes ---


def test_parallel_processes_cannot_share_the_same_budget(g):
    g.policy({**OPEN, "limits": {"day": "3"}})
    command = [sys.executable, SCRIPT, "--dir", g.dir, "reserve", "--amount=1", "--currency=USDC", "--to", SHOP]
    for _ in range(3):
        runs = [subprocess.Popen([*command, "--for=x"], stdout=subprocess.PIPE) for _ in range(8)]
        for run in runs:
            run.communicate()
        assert sorted(run.returncode for run in runs) == [0, 0, 0, 2, 2, 2, 2, 2]
        for pid in g("status")[1]["open_payments"]:
            g("cancel", pid, "--reason", "next round")
    assert g("verify")[0] == 0


def test_every_failure_is_json_and_not_zero(tmp_path):
    for args in ([], ["nope"], ["reserve"], ["reserve", "--x402", "missing", "--url", "https://a.com", "--for", "x"]):
        run = subprocess.run([sys.executable, SCRIPT, "--dir", tmp_path, *args], capture_output=True, text=True, check=False)
        assert run.returncode == 1 and json.loads(run.stdout)["next"] == "Do not pay.", run
