#!/usr/bin/env python3
"""x402 Payment Guard: allow, ask or block before an AI agent pays, with a log.

One file, Python 3.9 or newer, standard library only. It never uses the network, a wallet,
a key or an environment variable, and it cannot pay. It works in one folder (--dir):

  policy.json    the limits, which a person reads and accepts
  ledger.sqlite  every decision and payment, each event chained to the one before it

Exit codes: 0 allowed or done, 1 error, 2 blocked, 3 ask a person. Pay only on 0.

Part of agentctl by Prazwal Ratti. MIT licence.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import sys
import time
from decimal import Decimal, getcontext
from urllib.parse import urlsplit

getcontext().prec = 60  # exact for every amount AMOUNT accepts
AMOUNT = re.compile(r"[0-9]{1,18}(\.[0-9]{1,18})?")
DAY = 86400
WINDOWS = {"hour": 3600, "day": DAY, "month": 30 * DAY, "total": None}

# The seller names the token, so only these contracts count as USDC. A token that merely
# calls itself USDC is refused. Test money has its own name: it must not share a real limit.
USDC = {
    "eip155:8453": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "eip155:1": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    "eip155:137": "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
    "eip155:42161": "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    "eip155:43114": "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E",
    "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
}
USDC_TEST = {
    "eip155:84532": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    "eip155:11155111": "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238",
    "eip155:80002": "0x41E94Eb019C0762f9Bfcf9Fb1E58725BfB0e7582",
    "eip155:421614": "0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d",
    "eip155:43113": "0x5425890298aed601595a70AB815c96711a31Bc65",
    "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1": "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
}
# Network names used by x402 version 1.
NETWORKS = {
    "base": "eip155:8453",
    "base-sepolia": "eip155:84532",
    "ethereum": "eip155:1",
    "sepolia": "eip155:11155111",
    "polygon": "eip155:137",
    "polygon-amoy": "eip155:80002",
    "avalanche": "eip155:43114",
    "avalanche-fuji": "eip155:43113",
    "solana": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    "solana-devnet": "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
}


class Refuse(Exception):
    """The guard cannot give an answer, so the payment must not happen."""


# --- Reading input -------------------------------------------------------------------


def amount(value, what):
    if isinstance(value, bool) or not AMOUNT.fullmatch(str(value)):
        raise Refuse(f"{what} must be a plain number such as 0.50")
    return Decimal(str(value))


def plain(value):
    return format(value.normalize(), "f")


def address(value):
    """EVM addresses are the same in any letter case. Solana addresses and names are not."""
    value = value.strip()
    return value.lower() if re.fullmatch(r"0x[0-9a-fA-F]{40}", value) else value


def host_of(url):
    """The server a URL points to. Anything two programs could read differently is refused."""
    parts = urlsplit(url)
    host = (parts.hostname or "").rstrip(".")
    odd = re.search(r"[\\\s\x00-\x1f]", url) or "@" in parts.netloc
    if odd or parts.scheme not in ("http", "https") or not re.fullmatch(r"[a-z0-9.-]+", host):
        raise Refuse("--url must be a normal http or https address, without a user name")
    return host


def tokens(policy):
    known = {}
    for t in policy.get("tokens", []):
        known[t["network"], address(t["asset"])] = (t["currency"], t["decimals"])
    for name, table in (("USDC", USDC), ("USDC-TEST", USDC_TEST)):
        for network, asset in table.items():
            known[network, address(asset)] = (name, 6)
    return known


def read_x402(source, wanted, policy):
    """Turn a 402 response (its JSON, or the PAYMENT-REQUIRED header) into a payment."""
    if source == "-":
        raw = sys.stdin.read(200_000)
    else:
        with open(source, encoding="utf-8") as f:
            raw = f.read(200_000)
    raw = raw.strip()
    try:
        # x402 version 2 sends this JSON as base64 in a header. It is data, never run.
        data = json.loads(raw if raw.startswith("{") else base64.b64decode(raw, validate=True))
        options = data["accepts"]
        if not isinstance(options, list) or not options:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise Refuse("this is not an x402 payment request with an 'accepts' list") from None

    def read(option):
        # Version 1 says maxAmountRequired, version 2 says amount. Both, differing, is a trick.
        units = {str(option[k]) for k in ("amount", "maxAmountRequired") if k in option}
        network = NETWORKS.get(option["network"], option["network"])
        to, asset = address(option["payTo"]), address(option["asset"])
        shape = r"0x[0-9a-f]{40}" if network.startswith("eip155:") else r"[1-9A-HJ-NP-Za-km-z]{32,44}"
        units = units.pop() if len(units) == 1 else ""
        if not re.fullmatch(r"[0-9]{1,30}", units) or not re.fullmatch(shape, to):
            raise ValueError
        currency, decimals = tokens(policy).get((network, asset), (None, 0))
        return {
            "amount": plain(Decimal(units).scaleb(-decimals)),
            "currency": currency or f"unknown token {asset}",
            "to": to,
            "pay_exactly": {"network": network, "asset": asset, "units": units, "pay_to": to},
        }

    readable = {}
    for number, option in enumerate(options, 1):
        try:
            readable[number] = read(option)
        except (ValueError, KeyError, TypeError, AttributeError):
            pass
    ours = [n for n, p in readable.items() if p["currency"] == policy["currency"]]
    number = wanted or next(iter(ours or readable), None)
    if number not in readable:
        raise Refuse("no payment option here can be read")
    readable[number]["pay_exactly"]["option"] = number
    return readable[number]


def read_payment(args, policy):
    host = host_of(args.url) if args.url else None
    if args.x402:
        if not host:
            raise Refuse("--x402 also needs --url, the address you requested")
        p = read_x402(args.x402, args.option, policy)
    else:
        if not (args.amount and args.currency and args.to):
            raise Refuse("give --x402 and --url, or --amount, --currency and --to")
        p = {"amount": args.amount, "currency": args.currency.strip().upper(), "to": address(args.to)}
    p["amount"] = plain(amount(p["amount"], "amount"))
    if p["amount"] == "0" or not p["to"]:
        raise Refuse("a payment needs an amount above zero and a recipient")
    return {**p, "host": host, "for": args.purpose[:200]}


# --- Policy --------------------------------------------------------------------------


def parse_policy(path):
    """Read policy.json strictly: a misspelled rule must be an error, not a missing limit."""
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f, parse_float=str)
    except FileNotFoundError:
        raise Refuse(f"no policy at {os.path.abspath(path)}") from None
    except ValueError as e:
        raise Refuse(f"policy.json is not valid JSON: {e}") from None

    def need(ok, message):
        if not ok:
            raise Refuse(f"policy.json: {message}")

    known = {
        "currency", "limits", "ask_above", "max_payments_per_hour", "new_recipient",
        "allowed_recipients", "allowed_hosts", "tokens",
    }  # fmt: skip
    need(isinstance(raw, dict), "must be an object")
    need(not set(raw) - known, f"unknown setting {sorted(set(raw) - known)}")
    need(isinstance(raw.get("currency"), str) and raw["currency"].strip(), "currency is missing")
    limits = raw.get("limits")
    need(isinstance(limits, dict), "limits is missing")
    need(not set(limits) - {"payment", *WINDOWS}, f"limits can be: payment, {', '.join(WINDOWS)}")
    need(
        set(limits) & set(WINDOWS),
        "limits needs an hour, day, month or total, or spending adds up without end",
    )
    p = {
        "currency": raw["currency"].strip().upper(),
        "limits": {k: plain(amount(v, f"limits.{k}")) for k, v in limits.items()},
        "new_recipient": raw.get("new_recipient", "ask"),
    }
    need(p["new_recipient"] in ("ask", "allow", "block"), "new_recipient is ask, allow or block")
    if "ask_above" in raw:
        p["ask_above"] = plain(amount(raw["ask_above"], "ask_above"))
    if "max_payments_per_hour" in raw:
        p["max_payments_per_hour"] = n = raw["max_payments_per_hour"]
        need(type(n) is int and n >= 0, "max_payments_per_hour is a whole number")
    for key in ("allowed_recipients", "allowed_hosts"):
        if key in raw:
            entries = raw[key]
            ok = (
                isinstance(entries, list)
                and entries
                and all(isinstance(e, str) and e.strip() for e in entries)
            )
            need(ok, f"{key} must list at least one, or be left out")
            p[key] = [address(e) if key == "allowed_recipients" else e.strip().lower() for e in entries]
    for host in p.get("allowed_hosts", []):
        need(
            re.fullmatch(r"[a-z0-9.-]+", host),
            f"allowed_hosts takes names such as api.example.com, not {host!r}",
        )
    if "tokens" in raw:
        need(isinstance(raw["tokens"], list), "tokens must be a list")
        for t in raw["tokens"]:
            ok = isinstance(t, dict) and set(t) == {"network", "asset", "currency", "decimals"}
            ok = ok and all(isinstance(t[k], str) and t[k] for k in ("network", "asset", "currency"))
            ok = ok and type(t["decimals"]) is int and 0 <= t["decimals"] <= 18
            need(ok, "each token needs network, asset, currency and decimals (0 to 18)")
        p["tokens"] = [{**t, "currency": t["currency"].strip().upper()} for t in raw["tokens"]]
    return p


def in_words(p):
    c = p["currency"]
    lines = [f"Only {c} payments. Any other currency is blocked."]
    names = {"payment": "in one payment", "hour": "in any hour", "day": "in any 24 hours",
             "month": "in any 30 days", "total": "in total, ever"}  # fmt: skip
    lines += [f"At most {p['limits'][k]} {c} {names[k]}." for k in names if k in p["limits"]]
    if "ask_above" in p:
        lines.append(f"Ask a person above {p['ask_above']} {c}.")
    if "max_payments_per_hour" in p:
        lines.append(f"At most {p['max_payments_per_hour']} payments in any hour.")
    first = {"ask": "Ask a person", "allow": "Do not ask", "block": "Block"}[p["new_recipient"]]
    lines.append(f"{first} the first time someone is paid.")
    if "allowed_recipients" in p:
        lines.append(f"Only pay: {', '.join(p['allowed_recipients'])}.")
    if "allowed_hosts" in p:
        lines.append(f"Only pay for these sites and their subdomains: {', '.join(p['allowed_hosts'])}.")
    for t in p.get("tokens", []):
        lines.append(f"Count {t['asset']} on {t['network']} as {t['currency']} ({t['decimals']} decimals).")
    return lines


def code_of(policy):
    return hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()[:8]


def spent(payments, window, now):
    """Paid or held in a window. A payment nobody reported on stays counted as spent."""
    age = WINDOWS[window]
    live = [p for p in payments.values() if p["status"] in ("held", "paid")]
    return [Decimal(p["amount"]) for p in live if age is None or p["time"] > now - age]


def decide(policy, payments, p, now):
    """Return (reasons to block, reasons to ask a person)."""
    block, ask = [], []
    value, c = Decimal(p["amount"]), policy["currency"]
    if p["currency"] != c:
        return [f"payment is in {p['currency']}, but the policy only covers {c}"], []
    for window, limit in policy["limits"].items():
        used = Decimal(0) if window == "payment" else sum(spent(payments, window, now), Decimal(0))
        if used + value > Decimal(limit):
            before = f"{plain(used)} already used + " if window != "payment" else ""
            block.append(f"{window} limit: {before}{p['amount']} is over {limit} {c}")
    most = policy.get("max_payments_per_hour")
    if most is not None and len(spent(payments, "hour", now)) + 1 > most:
        block.append(f"already {most} payments in the last hour")
    allowed = policy.get("allowed_recipients")
    if allowed and p["to"] not in allowed:
        block.append(f"{p['to']} is not an allowed recipient")
    hosts = policy.get("allowed_hosts")
    if hosts and not any(p["host"] == h or (p["host"] or "").endswith("." + h) for h in hosts):
        block.append(f"{p['host'] or 'a payment without --url'} is not an allowed site")
    known = {q["to"] for q in payments.values() if q["status"] == "paid"} | set(allowed or [])
    if p["to"] not in known and policy["new_recipient"] != "allow":
        (block if policy["new_recipient"] == "block" else ask).append(f"first payment to {p['to']}")
    if "ask_above" in policy and value > Decimal(policy["ask_above"]):
        ask.append(f"{p['amount']} is above {policy['ask_above']} {c}")
    return block, ask


# --- Ledger --------------------------------------------------------------------------


class Ledger:
    """Append-only events. State is always rebuilt from them, checking the chain on the way."""

    db = None  # one per process; main() closes it, which also gives up the lock

    def __init__(self, folder, create=False):
        path = os.path.join(folder, "ledger.sqlite")
        self.fresh = not os.path.exists(path)
        if self.fresh:
            if not create:
                raise Refuse("no policy has been accepted here yet: run 'policy', then 'accept'")
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        Ledger.db = sqlite3.connect(path, timeout=30, isolation_level=None)
        self.db.execute("BEGIN IMMEDIATE")  # one guard at a time, so no budget is used twice
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, time INTEGER,"
            " kind TEXT, payment TEXT, body TEXT, hash TEXT)"
        )
        self.load()

    @staticmethod
    def link(before, event):
        return hashlib.sha256(json.dumps([before, *event], default=repr).encode()).hexdigest()

    def load(self):
        self.problem = self.policy = None
        self.accepted, self.payments, self.heads = [], {}, [""]
        self.time = 0
        for *event, found in self.db.execute("SELECT * FROM events ORDER BY seq"):
            seq, at, kind, pid, body = event
            try:
                if seq != len(self.heads) or found != self.link(self.heads[-1], event):
                    raise ValueError
                self.apply(at, kind, pid, json.loads(body))
            except (ValueError, KeyError, TypeError, AttributeError):
                self.problem = self.problem or f"event {seq} was changed, or one before it is gone"
            self.time = max(self.time, at if type(at) is int else 0)
            self.heads.append(str(found))

    def apply(self, at, kind, pid, body):
        if kind == "policy":
            self.policy = body["policy"]
            self.accepted.append((at, body["by"]))
        elif kind in ("held", "waiting", "blocked"):
            self.payments[pid] = {**body, "status": kind, "time": at}
        else:  # approved, paid or cancelled
            p = self.payments[pid]
            note = "; ".join(filter(None, [p["note"], body["note"]]))
            p.update(status="held" if kind == "approved" else kind, time=at, note=note)

    def now(self):
        return max(int(time.time()), self.time)  # setting the clock back frees no budget

    def add(self, kind, pid, body):
        event = (len(self.heads), self.now(), kind, pid, json.dumps(body, sort_keys=True))
        row = (*event, self.link(self.heads[-1], event))
        self.db.execute("INSERT INTO events VALUES (?,?,?,?,?,?)", row)
        self.load()
        self.db.execute("COMMIT")  # before anyone is told the answer

    def mark(self):
        return f"{len(self.heads) - 1}:{self.heads[-1][:16]}"

    def left(self):
        limits = self.policy["limits"] if self.policy else {}
        used = {w: sum(spent(self.payments, w, self.now()), Decimal(0)) for w in limits if w != "payment"}
        return {w: plain(max(Decimal(limits[w]) - u, Decimal(0))) for w, u in used.items()}


# --- Commands ------------------------------------------------------------------------


PAY = "Pay exactly this, once. Then run: paid {} --proof TRANSACTION"


def show(value):
    """Text for a terminal or a Markdown table: no control characters, no broken cells."""
    return json.dumps(str(value))[1:-1].replace("|", "\\|").replace("`", "'")


def when(seconds):
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(seconds))


def answer(ledger, code, **fields):
    print(json.dumps({**fields, "left": ledger.left(), "log_head": ledger.mark()}, indent=2))
    return code


def sound(ledger):
    if ledger.problem:
        raise Refuse(
            f"the log was altered: {ledger.problem}. Stop and tell a person. To go on, they can keep "
            "ledger.sqlite somewhere as evidence and accept the policy again, which starts an empty log"
        )
    return ledger


def in_force(args, policy):
    ledger = sound(Ledger(args.dir))
    if ledger.policy != policy:
        raise Refuse("policy.json is not what was accepted: run 'policy', show it to a person, then 'accept'")
    return ledger


def cmd_policy(args, path):
    policy, old = parse_policy(path), []
    if os.path.exists(os.path.join(args.dir, "ledger.sqlite")):
        accepted = Ledger(args.dir).policy
        old = in_words(accepted) if accepted else []
        if accepted == policy:
            print("This policy is in force:\n")
    new = in_words(policy)
    for line in new:
        print(("+ " if old and line not in old else "  ") + show(line))
    for line in old:
        if line not in new:
            print("- " + show(line))
    print(f"\nOnly after a person agrees to exactly this: accept {code_of(policy)} --by NAME")
    return 0


def cmd_accept(args, path):
    policy = parse_policy(path)
    if args.code != code_of(policy):
        raise Refuse("that code is not for the current policy.json: run 'policy' and show it again")
    ledger = sound(Ledger(args.dir, create=True))
    ledger.add("policy", "", {"policy": policy, "by": args.by})
    note = (
        "New, empty log: nothing spent before now counts."
        if ledger.fresh
        else "Earlier spending still counts."
    )
    return answer(ledger, 0, result="policy accepted", note=note)


def cmd_check(args, path):
    policy = parse_policy(path)
    payment = read_payment(args, policy)  # before the lock: it may wait for input
    ledger = in_force(args, policy)
    block, ask = decide(policy, ledger.payments, payment, ledger.now())
    verdict = "block" if block else "ask" if ask else "allow"
    result = {"verdict": verdict, "reasons": block + ask, "payment": payment}
    if args.command == "check":
        result["next"] = "This was only a check. Run 'reserve' before paying."
    else:
        pid = result["id"] = "p-" + secrets.token_hex(4)
        status = {"allow": "held", "ask": "waiting", "block": "blocked"}[verdict]
        ledger.add(status, pid, {**payment, "note": "; ".join(block + ask)})
        result["next"] = {
            "allow": PAY.format(pid),
            "ask": f"Do not pay; no budget is held yet. Show a person. Only if they say yes: approve {pid} --by NAME",
            "block": "Do not pay, and do not split or reword the payment. Tell the person why.",
        }[verdict]
    return answer(ledger, {"allow": 0, "ask": 3, "block": 2}[verdict], **result)


def find(ledger, pid):
    if pid not in ledger.payments:
        raise Refuse(f"no payment {pid} in this log")
    return ledger.payments[pid]


def cmd_approve(args, path):
    policy = parse_policy(path)
    ledger = in_force(args, policy)
    p = find(ledger, args.id)
    if p["status"] != "waiting":
        raise Refuse(f"{args.id} is {p['status']}, so there is nothing to approve")
    if ledger.now() - p["time"] > DAY:
        raise Refuse("this was asked more than a day ago: run 'reserve' again")
    block, _ = decide(policy, ledger.payments, p, ledger.now())
    if block:  # a yes answers the question asked; it does not raise a limit
        return answer(ledger, 2, verdict="block", id=args.id, reasons=block, next="Do not pay.")
    payment = {k: v for k, v in p.items() if k not in ("status", "time", "note")}
    ledger.add("approved", args.id, {"note": f"approved by {args.by}"})
    return answer(ledger, 0, verdict="allow", id=args.id, payment=payment, next=PAY.format(args.id))


def cmd_paid(args, path):
    ledger = sound(Ledger(args.dir))
    status = find(ledger, args.id)["status"]
    if status == "paid":
        raise Refuse(f"{args.id} is already recorded as paid")
    # If money left without a yes, the log has to say so, and it counts all the same.
    warning = "" if status == "held" else f"PAID ALTHOUGH {status.upper()}; "
    ledger.add("paid", args.id, {"note": f"{warning}proof: {args.proof}"})
    return answer(ledger, 1 if warning else 0, result=f"{warning}recorded as paid", id=args.id)


def cmd_cancel(args, path):
    ledger = sound(Ledger(args.dir))
    status = find(ledger, args.id)["status"]
    if status not in ("held", "waiting"):
        raise Refuse(f"{args.id} is {status}, so it cannot be cancelled")
    ledger.add("cancelled", args.id, {"note": f"cancelled: {args.reason}"})
    return answer(ledger, 0, result="cancelled, budget given back", id=args.id)


def cmd_status(args, path):
    ledger = Ledger(args.dir)
    still_open = {
        pid: f"{p['status']}: {p['amount']} {p['currency']} to {p['to']}"
        for pid, p in ledger.payments.items()
        if p["status"] in ("held", "waiting")
    }
    log = f"ALTERED: {ledger.problem}" if ledger.problem else "intact"
    return answer(ledger, 1 if ledger.problem else 0, log=log, open_payments=still_open)


def cmd_log(args, path):
    ledger = Ledger(args.dir)
    print(f"Log {show(ledger.mark())}: {'ALTERED, ' + ledger.problem if ledger.problem else 'intact'}\n")
    for at, by in ledger.accepted:
        print(f"- {when(at)}: policy accepted by {show(by)}")
    totals = {}
    for p in ledger.payments.values():
        totals.setdefault((p["status"], p["currency"]), []).append(Decimal(p["amount"]))
    for (status, currency), amounts in sorted(totals.items()):
        print(f"- {len(amounts)} {status}: {plain(sum(amounts))} {show(currency)}")
    print("\n| Time (UTC) | ID | Result | Amount | To | Site | For | Note |\n|" + " --- |" * 8)
    for pid, p in list(ledger.payments.items())[-args.limit :]:
        value = f"{p['amount']} {p['currency']}"
        cells = (when(p["time"]), pid, p["status"], value, p["to"], p["host"] or "", p["for"], p["note"])
        print("| " + " | ".join(show(c) for c in cells) + " |")
    return 1 if ledger.problem else 0


def cmd_verify(args, path):
    ledger = sound(Ledger(args.dir))
    if args.expect:
        seq, _, head = args.expect.partition(":")
        known = ledger.heads[int(seq)][:16] if seq.isdigit() and int(seq) < len(ledger.heads) else None
        if not head or head != known:
            raise Refuse(f"the log does not contain {args.expect}: it was replaced or cut back")
    print(f"Log intact: {len(ledger.heads) - 1} events, head {ledger.mark()}")
    return 0


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Refuse(message)


def build_parser():
    top = Parser(description=__doc__.split("\n")[0])
    top.add_argument("--dir", default=".payment-guard", help="folder with policy.json and the log")
    sub = top.add_subparsers(dest="command", required=True)

    def command(name, run, text, *arguments):
        c = sub.add_parser(name, help=text, description=text)
        c.set_defaults(run=run)
        for flag, options in arguments:
            c.add_argument(flag, **options)

    must, pid = {"required": True}, ("id", {})
    payment = [
        (
            "--x402",
            {"metavar": "FILE", "help": "402 response body or PAYMENT-REQUIRED header; - reads stdin"},
        ),
        ("--url", {"help": "the address you requested"}),
        ("--option", {"type": int, "help": "which entry of 'accepts', from 1"}),
        ("--amount", {"help": "for a payment that is not x402"}),
        ("--currency", {}),
        ("--to", {"help": "who is paid"}),
        ("--for", {"dest": "purpose", "required": True, "help": "what the payment is for"}),
    ]
    command("policy", cmd_policy, "show policy.json in plain words")
    command(
        "accept", cmd_accept, "put policy.json in force after a person agreed", ("code", {}), ("--by", must)
    )
    command("check", cmd_check, "say what would happen, and record nothing", *payment)
    command("reserve", cmd_check, "decide and hold the budget, before paying", *payment)
    command("approve", cmd_approve, "a person said yes to a waiting payment", pid, ("--by", must))
    command("paid", cmd_paid, "the payment was made", pid, ("--proof", must))
    command(
        "cancel", cmd_cancel, "nothing was signed or sent, so give the budget back", pid, ("--reason", must)
    )
    command("status", cmd_status, "what is left and what is open")
    command("log", cmd_log, "the report, as Markdown", ("--limit", {"type": int, "default": 100}))
    command(
        "verify",
        cmd_verify,
        "check that nobody altered the log",
        ("--expect", {"help": "a log_head noted earlier"}),
    )
    return top


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        return args.run(args, os.path.join(args.dir, "policy.json"))
    except Exception as e:  # whatever went wrong, the answer is no
        print(json.dumps({"verdict": "error", "reason": str(e) or repr(e), "next": "Do not pay."}, indent=2))
        return 1
    finally:
        if Ledger.db:
            Ledger.db.close()


if __name__ == "__main__":
    sys.exit(main())
