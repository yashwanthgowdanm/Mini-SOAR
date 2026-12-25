"""Mini-SOAR: detect identity attacks in a sign-in log and simulate the response.

    python mini_soar.py examples/signins.csv            # readable report
    python mini_soar.py examples/signins.csv --json     # machine-readable
    python mini_soar.py my-log.csv --trust 192.0.2.10   # never act on this address

Needs only Python 3.9 or later. Responses are simulated: nothing is really blocked.
CSV columns: time, user, ip, event (login_ok, login_fail, mfa_deny, mfa_ok), and optionally lat, lon, city.
"""
import argparse
import csv
import json
from collections import defaultdict, deque
from datetime import datetime, timezone
from math import asin, cos, radians, sin, sqrt

EVENTS = {"login_ok", "login_fail", "mfa_deny", "mfa_ok"}


def miles(a, b):
    la1, lo1, la2, lo2 = map(radians, (a["lat"], a["lon"], b["lat"], b["lon"]))
    h = sin((la2 - la1) / 2) ** 2 + cos(la1) * cos(la2) * sin((lo2 - lo1) / 2) ** 2
    return 2 * 3958.8 * asin(min(1, sqrt(h)))


def seconds(text):
    try:
        return float(text)
    except ValueError:
        d = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()


def read(path):
    out, skipped = [], 0
    with open(path, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            try:
                e = {"t": seconds(r["time"]), "user": r["user"], "ip": r["ip"], "type": r["event"], "city": r.get("city") or ""}
                if e["type"] not in EVENTS or not e["user"] or not e["ip"]:
                    raise ValueError
                e["lat"], e["lon"] = (float(r[k]) if r.get(k) else None for k in ("lat", "lon"))
                out.append(e)
            except (ValueError, KeyError, TypeError):
                skipped += 1
    return sorted(out, key=lambda e: e["t"]), skipped


def run(events, respond=True, delay=5, spray_users=10, spray_minutes=10, mfa_denies=5, mfa_minutes=10,
        travel_mph=500, travel_miles=100, trusted=()):
    """Go through events in time order. A response only affects events that come after it."""
    alerts, blocks, seen = [], [], {}
    fails, denies, last, stopped = defaultdict(deque), defaultdict(deque), {}, 0

    def alert(rule, key, e, why, action, test):
        if (rule, key) in seen:
            return
        a = {"rule": rule, "key": key, "t": e["t"], "why": why, "severity": "High", "action": action if respond else "none", "stopped": 0}
        seen[rule, key] = a
        alerts.append(a)
        if respond:
            blocks.append((e["t"] + delay, test, a))

    for e in events:
        user, ip, t, kind = e["user"], e["ip"], e["t"], e["type"]
        hit = next((a for at, test, a in blocks if t >= at and test(e)), None)
        if hit:
            hit["stopped"] += 1
            stopped += 1
            continue

        if kind == "login_fail" and ip not in trusted:
            w = fails[ip]
            w.append((t, user))
            while w[0][0] < t - spray_minutes * 60:
                w.popleft()
            n = len({u for _, u in w})
            if n > spray_users:
                alert("spray", ip, e, f"{n} different accounts failed from {ip} within {spray_minutes} minutes",
                      "block address", lambda x, ip=ip: x["ip"] == ip)
        if kind == "login_ok" and ("spray", ip) in seen:
            seen["spray", ip]["severity"] = "Critical"

        if kind == "mfa_deny":
            w = denies[user]
            w.append(t)
            while w[0] < t - mfa_minutes * 60:
                w.popleft()
            if len(w) >= mfa_denies:
                alert("mfa", user, e, f"{user} refused {len(w)} sign-in prompts within {mfa_minutes} minutes",
                      "pause account and prompts", lambda x, user=user: x["user"] == user)
        if kind == "mfa_ok" and ("mfa", user) in seen:
            seen["mfa", user]["severity"] = "Critical"

        if kind == "login_ok" and ip not in trusted and e["lat"] is not None and e["lon"] is not None:
            p = last.get(user)
            if p and p["ip"] != ip:
                d, h = miles(p, e), max((t - p["t"]) / 3600, 1 / 3600)
                if d > travel_miles and d / h > travel_mph:
                    alert("travel", user, e, f"{user} moved {d:,.0f} miles in {h:.1f} hours",
                          "end session and block address for user", lambda x, user=user, ip=ip: x["user"] == user and x["ip"] == ip)
            last[user] = e
    return {"alerts": alerts, "stopped": stopped}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("log")
    ap.add_argument("--trust", action="append", default=[], metavar="IP", help="address to never act on, such as your office or VPN")
    ap.add_argument("--no-response", action="store_true", help="only detect")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    events, skipped = read(a.log)
    r = run(events, respond=not a.no_response, trusted=set(a.trust))
    if a.json:
        print(json.dumps({**r, "events": len(events), "skipped": skipped}))
        return
    print(f"{len(events)} events read, {skipped} skipped. {len(r['alerts'])} alerts, {r['stopped']} later events stopped.")
    for x in r["alerts"]:
        at = datetime.fromtimestamp(x["t"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        print(f"\n{at} UTC  {x['severity'].upper()}  {x['rule']}\n  {x['why']}\n  Response: {x['action']} (stopped {x['stopped']} events)")


if __name__ == "__main__":
    main()
