#!/usr/bin/env python3
"""
L1-08 : L1 triage tickets (T-shoot) - "impossible travel" check without a paid identity product
(answer key T-1084, section 7.5). Open-source alternative to the travel logic of Microsoft Entra ID
Protection (Entra ID P2 is a paid cloud product).
ADDITION ("افزوده"): written for this chapter, NOT yet run. Run --selftest first, then the sample CSV:
expected 3 flags (l.farahani twice, same device; p.najafi once), m.ghasemi not flagged (about 450 km/h).

Input : CSV with header  time,user,ip,city,country,lat,lon,device_id
        time in ISO 8601 UTC (2026-12-22T05:48:10Z). lat/lon in decimal degrees.
        Any sign-in source works: VPN, OWA, Keycloak, an exported sign-in log.
        lat/lon must already be in the file. The script does no GeoIP lookup on purpose
        (MaxMind GeoLite2 is free but needs a registered license key).
Logic : per user, sorted by time, each pair of consecutive sign-ins from different IPs:
        distance (haversine) / time gap = required speed. Above --max-kmh -> IMPOSSIBLE.
        Same device_id on both sides -> note "same device: likely VPN or proxy, confirm with the user".
Output: one line per flagged pair. Exit code 0 nothing flagged, 1 at least one flag, 2 input error.

Where to run : SRV-LNX01 (Python 3.9+, standard library only).
How to run   : python3 L1-08-geo-velocity.py L1-08-geo-velocity-sample.csv --max-kmh 900
               python3 L1-08-geo-velocity.py --selftest
Sensitive data: sign-in logs are personal data of the client's users. Keep input and output in the case
folder on SRV-LNX01, never on a laptop or in a chat.
Limit : Entra learns each user's normal locations; this script knows only physics. VPN, proxies and
        mobile carriers produce flags that are not attacks. A flag is a question, not a verdict.
"""
import argparse
import csv
import math
import sys
from datetime import datetime, timezone

EARTH_RADIUS_KM = 6371.0
FIELDS = ["time", "user", "ip", "city", "country", "lat", "lon", "device_id"]


def haversine_km(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(math.sqrt(a))


def parse_time(value):
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    dt = datetime.fromisoformat(v)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def load(rows):
    out = []
    for n, r in enumerate(rows, start=2):  # line 1 is the header
        try:
            out.append({
                "time": parse_time(r["time"]),
                "user": r["user"].strip().lower(),
                "ip": r["ip"].strip(),
                "place": f'{r["city"].strip()}, {r["country"].strip()}',
                "lat": float(r["lat"]),
                "lon": float(r["lon"]),
                "device": r.get("device_id", "").strip(),
            })
        except (KeyError, ValueError) as exc:
            raise ValueError(f"line {n}: {exc}") from exc
    return out


def check(events, max_kmh):
    flags = []
    by_user = {}
    for e in events:
        by_user.setdefault(e["user"], []).append(e)
    for user in sorted(by_user):
        seq = sorted(by_user[user], key=lambda e: e["time"])
        for a, b in zip(seq, seq[1:]):
            if a["ip"] == b["ip"]:
                continue
            km = haversine_km(a["lat"], a["lon"], b["lat"], b["lon"])
            hours = (b["time"] - a["time"]).total_seconds() / 3600
            speed = km / hours if hours > 0 else float("inf")
            if km < 100 or speed <= max_kmh:
                continue
            note = ""
            if a["device"] and a["device"] == b["device"]:
                note = "same device: likely VPN or proxy, confirm with the user"
            flags.append({
                "user": user, "from": a, "to": b, "km": km,
                "minutes": hours * 60, "speed": speed, "note": note,
            })
    return flags


def selftest():
    # Tehran -> Frankfurt is about 3,400 km (great circle)
    km = haversine_km(35.69, 51.39, 50.11, 8.68)
    assert 3300 < km < 3500, km
    rows = [
        {"time": "2026-12-22T05:48:10Z", "user": "l.farahani@client-a.example", "ip": "203.0.113.45",
         "city": "Tehran", "country": "IR", "lat": "35.69", "lon": "51.39", "device_id": "6f1c0d2e-a92e"},
        {"time": "2026-12-22T06:03:55Z", "user": "l.farahani@client-a.example", "ip": "198.51.100.140",
         "city": "Frankfurt am Main", "country": "DE", "lat": "50.11", "lon": "8.68", "device_id": "6f1c0d2e-a92e"},
        {"time": "2026-12-22T09:00:00Z", "user": "x.user@client-a.example", "ip": "203.0.113.45",
         "city": "Tehran", "country": "IR", "lat": "35.69", "lon": "51.39", "device_id": "dev-1"},
        {"time": "2026-12-22T19:00:00Z", "user": "x.user@client-a.example", "ip": "198.51.100.140",
         "city": "Frankfurt am Main", "country": "DE", "lat": "50.11", "lon": "8.68", "device_id": "dev-2"},
    ]
    flags = check(load(rows), 900)
    assert len(flags) == 1, flags                     # 10 h for 3,400 km is a normal flight
    assert flags[0]["user"] == "l.farahani@client-a.example"
    assert flags[0]["note"].startswith("same device")
    try:
        load([{"time": "bad", "user": "u", "ip": "1", "city": "c", "country": "c", "lat": "0", "lon": "0"}])
        raise AssertionError("bad time accepted")
    except ValueError:
        pass
    print("selftest OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Flag sign-in pairs that need impossible travel speed")
    ap.add_argument("csv", nargs="?", help="input CSV (header: " + ",".join(FIELDS) + ")")
    ap.add_argument("--max-kmh", type=float, default=900.0, help="max plausible speed, default 900 (airliner)")
    ap.add_argument("--selftest", action="store_true", help="run built-in checks")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if not args.csv:
        ap.print_usage(sys.stderr)
        return 2
    try:
        with open(args.csv, newline="", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            missing = [f for f in FIELDS[:7] if f not in (reader.fieldnames or [])]
            if missing:
                print(f"missing columns: {', '.join(missing)}", file=sys.stderr)
                return 2
            events = load(reader)
    except (OSError, ValueError) as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 2

    flags = check(events, args.max_kmh)
    for f in flags:
        a, b = f["from"], f["to"]
        print(f'IMPOSSIBLE  {f["user"]}  {a["time"]:%Y-%m-%dT%H:%M:%SZ} {a["ip"]} ({a["place"]})  ->  '
              f'{b["time"]:%Y-%m-%dT%H:%M:%SZ} {b["ip"]} ({b["place"]})  '
              f'{f["km"]:.0f} km in {f["minutes"]:.0f} min = {f["speed"]:.0f} km/h'
              + (f'  [{f["note"]}]' if f["note"] else ""))
    print(f"{len(events)} sign-ins, {len(flags)} flagged", file=sys.stderr)
    return 1 if flags else 0


if __name__ == "__main__":
    sys.exit(main())
