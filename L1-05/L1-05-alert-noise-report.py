#!/usr/bin/env python3
"""
L1-05 : Network security monitoring - which Suricata signatures are noisy, and what kind of tuning fits.

Input (either):
  --eve  FILE   Suricata eve.json lines (alerts are lines with "event_type":"alert"). Offline replays from
                L1-05-nsm-pivot.sh, or a copy of the sensor's eve log.
  --csv  FILE   CSV exported from Security Onion Alerts/Hunt. Column names differ by version and by what you
                put in the table, so the script tries several names (see COLS) or takes --sid-col etc.
Output: one row per SID, sorted by count, with a SUGGESTION column:
  canary-never-tune   SID is a lab health canary (L1-03). Never suppress or threshold it.
  investigate-first   >= --dominance of the alerts are ONE src->dst pair repeating. That is the shape of a
                      beacon. Triage it as a possible true positive BEFORE any tuning; at most threshold later.
  suppress-candidate  >= --dominance from ONE source to many targets (scanner shape), or many clients to ONE
                      destination (update-server shape). Check that it is known and authorized, then suppress
                      by_src/by_dst for that IP only.
  threshold-candidate many alerts, few distinct src/dst pairs, repeats per pair -> true positive volume or a
                      chatty client. Consider "limit" per src. Never on a high-value rule you must see each time.
  review-rule         spread over many sources and destinations: the rule itself is too broad. Fix the rule
                      (modify) or disable it with a written reason. Suppressing one IP will not help.
  ok                  under --min-count alerts in the window.
The script SUGGESTS. A human decides, with the evidence, a ticket, an owner and an expiry (L1-05-threshold.conf).

Examples (SRV-LNX01, analysis host):
  python3 L1-05-alert-noise-report.py --eve /tmp/l105/eve.json
  python3 L1-05-alert-noise-report.py --csv so-alerts-7d.csv --min-count 20 --dominance 0.9
Python 3.9+, standard library only. Not executed by the author.
Data handling: alert exports contain internal IPs and host names. Keep them in the ticket evidence folder.
"""
import argparse
import csv
import json
import sys
from collections import Counter, defaultdict

CANARY_SIDS = {"2100498", "1130001"}   # L1-03 health canaries - never tune

COLS = {
    "sid":  ["rule.uuid", "alert.signature_id", "rule.id", "sid", "signature_id"],
    "name": ["rule.name", "alert.signature", "signature", "msg", "name"],
    "src":  ["source.ip", "src_ip", "srcip", "source_ip"],
    "dst":  ["destination.ip", "dest_ip", "dstip", "destination_ip"],
}


def pick(row: dict, keys, override=None):
    if override:
        return row.get(override, "")
    for k in keys:
        if row.get(k):
            return row[k]
    return ""


def load_eve(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                print(f"skip line {n}: not JSON", file=sys.stderr)
                continue
            if ev.get("event_type") != "alert":
                continue
            al = ev.get("alert", {})
            yield (str(al.get("signature_id", "")), al.get("signature", ""),
                   ev.get("src_ip", ""), ev.get("dest_ip", ""))


def load_csv(path, a):
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as fh:
        rd = csv.DictReader(fh)
        for row in rd:
            yield (pick(row, COLS["sid"], a.sid_col), pick(row, COLS["name"], a.name_col),
                   pick(row, COLS["src"], a.src_col), pick(row, COLS["dst"], a.dst_col))


def main() -> int:
    ap = argparse.ArgumentParser(description="Rank noisy Suricata SIDs and suggest a tuning type")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--eve")
    g.add_argument("--csv")
    ap.add_argument("--min-count", type=int, default=20)
    ap.add_argument("--dominance", type=float, default=0.9, help="share of one src/dst to call it dominant")
    ap.add_argument("--sid-col"); ap.add_argument("--name-col"); ap.add_argument("--src-col"); ap.add_argument("--dst-col")
    a = ap.parse_args()

    rows = load_eve(a.eve) if a.eve else load_csv(a.csv, a)
    count, names = Counter(), {}
    srcs, dsts, pairs = defaultdict(Counter), defaultdict(Counter), defaultdict(Counter)
    for sid, name, src, dst in rows:
        if not sid:
            continue
        count[sid] += 1
        names.setdefault(sid, name)
        srcs[sid][src] += 1
        dsts[sid][dst] += 1
        pairs[sid][(src, dst)] += 1

    if not count:
        print("no alerts found (check the input and the column names)", file=sys.stderr)
        return 1

    hdr = ["sid", "count", "n_src", "n_dst", "n_pair", "top_src(share)", "top_dst(share)", "suggestion", "name"]
    print("\t".join(hdr))
    for sid, c in count.most_common():
        ts, tsn = srcs[sid].most_common(1)[0]
        td, tdn = dsts[sid].most_common(1)[0]
        n_pair = len(pairs[sid])
        tp_pair, tpn = pairs[sid].most_common(1)[0]
        if sid in CANARY_SIDS:
            sug = "canary-never-tune"
        elif c < a.min_count:
            sug = "ok"
        elif tpn / c >= a.dominance:
            # one client talking to one server again and again: that is what a beacon looks like.
            sug = f"investigate-first single pair {tp_pair[0]}->{tp_pair[1]} (beacon?) then threshold limit by_src"
        elif tsn / c >= a.dominance and len(dsts[sid]) > 3:
            sug = f"suppress-candidate by_src {ts} (one source, many targets: scanner?)"
        elif tdn / c >= a.dominance and len(srcs[sid]) > 3:
            sug = f"suppress-candidate by_dst {td} (many clients, one server)"
        elif n_pair <= 3:
            sug = "threshold-candidate (limit by_src)"
        else:
            sug = "review-rule"
        print("\t".join([sid, str(c), str(len(srcs[sid])), str(len(dsts[sid])), str(n_pair),
                         f"{ts}({tsn / c:.0%})", f"{td}({tdn / c:.0%})", sug, names[sid][:70]]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
