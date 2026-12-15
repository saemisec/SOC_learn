#!/usr/bin/env python3
"""
L3-09 : Leading a major incident
Decision log for an incident or an exercise: append-only JSONL with a SHA-256 hash chain.

Why a script and not a spreadsheet (chapter section 2.4):
  - every entry gets an ID (D-01 decision, A-001 action, C-01 communication, I-001 information, X-01 correction)
  - nothing is edited: a correction is a new entry that points to the old one
  - each entry carries the hash of the previous one, so a silent edit or deletion breaks "verify"
  - two times per entry: event_time (when it happened, given by the scribe) and logged_at (when it was written)
  - decisions have a review time; "status" lists the decisions whose review is overdue

Where to run : any analyst machine with Python 3.8+ (stdlib only). In the lab: SRV-LNX01 or ANL01.
               Keep the file OUTSIDE the affected domain (not on a domain-joined share) during the incident.
Usage:
  python3 L3-09-decision-log.py --file INC-2027-012.jsonl init --incident INC-2027-012 --title "Ransomware DC01" --scribe s.karimi
  python3 L3-09-decision-log.py --file INC-2027-012.jsonl add decision --time 2027-09-16T20:04:00Z --by IC \
        --text "Cut egress" --options "cut now|wait for scope" --rationale "active encryption" --reversible yes \
        --review 2027-09-17T08:00:00Z
  python3 L3-09-decision-log.py --file INC-2027-012.jsonl add action --ref D-02 --by b.tehrani --text "FW01 rule IR-BLOCK enabled"
  python3 L3-09-decision-log.py --file INC-2027-012.jsonl close D-02 --by IC --text "egress re-opened with allow-list"
  python3 L3-09-decision-log.py --file INC-2027-012.jsonl list [--type decision]
  python3 L3-09-decision-log.py --file INC-2027-012.jsonl status [--now 2027-09-17T09:00:00Z]
  python3 L3-09-decision-log.py --file INC-2027-012.jsonl verify
  python3 L3-09-decision-log.py --file INC-2027-012.jsonl export > INC-2027-012-decisions.md
  python3 L3-09-decision-log.py --selftest

Replay mode (--clock): sets logged_at to a given time and marks the entry "replayed": true. Only for exercises and
for rebuilding a log from paper notes after the fact; NEVER in a live incident. The chapter shows sample output
only; that output is constructed (the script was not executed in the writing environment) and its hashes are fake.

The hash chain proves internal consistency, not authorship: whoever has the file can rebuild a new valid chain.
Protect it: after each battle-rhythm update, write "verify" output and the last hash into the update message
(chapter section 3.6). Then a later rewrite no longer matches what management received.

Exit codes: 0 OK, 1 verification failed or usage error, 2 file problem.
Sensitive data: entries contain names, hosts and decisions. Classify the file like evidence (L2-01 2.9).
"""
import argparse
import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

GENESIS = "0" * 64
PREFIX = {"decision": "D", "action": "A", "comms": "C", "info": "I", "correction": "X", "close": "Z"}
WIDTH = {"D": 2, "A": 3, "C": 2, "I": 3, "X": 2, "Z": 2}
TYPES = ["decision", "action", "comms", "info"]


def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0)


def parse_time(value):
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    dt = datetime.fromisoformat(v)
    if dt.tzinfo is None:
        raise ValueError("time without time zone: %s (use ...Z)" % value)
    return dt.astimezone(timezone.utc)


def fmt(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical(entry):
    body = {k: v for k, v in entry.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def entry_hash(entry):
    return hashlib.sha256(canonical(entry)).hexdigest()


def load(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path, "r", encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise SystemExit("line %d is not JSON: %s" % (n, exc))
    return out


def append(path, entry):
    # write to a temp file and append atomically enough for one scribe; the log has ONE writer by design
    line = json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n"
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())


def next_id(entries, etype):
    p = PREFIX[etype]
    n = sum(1 for e in entries if e.get("id", "").startswith(p + "-")) + 1
    return "%s-%0*d" % (p, WIDTH[p], n)


def new_entry(entries, etype, args, extra=None):
    if not entries:
        raise SystemExit("log not initialised: run init first")
    prev = entries[-1]
    logged = parse_time(args.clock) if args.clock else utcnow()
    event = parse_time(args.time) if getattr(args, "time", None) else logged
    if event > logged:
        raise SystemExit("event_time %s is after logged_at %s" % (fmt(event), fmt(logged)))
    last_event = max(parse_time(e["event_time"]) for e in entries)
    entry = {
        "seq": prev["seq"] + 1,
        "id": next_id(entries, etype),
        "type": etype,
        "incident": entries[0]["incident"],
        "event_time": fmt(event),
        "logged_at": fmt(logged),
        "late_entry": event < last_event,
        "by": args.by,
        "text": args.text,
        "prev_hash": prev["hash"],
    }
    if args.clock:
        entry["replayed"] = True
    if extra:
        entry.update({k: v for k, v in extra.items() if v not in (None, "", [])})
    entry["hash"] = entry_hash(entry)
    return entry


def cmd_init(args):
    if os.path.exists(args.file) and os.path.getsize(args.file) > 0:
        raise SystemExit("%s exists and is not empty; refusing to overwrite" % args.file)
    logged = parse_time(args.clock) if args.clock else utcnow()
    entry = {
        "seq": 0, "id": "H-00", "type": "header", "incident": args.incident, "title": args.title,
        "scribe": args.scribe, "event_time": fmt(logged), "logged_at": fmt(logged), "late_entry": False,
        "by": args.scribe, "text": "log opened", "prev_hash": GENESIS, "tz": "UTC",
    }
    if args.clock:
        entry["replayed"] = True
    entry["hash"] = entry_hash(entry)
    append(args.file, entry)
    print("%s  %s  %s" % (entry["id"], entry["logged_at"], entry["hash"][:16]))
    return 0


def cmd_add(args):
    entries = load(args.file)
    extra = {"ref": args.ref}
    if args.type == "decision":
        if not args.rationale:
            raise SystemExit("a decision needs --rationale (why, with what was known at the time)")
        extra.update({
            "options": [o.strip() for o in args.options.split("|")] if args.options else [],
            "rationale": args.rationale, "approved_by": args.approved_by,
            "reversible": args.reversible, "review_at": fmt(parse_time(args.review)) if args.review else None,
            "known": args.known, "unknown": args.unknown, "status": "open",
        })
    if args.type == "comms":
        extra.update({"audience": args.audience, "channel": args.channel, "tlp": args.tlp})
    entry = new_entry(entries, args.type, args, extra)
    append(args.file, entry)
    print("%s  %s  %s" % (entry["id"], entry["event_time"], entry["hash"][:16]))
    return 0


def find(entries, ref):
    for e in entries:
        if e.get("id") == ref:
            return e
    raise SystemExit("no entry %s" % ref)


def cmd_correct(args):
    entries = load(args.file)
    find(entries, args.ref)
    args.time = None
    entry = new_entry(entries, "correction", args, {"ref": args.ref})
    append(args.file, entry)
    print("%s  corrects %s  %s" % (entry["id"], args.ref, entry["hash"][:16]))
    return 0


def cmd_close(args):
    entries = load(args.file)
    d = find(entries, args.ref)
    if d.get("type") != "decision":
        raise SystemExit("%s is not a decision" % args.ref)
    args.time = getattr(args, "time", None)
    entry = new_entry(entries, "close", args, {"ref": args.ref})
    append(args.file, entry)
    print("%s  closes %s  %s" % (entry["id"], args.ref, entry["hash"][:16]))
    return 0


def closed_refs(entries):
    return {e["ref"] for e in entries if e.get("type") == "close"}


def cmd_list(args):
    entries = load(args.file)
    closed = closed_refs(entries)
    for e in entries:
        if args.type and e.get("type") != args.type:
            continue
        flag = ""
        if e.get("type") == "decision":
            flag = "[closed]" if e["id"] in closed else "[open]"
        if e.get("late_entry"):
            flag += "[late]"
        ref = (" ->" + e["ref"]) if e.get("ref") else ""
        print("%-5s %s  %-10s %-12s %s%s %s" % (e["id"], e["event_time"], e["type"], e.get("by", ""), e.get("text", ""), ref, flag))
    return 0


def cmd_status(args):
    entries = load(args.file)
    now = parse_time(args.now) if args.now else utcnow()
    closed = closed_refs(entries)
    open_d = [e for e in entries if e.get("type") == "decision" and e["id"] not in closed]
    overdue = [e for e in open_d if e.get("review_at") and parse_time(e["review_at"]) <= now]
    print("incident %s  entries %d  open decisions %d  overdue reviews %d  (now %s)"
          % (entries[0]["incident"], len(entries), len(open_d), len(overdue), fmt(now)))
    for e in overdue:
        print("  OVERDUE %s review_at %s : %s" % (e["id"], e["review_at"], e["text"]))
    return 0


def cmd_verify(args):
    entries = load(args.file)
    if not entries:
        print("empty log")
        return 1
    ok = True
    prev = GENESIS
    last_logged = None
    for e in entries:
        if e.get("prev_hash") != prev:
            print("BROKEN CHAIN at seq %s (%s): prev_hash does not match" % (e.get("seq"), e.get("id")))
            ok = False
        if entry_hash(e) != e.get("hash"):
            print("ALTERED ENTRY seq %s (%s): content does not match its hash" % (e.get("seq"), e.get("id")))
            ok = False
        lg = parse_time(e["logged_at"])
        if last_logged and lg < last_logged:
            print("ORDER seq %s (%s): logged_at goes backwards" % (e.get("seq"), e.get("id")))
            ok = False
        last_logged = lg
        prev = e.get("hash")
    seqs = [e.get("seq") for e in entries]
    if seqs != list(range(len(entries))):
        print("SEQUENCE gap or duplicate: %s" % seqs)
        ok = False
    replayed = sum(1 for e in entries if e.get("replayed"))
    print("%s  entries %d  last hash %s%s" % ("OK" if ok else "FAILED", len(entries), prev[:16],
                                             ("  (replayed entries: %d)" % replayed) if replayed else ""))
    return 0 if ok else 1


def md(s):
    return str(s).replace("|", "/").replace("\n", " ") if s not in (None, "") else "–"


def cmd_export(args):
    entries = load(args.file)
    closed = closed_refs(entries)
    h = entries[0]
    print("# Decision log %s : %s" % (h["incident"], h.get("title", "")))
    print()
    print("> Exported %s from %s. Times UTC. Last hash %s." % (fmt(utcnow()), os.path.basename(args.file), entries[-1]["hash"][:16]))
    print()
    print("| ID | event time | by | decision | options | rationale | approved | reversible | review | status |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for e in entries:
        if e.get("type") != "decision":
            continue
        print("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            e["id"], e["event_time"], md(e.get("by")), md(e.get("text")), md(" / ".join(e.get("options", []))),
            md(e.get("rationale")), md(e.get("approved_by")), md(e.get("reversible")), md(e.get("review_at")),
            "closed" if e["id"] in closed else "open"))
    print()
    print("| ID | event time | type | by | text | ref |")
    print("|---|---|---|---|---|---|")
    for e in entries:
        if e.get("type") in ("decision", "header"):
            continue
        print("| %s | %s | %s | %s | %s | %s |" % (e["id"], e["event_time"], e["type"], md(e.get("by")), md(e.get("text")), md(e.get("ref"))))
    return 0


def selftest():
    d = tempfile.mkdtemp(prefix="l309dl-")
    p = os.path.join(d, "t.jsonl")

    class A:
        pass

    a = A()
    a.file, a.incident, a.title, a.scribe, a.clock = p, "INC-TEST", "selftest", "scribe", "2027-01-01T10:00:00Z"
    assert cmd_init(a) == 0
    b = A()
    b.file, b.type, b.time, b.by, b.text, b.ref = p, "decision", "2027-01-01T10:01:00Z", "IC", "cut egress", None
    b.options, b.rationale, b.approved_by, b.reversible = "now|later", "active", "CEO", "yes"
    b.review, b.known, b.unknown, b.audience, b.channel, b.tlp, b.clock = "2027-01-01T12:00:00Z", None, None, None, None, None, "2027-01-01T10:02:00Z"
    assert cmd_add(b) == 0
    b.type, b.text, b.ref, b.clock, b.time = "action", "done", "D-01", "2027-01-01T10:05:00Z", "2027-01-01T10:04:00Z"
    assert cmd_add(b) == 0
    v = A()
    v.file = p
    assert cmd_verify(v) == 0
    s = A()
    s.file, s.now = p, "2027-01-01T13:00:00Z"
    cmd_status(s)
    lines = open(p, encoding="utf-8").read().splitlines()
    tampered = json.loads(lines[1])
    tampered["text"] = "wait"
    lines[1] = json.dumps(tampered, ensure_ascii=False, sort_keys=True)
    open(p, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    assert cmd_verify(v) == 1, "tampering must be detected"
    print("selftest PASS")
    return 0


def main():
    ap = argparse.ArgumentParser(description="L3-09 hash-chained decision log")
    ap.add_argument("--file", help="JSONL log file")
    ap.add_argument("--clock", help="replay mode: logged_at for this entry (exercise only)")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")

    i = sub.add_parser("init")
    i.add_argument("--incident", required=True)
    i.add_argument("--title", default="")
    i.add_argument("--scribe", required=True)

    a = sub.add_parser("add")
    a.add_argument("type", choices=TYPES)
    a.add_argument("--time", help="event time, ISO 8601 with Z (default: now)")
    a.add_argument("--by", required=True)
    a.add_argument("--text", required=True)
    a.add_argument("--ref")
    a.add_argument("--options", help="options considered, separated by |")
    a.add_argument("--rationale")
    a.add_argument("--approved-by", dest="approved_by")
    a.add_argument("--reversible", choices=["yes", "no", "partly"])
    a.add_argument("--review", help="review time for a decision")
    a.add_argument("--known", help="what was known when deciding")
    a.add_argument("--unknown", help="what was not known when deciding")
    a.add_argument("--audience")
    a.add_argument("--channel")
    a.add_argument("--tlp")

    c = sub.add_parser("correct")
    c.add_argument("ref")
    c.add_argument("--by", required=True)
    c.add_argument("--text", required=True)

    z = sub.add_parser("close")
    z.add_argument("ref")
    z.add_argument("--by", required=True)
    z.add_argument("--text", required=True)
    z.add_argument("--time")

    ls = sub.add_parser("list")
    ls.add_argument("--type")
    st = sub.add_parser("status")
    st.add_argument("--now")
    sub.add_parser("verify")
    sub.add_parser("export")

    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if not args.cmd or not args.file:
        ap.print_help()
        return 1
    try:
        return {"init": cmd_init, "add": cmd_add, "correct": cmd_correct, "close": cmd_close, "list": cmd_list,
                "status": cmd_status, "verify": cmd_verify, "export": cmd_export}[args.cmd](args)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
