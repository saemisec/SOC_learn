#!/usr/bin/env python3
"""
L1-06 : Threat intelligence for triage
L1-06-feed-to-cdb.py - turn a CSV threat feed into Wazuh CDB lists, with expiry, allowlist, TLP lock and two
confidence levels. Chapter section 3.4 (B2, B6) and section 4.3 step 9.

Where it runs
  The Wazuh manager (10.10.10.50), as root, by hand or from /etc/cron.d/l106-feed. Python 3 standard library only.

Input feed (CSV, header required)
  indicator,type,threat,confidence,first_seen,last_seen,expires,source,tlp,reference,related
  type is ipv4 or domain (ipv6 rows are rejected in this version: CDB key quoting, chapter 10.4).

What it does, in this order, for every row
  1. invalid / ipv6     : unparsable indicator, unsupported type, confidence outside 0-100, missing last_seen
  2. duplicate          : same type+indicator twice -> keep the highest confidence, merge first/last seen,
                          keep the strictest TLP of the group
  3. lab_test           : source LAB-TEST is dropped unless --allow-lab-test (lab canaries only)
  4. private            : RFC 1918, loopback, link-local, CGNAT, multicast, reserved, 0/8, benchmark 198.18/15,
                          internal DNS suffixes. Exception: 10.10.99.0/24 with source LAB-TEST and --allow-lab-test.
                          Documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are ACCEPTED on
                          purpose: the lab feed uses them as stand-ins for internet addresses. Use
                          --reject-documentation on a real feed.
  5. allowlist          : L1-06-allowlist.txt; IP by CIDR, domain with all its subdomains
  6. expired            : expires < today; without expires: last_seen + 30 days (IP) or + 90 days (domain)
  7. tlp_red            : TLP:RED never goes into a shared tool unless --allow-red (only with the source's consent)
  8. kept               : confidence >= 75 -> "high" list, else "low". --demote PATTERN (repeatable, case-insensitive
                          substring of the threat column) sends a row to "low" whatever its confidence.

Output in --out-dir
  l106-ip-high, l106-ip-low, l106-domain-high, l106-domain-low   CDB "key:value" files for Wazuh
      value = source|threat|confidence|effective expiry   (Wazuh does not show it in the alert: it is for grep)
  l106-manifest.csv                                               one decision per feed row, kept or dropped, and why
Files are replaced atomically and keep the owner, group and mode of the file they replace.

Exit codes (used by the cron line in chapter B6)
  0  at least one list changed  -> restart wazuh-manager (CDB lists load when analysisd starts)
  10 no list changed            -> no restart
  2  error (nothing written)    -> log it; yesterday's lists stay in place

Example
  python3 /opt/l106/L1-06-feed-to-cdb.py --feed /opt/l106/L1-06-lab-feed.csv \
      --allowlist /opt/l106/L1-06-allowlist.txt --out-dir /var/ossec/etc/lists/l106 \
      --today 2026-12-15 --allow-lab-test

Not executed in the writing environment. The first run in your lab is its real test (chapter header).
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import ipaddress
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

REQUIRED = ["indicator", "type", "threat", "confidence", "first_seen", "last_seen", "expires",
            "source", "tlp", "reference", "related"]
LISTS = [("high", "ipv4", "l106-ip-high"), ("low", "ipv4", "l106-ip-low"),
         ("high", "domain", "l106-domain-high"), ("low", "domain", "l106-domain-low")]
LAB_SOURCE = "LAB-TEST"
LAB_NET = ipaddress.ip_network("10.10.99.0/24")
REJECT_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4")]
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
INTERNAL_SUFFIXES = ("internal", "local", "lan", "home.arpa", "localhost", "localdomain")
TLP_ORDER = ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"]   # least to most strict
DROP_ORDER = ["expired", "private", "lab_test", "allowlist", "tlp_red", "duplicate", "invalid", "ipv6"]
RE_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
MANIFEST_COLS = ["indicator", "type", "list", "decision", "source", "threat", "confidence", "first_seen",
                 "last_seen", "expires", "tlp", "reference", "related"]


class FeedError(Exception):
    pass


def parse_date(value: str) -> dt.date | None:
    value = (value or "").strip()
    if not value:
        return None
    return dt.date.fromisoformat(value[:10])


def clean(value: str) -> str:
    """CDB values are free text after the first ':'. Keep them single-line and free of separators."""
    return re.sub(r"\s+", " ", re.sub(r'[:|"\r\n]', " ", value or "")).strip()


def refang(value: str) -> str:
    return value.strip().replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")


def norm_tlp(value: str, warnings: set[str]) -> str | None:
    t = re.sub(r"\s+", "", (value or "").upper())
    if not t:
        warnings.add("rows without a TLP label: treated as TLP:AMBER (need-to-know). Ask the source")
        return "TLP:AMBER"
    if not t.startswith("TLP:"):
        t = "TLP:" + t
    if t == "TLP:WHITE":
        warnings.add("TLP:WHITE is a TLP 1.0 label: read as TLP:CLEAR (TLP 2.0). The feed may be outdated")
        return "TLP:CLEAR"
    return t if t in TLP_ORDER else None


def load_allowlist(path: str | None) -> list[tuple[str, object]]:
    entries: list[tuple[str, object]] = []
    if not path:
        return entries
    for n, line in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), 1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        try:
            entries.append((str(ipaddress.ip_network(entry, strict=False)), ipaddress.ip_network(entry, strict=False)))
        except ValueError:
            dom = entry.lower().rstrip(".")
            if not RE_DOMAIN.match(dom):
                raise FeedError(f"allowlist line {n}: '{entry}' is neither an IP/CIDR nor a domain")
            entries.append((dom, dom))
    return entries


def allow_match(rec: dict, allow: list[tuple[str, object]]) -> str | None:
    for label, item in allow:
        if rec["type"] == "ipv4" and not isinstance(item, str):
            if item.version == 4 and ipaddress.ip_address(rec["indicator"]) in item:
                return label
        elif rec["type"] == "domain" and isinstance(item, str):
            if rec["indicator"] == item or rec["indicator"].endswith("." + item):
                return label
    return None


def validate(raw: dict, line: int, warnings: set[str]) -> tuple[dict | None, str | None, str | None]:
    """Return (record, drop_reason, detail)."""
    ind = refang(raw.get("indicator") or "")
    typ = (raw.get("type") or "").strip().lower()
    if not ind:
        return None, "invalid", f"line {line}: empty indicator"
    if typ == "ipv6" or (typ in ("ipv4", "ip") and ":" in ind):
        return None, "ipv6", ind
    if typ in ("ipv4", "ip"):
        try:
            ind = str(ipaddress.IPv4Address(ind))
        except ValueError:
            return None, "invalid", f"line {line}: '{ind}' is not a valid ipv4"
        typ = "ipv4"
    elif typ == "domain":
        ind = ind.lower().rstrip(".")
        if not RE_DOMAIN.match(ind) and "." in ind:
            return None, "invalid", f"line {line}: '{ind}' is not a valid domain"
    else:
        return None, "invalid", f"line {line}: unsupported type '{typ}'"
    try:
        conf = int(str(raw.get("confidence", "")).strip())
        if not 0 <= conf <= 100:
            raise ValueError
    except ValueError:
        return None, "invalid", f"line {line}: confidence '{raw.get('confidence')}' is not 0-100"
    try:
        last_seen = parse_date(raw.get("last_seen", ""))
        first_seen = parse_date(raw.get("first_seen", "")) or last_seen
        expires = parse_date(raw.get("expires", ""))
    except ValueError:
        return None, "invalid", f"line {line}: a date is not YYYY-MM-DD"
    if last_seen is None:
        return None, "invalid", f"line {line}: last_seen is empty (no way to expire it)"
    tlp = norm_tlp(raw.get("tlp", ""), warnings)
    if tlp is None:
        return None, "invalid", f"line {line}: unknown TLP label '{raw.get('tlp')}'"
    rec = {"indicator": ind, "type": typ, "threat": (raw.get("threat") or "").strip(), "confidence": conf,
           "first_seen": first_seen, "last_seen": last_seen, "expires": expires,
           "source": (raw.get("source") or "").strip(), "tlp": tlp,
           "reference": (raw.get("reference") or "").strip(), "related": (raw.get("related") or "").strip(),
           "line": line}
    return rec, None, None


def manifest_row(rec: dict, lst: str, decision: str, eff_exp: dt.date | None = None) -> dict:
    def d(x):
        return x.isoformat() if isinstance(x, dt.date) else (x or "")
    return {"indicator": rec["indicator"], "type": rec["type"], "list": lst, "decision": decision,
            "source": rec.get("source", ""), "threat": rec.get("threat", ""), "confidence": rec.get("confidence", ""),
            "first_seen": d(rec.get("first_seen")), "last_seen": d(rec.get("last_seen")),
            "expires": d(eff_exp if eff_exp else rec.get("expires")), "tlp": rec.get("tlp", ""),
            "reference": rec.get("reference", ""), "related": rec.get("related", ""), "_line": rec.get("line", 0)}


def write_atomic(path: Path, content: str, dry_run: bool) -> bool:
    """Write only if the content differs. Return True if it changed."""
    old = path.read_text(encoding="utf-8") if path.exists() else None
    if old == content:
        return False
    if dry_run:
        return True
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    if path.exists():
        st = path.stat()
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except (PermissionError, AttributeError, OSError):
            pass
        os.chmod(tmp, st.st_mode & 0o777)
    else:
        os.chmod(tmp, 0o660)
        try:
            shutil.chown(tmp, group="wazuh")   # analysisd runs as wazuh and must read the list
        except (LookupError, PermissionError, OSError):
            pass
    os.replace(tmp, path)
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description="L1-06: CSV threat feed -> Wazuh CDB lists (expiry, allowlist, TLP).")
    ap.add_argument("--feed", required=True, help="CSV feed file")
    ap.add_argument("--allowlist", help="allowlist file (L1-06-allowlist.txt)")
    ap.add_argument("--out-dir", required=True, help="output dir, e.g. /var/ossec/etc/lists/l106")
    ap.add_argument("--today", help="YYYY-MM-DD, only to replay an exercise. Never in cron")
    ap.add_argument("--high", type=int, default=75, help="confidence threshold for the high lists (default 75)")
    ap.add_argument("--ip-ttl", type=int, default=30, help="days after last_seen when the feed gives no expiry (IP)")
    ap.add_argument("--domain-ttl", type=int, default=90, help="same for domains (default 90)")
    ap.add_argument("--demote", action="append", default=[], metavar="PATTERN",
                    help="threat text that sends a row to the low list, e.g. 'sandbox network contact' (repeatable)")
    ap.add_argument("--allow-lab-test", action="store_true", help="keep LAB-TEST canary rows (lab only)")
    ap.add_argument("--allow-red", action="store_true", help="import TLP:RED rows. Only with the source's consent")
    ap.add_argument("--reject-documentation", action="store_true",
                    help="also drop RFC 5737 documentation ranges (use on real feeds)")
    ap.add_argument("--dry-run", action="store_true", help="show the decisions, write nothing")
    ap.add_argument("--quiet", action="store_true", help="no output except errors (for cron)")
    args = ap.parse_args()

    def say(msg: str = "") -> None:
        if not args.quiet:
            print(msg)

    try:
        today = dt.date.fromisoformat(args.today) if args.today else dt.datetime.now(dt.timezone.utc).date()
        out_dir = Path(args.out_dir)
        if not out_dir.is_dir():
            raise FeedError(f"out dir {out_dir} does not exist (mkdir -p it first)")
        allow = load_allowlist(args.allowlist)
        warnings: set[str] = set()

        with open(args.feed, newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            missing = [c for c in REQUIRED if c not in (reader.fieldnames or [])]
            if missing:
                raise FeedError(f"feed header misses column(s): {', '.join(missing)}")
            raws = [(reader.line_num, r) for r in reader]
        if not raws:
            raise FeedError("feed has no rows: refusing to wipe the lists (a failed download looks like this)")

        drops: dict[str, list[str]] = {k: [] for k in DROP_ORDER}
        manifest: list[dict] = []
        valid: list[dict] = []
        for line, raw in raws:
            rec, reason, detail = validate(raw, line, warnings)
            if reason:
                drops[reason].append(detail)
                manifest.append({**{c: "" for c in MANIFEST_COLS}, "indicator": (raw.get("indicator") or "").strip(),
                                 "type": (raw.get("type") or "").strip(), "list": "-", "decision": f"drop_{reason}",
                                 "source": raw.get("source", ""), "threat": raw.get("threat", ""),
                                 "tlp": raw.get("tlp", ""), "reference": raw.get("reference", ""), "_line": line})
            else:
                valid.append(rec)

        # duplicates: keep the highest confidence (first one on a tie), merge dates, strictest TLP wins
        groups: dict[tuple[str, str], list[dict]] = {}
        for rec in valid:
            groups.setdefault((rec["type"], rec["indicator"]), []).append(rec)
        winners = []
        for recs in groups.values():
            win = max(recs, key=lambda r: r["confidence"])
            if len(recs) > 1:
                win = dict(win)
                win["first_seen"] = min(r["first_seen"] for r in recs)
                win["last_seen"] = max(r["last_seen"] for r in recs)
                win["tlp"] = max((r["tlp"] for r in recs), key=TLP_ORDER.index)
                for r in recs:
                    if r["line"] != win["line"]:
                        drops["duplicate"].append(f"{r['indicator']} (kept confidence {win['confidence']})")
                        manifest.append(manifest_row(r, "-", "drop_duplicate"))
            winners.append(win)
        winners.sort(key=lambda r: r["line"])

        kept: dict[tuple[str, str], list[dict]] = {(lst, typ): [] for lst, typ, _ in LISTS}
        tlp_note = False
        for rec in winners:
            ind, typ = rec["indicator"], rec["type"]
            lab = rec["source"].upper() == LAB_SOURCE
            ttl = args.ip_ttl if typ == "ipv4" else args.domain_ttl
            eff_exp = rec["expires"] or (rec["last_seen"] + dt.timedelta(days=ttl))
            reason, detail = None, ind
            if lab and not args.allow_lab_test:
                reason, detail = "lab_test", f"{ind} (LAB-TEST: use --allow-lab-test in the lab only)"
            elif typ == "ipv4":
                ip = ipaddress.ip_address(ind)
                if lab and ip not in LAB_NET:
                    reason, detail = "private", f"{ind} (LAB-TEST rows must be inside {LAB_NET})"
                elif not lab and (any(ip in n for n in REJECT_NETS)
                                  or (args.reject_documentation and any(ip in n for n in DOC_NETS))):
                    reason = "private"
            elif "." not in ind or any(ind == s or ind.endswith("." + s) for s in INTERNAL_SUFFIXES):
                if not lab:
                    reason, detail = "private", f"{ind} (internal name)"
            if reason is None:
                hit = allow_match(rec, allow)
                if hit:
                    reason, detail = "allowlist", f"{ind} ({hit})"
            if reason is None and eff_exp < today:
                reason = "expired"
                detail = (f"{ind} (expires {rec['expires']})" if rec["expires"]
                          else f"{ind} (last_seen {rec['last_seen']}, default ttl {ttl}d)")
            if reason is None and rec["tlp"] == "TLP:RED" and not args.allow_red:
                reason, tlp_note = "tlp_red", True
            if reason:
                drops[reason].append(detail)
                manifest.append(manifest_row(rec, "-", f"drop_{reason}", eff_exp))
                continue
            demoted = any(p.lower() in rec["threat"].lower() for p in args.demote)
            lst = "high" if rec["confidence"] >= args.high and not demoted else "low"
            rec = dict(rec, eff_exp=eff_exp, lab=lab)
            kept[(lst, typ)].append(rec)
            manifest.append(manifest_row(rec, lst, "kept_demoted" if demoted and rec["confidence"] >= args.high
                                         else "kept", eff_exp))

        # ---- report
        say(f"L1-06 feed-to-cdb  today={today}  feed={args.feed}  rows={len(raws)}")
        for lst, typ, _ in LISTS:
            items = kept[(lst, typ)]
            names = ", ".join(r["indicator"] + (" (LAB-TEST)" if r["lab"] else "") for r in items)
            say(f"  kept   {lst:<5} {typ:<7} {len(items):<3} {names}".rstrip())
        for reason in DROP_ORDER:
            if drops[reason]:
                text = ", ".join(drops[reason])
                if reason == "tlp_red" and tlp_note:
                    text += " (use --allow-red only with the source's consent)"
                say(f"  drop   {reason:<13} {len(drops[reason]):<3} {text}")
        if args.demote:
            say(f"  demote patterns: {', '.join(repr(p) for p in args.demote)}")
        for w in sorted(warnings):
            say(f"  warning: {w}")

        # ---- write
        changed = False
        counts: list[str] = []
        for lst, typ, fname in LISTS:
            lines = [f"{r['indicator']}:{clean(r['source'])}|{clean(r['threat'])}|{r['confidence']}|"
                     f"{r['eff_exp'].isoformat()}" for r in kept[(lst, typ)]]
            content = "\n".join(lines) + ("\n" if lines else "")
            changed |= write_atomic(out_dir / fname, content, args.dry_run)
            counts.append(f"{fname} ({len(lines)})")
        manifest.sort(key=lambda m: m["_line"])   # same order as the feed
        man_path = out_dir / "l106-manifest.csv"
        if args.dry_run:
            say("dry run: nothing written")
        else:
            fd, tmp = tempfile.mkstemp(dir=str(out_dir), prefix=".l106-manifest.")
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=MANIFEST_COLS, lineterminator="\n", extrasaction="ignore")
                w.writeheader()
                w.writerows(manifest)
            os.chmod(tmp, 0o640)
            try:
                shutil.chown(tmp, group="wazuh")
            except (LookupError, PermissionError, OSError):
                pass
            os.replace(tmp, man_path)
            say(f"wrote {out_dir / counts[0]}, " + ", ".join(counts[1:]))
            say(f"wrote {man_path} ({len(manifest)} decisions)")
        say(f"lists changed: {'yes' if changed else 'no'}")
        return 0 if changed else 10
    except (FeedError, OSError, csv.Error, ValueError) as exc:
        sys.stderr.write(f"L1-06 feed-to-cdb ERROR: {exc}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
