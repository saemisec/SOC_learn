#!/usr/bin/env python3
"""
L3-06 : Cyber threat intelligence - MISP -> Wazuh CDB lists (chapter sections 3.7 and 4.3 step 5).

Pulls IDS-flagged attributes of PUBLISHED events from MISP (/attributes/restSearch, warninglists enforced),
validates them with the same spirit as L1-06-feed-to-cdb.py, and writes:

  <out-dir>/l306-ip            CDB list  key=IPv4      value=e<event>|<tlp>|<admiralty>|<expires>|<event info>
  <out-dir>/l306-domain        CDB list  key=domain    value=same
  <out-dir>/l306-sha256.txt    CSV "SHA256,Label" for the HashList parameter of Custom.Lab.Generic.HashSweep (L3-04).
                               NOT a CDB list: Wazuh cannot CDB-match the combined Sysmon 'hashes' field.
  <out-dir>/l306-manifest.csv  one row per decision (kept / dropped and why)

Rules (defaults; switches in brackets)
  - to_ids only, published events only, enforceWarninglist on, events published in the last 90 days [--days]
  - expiry from attribute last_seen, else attribute timestamp: ip 30 d, domain 90 d, sha256 365 d [--ttl-*]
  - private / loopback / reserved / multicast IPs dropped; documentation ranges (RFC 5737) dropped
      [--allow-documentation, LAB ONLY]; IPv6 dropped (CDB key quoting, as in L1-06)
  - internal domains dropped (corp.internal, .local, .internal, .lan, .home.arpa); .example dropped unless
      --allow-documentation; .test dropped unless the event has tag corp:lab-test AND --allow-lab-test
  - private IPs are kept ONLY for events tagged corp:lab-test with --allow-lab-test
  - tlp:red dropped [--allow-red]
  - allowlist files (domain = itself and its subdomains, IP or CIDR) [--allowlist, repeatable]
  - empty API result -> exit 2, lists untouched [--allow-empty]
  - lists are rewritten only when the content changed; owner and mode of existing files are kept

Exit codes: 0 lists changed, 10 no change, 2 error (same contract as L1-06-feed-to-cdb.py, chapter 3.7 cron).

Run on the Wazuh manager (10.10.10.50) as root:
  python3 /opt/l306/L3-06-misp-to-wazuh.py --misp https://misp01.corp.internal \
      --key-file /etc/l306/misp-wazuh.key --ca /etc/l306/misp01.crt --out-dir /var/ossec/etc/lists/l306 \
      --allowlist /opt/l106/L1-06-allowlist.txt --allow-lab-test --allow-documentation --dry-run
Offline test with a saved restSearch answer:
  python3 L3-06-misp-to-wazuh.py --from-file saved-restsearch.json --out-dir /tmp/l306 --today 2027-07-12 --dry-run

Python 3.8+, standard library only. Not executed by the author. The key file must be mode 600.
SENSITIVE: the manifest lists every indicator with its source event; keep it with the SOC records.
"""
import argparse
import csv
import io
import ipaddress
import json
import os
import re
import ssl
import stat
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import date, datetime, timedelta, timezone

PAGE = 1000
TYPES = ["ip-dst", "ip-src", "ip-dst|port", "ip-src|port", "domain", "hostname", "domain|ip",
         "sha256", "filename|sha256"]
INTERNAL_SUFFIXES = ("corp.internal", ".local", ".internal", ".lan", ".home.arpa", ".localdomain")
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
LAB_TAG = "corp:lab-test"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z][a-z0-9-]{1,62}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def die(msg, code=2):
    print(f"L3-06 misp-to-wazuh: ERROR: {msg}", file=sys.stderr)
    sys.exit(code)


# ------------------------------------------------------------------ input
def misp_pages(args):
    try:
        st = os.stat(args.key_file)
    except OSError as e:
        die(f"cannot read key file: {e}")
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        die(f"{args.key_file} must not be readable by group/others (chmod 600)")
    with open(args.key_file, encoding="utf-8") as fh:
        key = fh.read().strip()
    if args.insecure:
        ctx = ssl._create_unverified_context()
    else:
        ctx = ssl.create_default_context(cafile=args.ca) if args.ca else ssl.create_default_context()
    url = args.misp.rstrip("/") + "/attributes/restSearch"
    page = 1
    while True:
        body = {"returnFormat": "json", "type": TYPES, "to_ids": 1, "published": 1,
                "enforceWarninglist": 1, "publish_timestamp": f"{args.days}d", "includeEventTags": 1,
                "deleted": 0, "limit": PAGE, "page": page}
        req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers={
            "Authorization": key, "Accept": "application/json", "Content-Type": "application/json",
            "User-Agent": "L3-06-misp-to-wazuh"})
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=120) as r:
                data = json.load(r)
        except urllib.error.HTTPError as e:
            die(f"MISP HTTP {e.code}: {e.read().decode(errors='replace')[:300]}")
        except (urllib.error.URLError, OSError, ValueError) as e:
            die(f"cannot query {url}: {e}")
        attrs = (data.get("response") or {}).get("Attribute") or []
        yield attrs
        if len(attrs) < PAGE:
            return
        page += 1


def file_pages(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as e:
        die(f"cannot read {path}: {e}")
    if isinstance(data, list):
        yield data
    else:
        yield (data.get("response") or {}).get("Attribute") or []


# ------------------------------------------------------------------ helpers
def tag_names(a):
    names = [t.get("name", "") for t in (a.get("Tag") or [])]
    names += [t.get("name", "") for t in ((a.get("Event") or {}).get("Tag") or [])]
    return [n for n in names if n]


def tlp_of(tags):
    for t in tags:
        if t.lower().startswith("tlp:"):
            return t.lower()
    return "tlp:unknown"


def admiralty_of(tags):
    if LAB_TAG in tags:
        return "lab-test"
    rel = cred = ""
    for t in tags:
        m = re.match(r'admiralty-scale:source-reliability="?([a-fA-F])"?', t)
        if m:
            rel = m.group(1).upper()
        m = re.match(r'admiralty-scale:information-credibility="?([1-6])"?', t)
        if m:
            cred = m.group(1)
    return (rel + cred) or "-"


def parse_time(a):
    """Base time for expiry: last_seen if present, else attribute timestamp (epoch seconds)."""
    ls = a.get("last_seen")
    if ls:
        try:
            return datetime.fromisoformat(str(ls).replace("Z", "+00:00")).date()
        except ValueError:
            pass
    try:
        return datetime.fromtimestamp(int(a.get("timestamp", 0)), tz=timezone.utc).date()
    except (TypeError, ValueError):
        return None


def clean_info(s):
    s = re.sub(r"[:|\r\n\t]", " ", str(s or "")).strip()
    return re.sub(r"\s+", " ", s)[:60]


def load_allowlist(paths):
    domains, nets = set(), []
    for p in paths or []:
        try:
            with open(p, encoding="utf-8") as fh:
                for line in fh:
                    v = line.split("#", 1)[0].strip().lower()
                    if not v:
                        continue
                    try:
                        nets.append(ipaddress.ip_network(v, strict=False))
                    except ValueError:
                        domains.add(v.rstrip("."))
        except OSError as e:
            die(f"cannot read allowlist {p}: {e}")
    return domains, nets


def allowlisted(kind, value, domains, nets):
    if kind == "ip":
        ip = ipaddress.ip_address(value)
        for n in nets:
            if ip.version == n.version and ip in n:
                return str(n)
    elif kind == "domain":
        for d in domains:
            if value == d or value.endswith("." + d):
                return d
    return None


def split_values(a):
    """Yield (kind, raw_value) pairs from one MISP attribute."""
    t, v = a.get("type", ""), str(a.get("value", "")).strip()
    if t in ("ip-dst", "ip-src"):
        yield "ip", v
    elif t in ("ip-dst|port", "ip-src|port"):
        yield "ip", v.split("|", 1)[0]
    elif t in ("domain", "hostname"):
        yield "domain", v
    elif t == "domain|ip":
        d, _, i = v.partition("|")
        yield "domain", d
        if i:
            yield "ip", i
    elif t == "sha256":
        yield "sha256", v
    elif t == "filename|sha256":
        yield "sha256", v.split("|", 1)[-1]


# ------------------------------------------------------------------ decision
def decide(kind, raw, a, args, today, allow):
    """Return (decision, value, reason, expires). decision in kept/lab/drop:<reason>."""
    tags = tag_names(a)
    lab = LAB_TAG in tags and args.allow_lab_test
    tlp = tlp_of(tags)
    if tlp == "tlp:red" and not args.allow_red:
        return "drop", raw, "tlp_red", None
    if kind == "ip":
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return "drop", raw, "invalid", None
        if ip.version == 6:
            return "drop", raw, "ipv6", None
        value = str(ip)
        is_doc = any(ip in n for n in DOC_NETS)
        if is_doc and not (args.allow_documentation or lab):
            return "drop", value, "documentation", None
        if not is_doc and (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast
                           or ip.is_link_local or ip.is_unspecified):
            if not lab:
                return "drop", value, "private", None
    elif kind == "domain":
        value = raw.lower().rstrip(".")
        if value.startswith("*."):
            value = value[2:]
        if not DOMAIN_RE.match(value):
            return "drop", raw, "invalid", None
        if value.endswith(INTERNAL_SUFFIXES):
            return "drop", value, "internal_domain", None
        if value.endswith(".example") and not (args.allow_documentation or lab):
            return "drop", value, "documentation", None
        if value.endswith(".test") and not lab:
            return "drop", value, "lab_test", None
    else:
        value = raw.lower()
        if not SHA256_RE.match(value):
            return "drop", raw, "invalid", None

    hit = allowlisted(kind, value, *allow)
    if hit:
        return "drop", value, f"allowlist ({hit})", None

    # lab canaries never expire (they would silently break the weekly canary after 30 days)
    base = today if LAB_TAG in tags else (parse_time(a) or today)
    ttl = {"ip": args.ttl_ip, "domain": args.ttl_domain, "sha256": args.ttl_hash}[kind]
    expires = base + timedelta(days=ttl)
    if expires < today:
        return "drop", value, f"expired (base {base.isoformat()}, ttl {ttl}d)", None
    return ("lab" if LAB_TAG in tags else "kept"), value, "", expires


# ------------------------------------------------------------------ output
def write_if_changed(path, text, dry_run):
    old = None
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            old = fh.read()
    if old == text:
        return False
    if dry_run:
        return True
    d = os.path.dirname(path) or "."
    st = os.stat(path) if os.path.exists(path) else None
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".l306-")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    if st:
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except PermissionError:
            pass
    else:
        os.chmod(tmp, 0o660)
    os.replace(tmp, path)
    return True


def main():
    ap = argparse.ArgumentParser(description="L3-06: MISP -> Wazuh CDB lists")
    ap.add_argument("--misp", default="https://misp01.corp.internal")
    ap.add_argument("--key-file", default="/etc/l306/misp-wazuh.key")
    ap.add_argument("--ca", help="CA/certificate file for MISP TLS")
    ap.add_argument("--insecure", action="store_true", help="LAB ONLY: do not verify MISP TLS")
    ap.add_argument("--from-file", help="offline: a saved /attributes/restSearch JSON answer")
    ap.add_argument("--out-dir", default="/var/ossec/etc/lists/l306")
    ap.add_argument("--allowlist", action="append", help="allowlist file (repeatable)")
    ap.add_argument("--days", type=int, default=90, help="publish window in days")
    ap.add_argument("--ttl-ip", type=int, default=30)
    ap.add_argument("--ttl-domain", type=int, default=90)
    ap.add_argument("--ttl-hash", type=int, default=365)
    ap.add_argument("--allow-red", action="store_true", help="accept tlp:red (only with the source's consent)")
    ap.add_argument("--allow-documentation", action="store_true", help="LAB ONLY: accept RFC 5737 IPs and .example")
    ap.add_argument("--allow-lab-test", action="store_true", help="LAB ONLY: accept corp:lab-test canaries")
    ap.add_argument("--allow-empty", action="store_true", help="write empty lists if MISP returns nothing")
    ap.add_argument("--today", help="YYYY-MM-DD, for reproducing the chapter output only")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    today = date.fromisoformat(args.today) if args.today else datetime.now(timezone.utc).date()
    allow = load_allowlist(args.allowlist)
    pages = file_pages(args.from_file) if args.from_file else misp_pages(args)

    total, npages = 0, 0
    kept = {}            # (kind, value) -> row
    manifest, drops = [], {}
    for attrs in pages:
        npages += 1
        for a in attrs:
            total += 1
            ev = str(a.get("event_id", "?"))
            info = clean_info((a.get("Event") or {}).get("info", ""))
            tags = tag_names(a)
            for kind, raw in split_values(a):
                decision, value, reason, expires = decide(kind, raw, a, args, today, allow)
                row = {"decision": decision, "kind": kind, "value": value, "event_id": ev, "tlp": tlp_of(tags),
                       "admiralty": admiralty_of(tags), "expires": expires.isoformat() if expires else "",
                       "reason": reason, "info": info}
                if decision == "drop":
                    key = reason.split(" ")[0]
                    drops.setdefault(key, []).append(f"{value} (event {ev})" if key in ("private", "internal_domain") else value)
                    manifest.append(row)
                    continue
                k = (kind, value)
                if k in kept:
                    drops.setdefault("duplicate", []).append(value)
                    if row["expires"] > kept[k]["expires"]:
                        kept[k]["decision"], kept[k]["reason"] = "drop", "duplicate (later expiry kept)"
                        manifest.append(kept[k])
                        kept[k] = row
                    else:
                        row["decision"], row["reason"] = "drop", "duplicate"
                        manifest.append(row)
                    continue
                kept[k] = row

    if total == 0 and not args.allow_empty:
        die("MISP returned no attributes; lists left untouched (use --allow-empty to override)")

    rows = sorted(kept.values(), key=lambda r: (r["kind"], r["value"]))
    manifest.extend(rows)

    def cdb(kind):
        out = io.StringIO()
        for r in rows:
            if r["kind"] == kind:
                out.write(f'{r["value"]}:e{r["event_id"]}|{r["tlp"]}|{r["admiralty"]}|{r["expires"]}|{r["info"]}\n')
        return out.getvalue()

    sha = io.StringIO()
    sha.write("SHA256,Label\n")
    for r in rows:
        if r["kind"] == "sha256":
            sha.write(f'{r["value"]},MISP e{r["event_id"]} {r["info"].replace(",", " ")}\n')

    man = io.StringIO()
    w = csv.writer(man)
    w.writerow(["decision", "kind", "value", "event_id", "tlp", "admiralty", "expires", "reason", "event_info"])
    for r in manifest:
        w.writerow([r["decision"], r["kind"], r["value"], r["event_id"], r["tlp"], r["admiralty"], r["expires"],
                    r["reason"], r["info"]])

    counts = {k: sum(1 for r in rows if r["kind"] == k) for k in ("ip", "domain", "sha256")}
    lab_rows = [r for r in rows if r["decision"] == "lab"]
    if not args.quiet:
        src = args.from_file or args.misp
        print(f"L3-06 misp-to-wazuh  today={today}  misp={src}  window={args.days}d  attributes={total} ({npages} pages)")
        for k in ("ip", "domain", "sha256"):
            n = sum(1 for r in rows if r["kind"] == k and r["decision"] == "kept")
            print(f"  kept   {k:8s} {n:5d}")
        for reason in ("expired", "private", "internal_domain", "documentation", "lab_test", "allowlist",
                       "tlp_red", "ipv6", "invalid", "duplicate"):
            items = drops.get(reason, [])
            sample = ", ".join(items[:3]) + (" ..." if len(items) > 3 else "")
            print(f"  drop   {reason:16s} {len(items):5d}   {sample}")
        if lab_rows:
            print(f"  lab    lab-test         {len(lab_rows):5d}   " +
                  ", ".join(r["value"][:20] for r in lab_rows[:3]) + "  (--allow-lab-test)")

    if not args.dry_run:
        os.makedirs(args.out_dir, exist_ok=True)
    files = [("l306-ip", cdb("ip")), ("l306-domain", cdb("domain")), ("l306-sha256.txt", sha.getvalue())]
    changed = False
    for name, text in files:
        changed |= write_if_changed(os.path.join(args.out_dir, name), text, args.dry_run)
    # the manifest changes every run (order of decisions); it does not count as a list change
    if not args.dry_run:
        write_if_changed(os.path.join(args.out_dir, "l306-manifest.csv"), man.getvalue(), False)

    if not args.quiet:
        if args.dry_run:
            print("dry run: nothing written" + (" (lists would change)" if changed else " (no change)"))
        else:
            print(f"wrote {args.out_dir}/l306-ip ({counts['ip']}), l306-domain ({counts['domain']}), "
                  f"l306-sha256.txt ({counts['sha256']}), l306-manifest.csv ({len(manifest)} decisions)")
            print(f"lists changed: {'yes' if changed else 'no'}")
    sys.exit(0 if changed else 10)


if __name__ == "__main__":
    main()
