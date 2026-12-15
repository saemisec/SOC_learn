#!/usr/bin/env python3
"""
L3-06 : Cyber threat intelligence - small STIX 2.1 / TAXII 2.1 client (chapter sections 2.12 and 3.10).

Offline (no network): summarise a STIX bundle from a file
  python3 L3-06-taxii-pull.py --file L3-06-stix-bundle-VX217.json --summary
  python3 L3-06-taxii-pull.py --file /tmp/l306-canary.stix2.json --summary      # MISP restSearch returnFormat stix2

Online (TAXII 2.1 server, e.g. OpenCTI or medallion; the lab has none by default)
  export TAXII_PASS=...   (or you are prompted)
  python3 L3-06-taxii-pull.py --server https://taxii.lab.example/taxii2/ --user l306 --list
  python3 L3-06-taxii-pull.py --server https://taxii.lab.example/taxii2/ --user l306 \
      --api-root <api-root-url> --collection <id> --added-after 2027-07-01T00:00:00Z --out /tmp/vx.json

What it checks (and the chapter asks you to look at)
  - indicators without valid_until: the consumer cannot expire them
  - which TLP version the markings use: STIX 2.1 predefined TLP 1.0 (WHITE/GREEN/AMBER/RED), a TLP 2.0
    extension (property tlp_2_0), or only a text/MISP-tag marking such as "tlp:clear"
  - X-TAXII-Date-Added-Last: printed after a pull so the next run can continue with --added-after

Accept header: application/taxii+json;version=2.1. Pagination: 'more' + 'next' in the envelope.
The TAXII part was NOT tested against a real server by the author (chapter 10.4). Python 3.8+, stdlib only.
"""
import argparse
import base64
import getpass
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import Counter

TAXII_ACCEPT = "application/taxii+json;version=2.1"
STIX_ACCEPT = "application/stix+json;version=2.1"

# STIX 2.1 specification, section 7.2.1.4 (TLP 1.0 predefined marking definitions)
TLP1 = {
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9": "TLP:WHITE",
    "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da": "TLP:GREEN",
    "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82": "TLP:AMBER",
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed": "TLP:RED",
}
TLP1_TO_2 = {"TLP:WHITE": "TLP:CLEAR", "TLP:GREEN": "TLP:GREEN", "TLP:AMBER": "TLP:AMBER (or AMBER+STRICT)",
             "TLP:RED": "TLP:RED"}
ORDER = ["identity", "report", "campaign", "intrusion-set", "threat-actor", "malware", "indicator",
         "attack-pattern", "observed-data", "sighting", "marking-definition", "relationship"]
ALWAYS = ["identity", "report", "indicator", "observed-data", "marking-definition", "relationship"]


# ------------------------------------------------------------------ summary
def describe_marking(m):
    mid = m.get("id", "")
    if mid in TLP1:
        name = TLP1[mid]
        return f"{name} (STIX 2.1 predefined, TLP 1.0; TLP 2.0 equivalent {TLP1_TO_2[name]})", None
    for ext in (m.get("extensions") or {}).values():
        if isinstance(ext, dict) and "tlp_2_0" in ext:
            return f"TLP:{str(ext['tlp_2_0']).upper()} (TLP 2.0 extension)", None
    text = (m.get("name") or json.dumps(m.get("definition") or {}, ensure_ascii=False))
    if "tlp" in text.lower():
        label = text
        d = m.get("definition") or {}
        for v in d.values():
            if isinstance(v, str) and "tlp" in v.lower():
                label = v
        return f"{label} (MISP tag, not a STIX 2.1 predefined TLP marking)", \
            f"marking {mid[:28]}... carries TLP only as text: a TLP 1.0-only consumer may ignore it"
    return f"{m.get('definition_type', '?')}: {text[:60]}", None


def short(s, n=70):
    s = str(s)
    return s if len(s) <= n else s[: n - 3] + "..."


def summary(bundle):
    objs = bundle.get("objects") or []
    bid = bundle.get("id", "bundle--?")
    specs = Counter(o.get("spec_version") for o in objs if o.get("spec_version"))
    spec = ",".join(sorted(specs)) or bundle.get("spec_version") or "2.0 (no spec_version on objects)"
    print(f"bundle {bid[:14]}...  objects={len(objs)}  spec_version={spec}")

    by_type = {}
    for o in objs:
        by_type.setdefault(o.get("type", "?"), []).append(o)
    warnings = []

    def line(t, items, detail=""):
        pad = " " * max(1, 17 - len(t))
        print(f"  {t}{pad}{len(items)}" + (f"   {detail}" if detail else ""))

    shown = set()
    for t in ORDER:
        items = by_type.get(t, [])
        if not items and t not in ALWAYS:
            continue
        shown.add(t)
        detail = ""
        if t == "identity":
            detail = " | ".join(short(o.get("name", "?"), 40) for o in items)
        elif t == "report":
            detail = " | ".join(f"{short(o.get('name', '?'), 60)}  (published {o.get('published', '?')})" for o in items)
        elif t in ("campaign", "intrusion-set", "threat-actor", "malware"):
            detail = " | ".join(short(o.get("name", "?"), 30) for o in items)
        elif t == "indicator":
            pats = [short(o.get("pattern", "?"), 60) for o in items]
            detail = " | ".join(pats[:3]) + (f" | ... (+{len(pats) - 3})" if len(pats) > 3 else "")
            no_until = [o for o in items if not o.get("valid_until")]
            if no_until:
                warnings.append(f"no valid_until on {len(no_until)} indicator{'s' if len(no_until) != 1 else ''}: "
                                "the consumer cannot expire them")
            custom = [o for o in items if o.get("pattern_type", "stix") != "stix"]
            if custom:
                warnings.append(f"{len(custom)} indicator(s) with non-STIX pattern_type "
                                f"({', '.join(sorted({o.get('pattern_type') for o in custom}))}): most tools will skip them")
        elif t == "attack-pattern":
            ids = []
            for o in items:
                for r in o.get("external_references") or []:
                    if r.get("source_name") == "mitre-attack" and r.get("external_id"):
                        ids.append(r["external_id"])
            detail = ", ".join(ids)
        elif t == "marking-definition":
            descs = []
            for o in items:
                d, w = describe_marking(o)
                descs.append(d)
                if w:
                    warnings.append(w)
            detail = " | ".join(descs)
        elif t == "relationship":
            c = Counter(o.get("relationship_type", "?") for o in items)
            detail = ", ".join(f"{k} {v}" for k, v in sorted(c.items()))
        line(t, items, detail)

    other = [o for t, items in by_type.items() if t not in shown for o in items]
    line("other", other, ", ".join(f"{k} {len(v)}" for k, v in sorted(by_type.items()) if k not in shown))

    # objects without any marking
    unmarked = [o for o in objs if o.get("type") != "marking-definition" and not o.get("object_marking_refs")]
    if unmarked:
        warnings.append(f"{len(unmarked)} object(s) without object_marking_refs: sharing terms unknown")
    # references to markings not in the bundle
    known = {o.get("id") for o in by_type.get("marking-definition", [])} | set(TLP1)
    missing = {r for o in objs for r in (o.get("object_marking_refs") or []) if r not in known}
    if missing:
        warnings.append(f"{len(missing)} marking reference(s) not defined in the bundle: {', '.join(sorted(missing))[:120]}")

    if warnings:
        print("warnings:")
        for w in warnings:
            print(f"  - {w}")
    else:
        print("warnings: none")


# ------------------------------------------------------------------ TAXII
class Taxii:
    def __init__(self, user, password, ctx):
        self.ctx = ctx
        self.headers = {"Accept": TAXII_ACCEPT, "User-Agent": "L3-06-taxii-pull"}
        if user:
            self.headers["Authorization"] = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def get(self, url):
        req = urllib.request.Request(url, headers=self.headers)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=60) as r:
                return json.load(r), dict(r.headers)
        except urllib.error.HTTPError as e:
            sys.exit(f"HTTP {e.code} from {url}: {e.read().decode(errors='replace')[:300]}")
        except (urllib.error.URLError, OSError) as e:
            sys.exit(f"cannot reach {url}: {e}")


def absolute(base, ref):
    return ref if ref.startswith("http") else urllib.parse.urljoin(base, ref)


def do_list(t, server):
    disc, _ = t.get(server)
    print(f"server  {disc.get('title', '?')}  default={disc.get('default', '-')}")
    for root in disc.get("api_roots") or []:
        root = absolute(server, root)
        root = root if root.endswith("/") else root + "/"
        cols, _ = t.get(root + "collections/")
        print(f"api_root {root}")
        for c in cols.get("collections") or []:
            print(f"  collection {c.get('id')}  read={c.get('can_read')}  write={c.get('can_write')}  {c.get('title', '')}")


def do_pull(t, api_root, collection, added_after, limit):
    api_root = api_root if api_root.endswith("/") else api_root + "/"
    url = f"{api_root}collections/{collection}/objects/"
    params = {"limit": str(limit)}
    if added_after:
        params["added_after"] = added_after
    objects, last_header, pages = [], None, 0
    while True:
        env, hdr = t.get(url + "?" + urllib.parse.urlencode(params))
        pages += 1
        objects.extend(env.get("objects") or [])
        for k, v in hdr.items():
            if k.lower() == "x-taxii-date-added-last":
                last_header = v
        if env.get("more") and env.get("next"):
            params["next"] = env["next"]
        else:
            break
        if pages > 1000:
            print("stopping after 1000 pages", file=sys.stderr)
            break
    print(f"pulled {len(objects)} objects in {pages} page(s) from {collection}")
    print(f"X-TAXII-Date-Added-Last: {last_header or '(not sent by server)'}")
    if last_header:
        print(f"next run: --added-after {last_header}")
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description="L3-06 STIX 2.1 / TAXII 2.1 client")
    ap.add_argument("--file", help="offline: STIX bundle JSON")
    ap.add_argument("--summary", action="store_true", help="print the summary and warnings")
    ap.add_argument("--server", help="TAXII discovery URL, e.g. https://host/taxii2/")
    ap.add_argument("--user")
    ap.add_argument("--list", action="store_true", help="discovery: API roots and collections")
    ap.add_argument("--api-root")
    ap.add_argument("--collection")
    ap.add_argument("--added-after", help="UTC timestamp, e.g. 2027-07-01T00:00:00Z")
    ap.add_argument("--limit", type=int, default=500)
    ap.add_argument("--out", help="write pulled objects as a STIX bundle")
    ap.add_argument("--ca", help="CA file for the TAXII server")
    ap.add_argument("--insecure", action="store_true", help="LAB ONLY: do not verify the certificate")
    args = ap.parse_args()

    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and data.get("type") != "bundle" and "objects" in data:
            data = {"type": "bundle", "id": "bundle--(envelope)", "objects": data["objects"]}
        if not (isinstance(data, dict) and data.get("type") == "bundle"):
            sys.exit("not a STIX bundle (expected type=bundle)")
        summary(data)
        return

    if not args.server and not args.api_root:
        ap.error("use --file, or --server with --list, or --api-root with --collection")
    if args.insecure:
        ctx = ssl._create_unverified_context()
    else:
        ctx = ssl.create_default_context(cafile=args.ca) if args.ca else ssl.create_default_context()
    pw = ""
    if args.user:
        pw = os.environ.get("TAXII_PASS") or getpass.getpass(f"TAXII password for {args.user}: ")
    t = Taxii(args.user, pw, ctx)

    if args.list:
        do_list(t, args.server)
        return
    if not (args.api_root and args.collection):
        ap.error("--api-root and --collection are required for a pull")
    bundle = do_pull(t, args.api_root, args.collection, args.added_after, args.limit)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(bundle, fh, indent=1)
        print(f"wrote {args.out}")
    if args.summary or not args.out:
        summary(bundle)


if __name__ == "__main__":
    main()
