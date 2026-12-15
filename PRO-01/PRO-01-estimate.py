#!/usr/bin/env python3
"""
PRO-01 : Packaging the service
Effort, price and Wazuh storage estimate for a proposal (chapter sections 2.10 and 3.6).

What it does
  1. Storage: Wazuh indexer disk for the alert index, from the per-agent figures in the Wazuh 4.x indexer docs
     (90 days of alerts: workstation 1.5 GB, server 3.7 GB, network device 7.4 GB), scaled to the retention,
     replicas and headroom. If you measured a real value in a pilot, pass it with "measured_gb_per_agent_day"
     and the script shows both. The docs figures cover ALERTS only, not archives (logall), and not a heavy
     Sysmon config. They are a starting point, not a promise.
  2. Effort: three-point estimate per task (low, likely, high) -> PERT = (low + 4*likely + high) / 6.
     Project management overhead is added on top.
  3. Price options: fixed price (PERT + overhead + risk contingency), time and materials (PERT + overhead,
     with a cap = high + overhead), and retainers. Person-days are rounded UP to 0.5.

Where to run : any machine with Python 3.9+ (no extra packages). Lab: SRV-LNX01 or your own workstation.
How to run   : python3 PRO-01-estimate.py PRO-01-estimate-nmp.json
               python3 PRO-01-estimate.py PRO-01-estimate-nmp.json --markdown estimate-nmp.md
               python3 PRO-01-estimate.py --selftest
Input        : JSON, see PRO-01-estimate-nmp.json. "day_rate" and "currency" are placeholders: put your own.
Sensitive    : the input holds client asset counts and your prices. Commercial-confidential.

This is a planning aid. The numbers it prints are only as good as the WBS you feed it and the pilot you measure.
"""
import argparse
import json
import math
import sys

# Wazuh 4.x indexer docs: estimated GB per agent for 90 days of alerts (checked on the 4.12/4.13 pages, section 10.3)
DOCS_GB_90D = {"workstations": 1.5, "servers": 3.7, "network_devices": 7.4}
DISK_STEPS_GB = [250, 500, 750, 1000, 1500, 2000, 3000, 4000]
ALL_IN_ONE_LIMIT = 100  # quickstart: one host is "usually enough" up to about 100 endpoints (Wazuh docs)


def ceil_half(x):
    return math.ceil(round(x * 2, 6)) / 2


def pert(low, likely, high):
    if not (0 <= low <= likely <= high):
        raise ValueError(f"need 0 <= low <= likely <= high, got {low}, {likely}, {high}")
    return (low + 4 * likely + high) / 6


def storage(assets, retention_days, replicas, headroom, measured=None):
    servers = assets.get("servers_windows", 0) + assets.get("servers_linux", 0)
    counts = {"workstations": assets.get("workstations", 0), "servers": servers,
              "network_devices": assets.get("network_devices", 0)}
    raw_90 = sum(counts[k] * DOCS_GB_90D[k] for k in counts)
    docs_gb = raw_90 * retention_days / 90 * (1 + replicas) * (1 + headroom)
    agents = counts["workstations"] + counts["servers"]
    out = {"counts": counts, "agents": agents, "raw_90d_gb": raw_90, "docs_gb": docs_gb,
           "disk_gb": next((d for d in DISK_STEPS_GB if d >= docs_gb), DISK_STEPS_GB[-1]),
           "all_in_one_ok": agents + counts["network_devices"] <= ALL_IN_ONE_LIMIT}
    if measured is not None:
        out["measured_gb"] = (agents + counts["network_devices"]) * measured * retention_days * (1 + replicas) * (1 + headroom)
    return out


def phase_totals(wbs, pm_overhead):
    phases = {}
    for t in wbs:
        p = phases.setdefault(t["phase"], {"low": 0.0, "likely": 0.0, "high": 0.0, "pert": 0.0, "tasks": []})
        e = pert(t["low"], t["likely"], t["high"])
        p["low"] += t["low"]; p["likely"] += t["likely"]; p["high"] += t["high"]; p["pert"] += e
        p["tasks"].append((t["task"], t["low"], t["likely"], t["high"], e, t.get("owner", "consultant")))
    for p in phases.values():
        p["with_pm"] = p["pert"] * (1 + pm_overhead)
        p["high_with_pm"] = p["high"] * (1 + pm_overhead)
    return phases


def price_options(pd_pert_pm, pd_high_pm, contingency, rate):
    fixed_pd = ceil_half(pd_pert_pm * (1 + contingency))
    tm_pd = ceil_half(pd_pert_pm)
    cap_pd = ceil_half(pd_high_pm)
    return {"fixed_pd": fixed_pd, "fixed": fixed_pd * rate,
            "tm_pd": tm_pd, "tm": tm_pd * rate, "cap_pd": cap_pd, "cap": cap_pd * rate}


def report(cfg, md=False):
    rate, cur = cfg["day_rate"], cfg.get("currency", "U")
    st = storage(cfg["assets"], cfg.get("retention_days", 90), cfg.get("replicas", 0),
                 cfg.get("headroom", 0.3), cfg.get("measured_gb_per_agent_day"))
    phases = phase_totals(cfg["wbs"], cfg.get("pm_overhead", 0.15))
    out = []
    w = out.append
    w(f"Estimate for {cfg.get('client', '-')}  (rate {rate} {cur}/person-day, PM overhead {cfg.get('pm_overhead', 0.15):.0%}, "
      f"fixed-price contingency {cfg.get('contingency_fixed', 0.2):.0%})")
    w("")
    c = st["counts"]
    w(f"Storage (alerts index, {cfg.get('retention_days', 90)} days, replicas {cfg.get('replicas', 0)}, headroom {cfg.get('headroom', 0.3):.0%})")
    w(f"  assets: {c['workstations']} workstations, {c['servers']} servers, {c['network_devices']} network devices -> {st['agents']} agents")
    w(f"  docs-based raw 90 days: {st['raw_90d_gb']:.1f} GB -> with retention/replicas/headroom: {st['docs_gb']:.1f} GB -> disk step {st['disk_gb']} GB")
    if "measured_gb" in st:
        w(f"  measured-based: {st['measured_gb']:.1f} GB (from measured_gb_per_agent_day = {cfg['measured_gb_per_agent_day']})")
    if not st["all_in_one_ok"]:
        w(f"  NOTE: more than {ALL_IN_ONE_LIMIT} endpoints -> plan a separate indexer node (Wazuh docs: all-in-one is usually enough up to ~100)")
    w("")
    w(f"{'phase':<34} {'low':>6} {'likely':>7} {'high':>6} {'PERT':>6} {'+PM':>6}")
    for name, p in phases.items():
        w(f"{name:<34} {p['low']:>6.1f} {p['likely']:>7.1f} {p['high']:>6.1f} {p['pert']:>6.2f} {p['with_pm']:>6.2f}")
    w("")
    for opt in cfg.get("options", []):
        sel = [phases[n] for n in opt["phases"]]
        pd_pm = sum(p["with_pm"] for p in sel)
        pd_high = sum(p["high_with_pm"] for p in sel)
        po = price_options(pd_pm, pd_high, cfg.get("contingency_fixed", 0.2), rate)
        w(f"Option '{opt['name']}' = {', '.join(opt['phases'])}")
        w(f"  fixed price : {po['fixed_pd']:.1f} pd = {po['fixed']:,.0f} {cur}")
        w(f"  T&M         : estimate {po['tm_pd']:.1f} pd = {po['tm']:,.0f} {cur}, cap {po['cap_pd']:.1f} pd = {po['cap']:,.0f} {cur}")
    for r in cfg.get("retainers", []):
        per = r["pd_per_period"] * rate
        w(f"Retainer '{r['name']}': {r['pd_per_period']} pd per {r['period']} = {per:,.0f} {cur} per {r['period']}, "
          f"unused days: {r.get('unused', 'expire at period end')}")
    text = "\n".join(out)
    if md:
        text = "```text\n" + text + "\n```\n"
    return text


def selftest():
    assert ceil_half(22.81) == 23.0 and ceil_half(27.37) == 27.5 and ceil_half(6.0) == 6.0
    assert abs(pert(1.5, 2, 3) - 2.0833333) < 1e-6
    try:
        pert(3, 2, 1)
        raise AssertionError("pert should reject low > likely")
    except ValueError:
        pass
    st = storage({"workstations": 80, "servers_windows": 10, "servers_linux": 0, "network_devices": 10}, 90, 0, 0)
    assert abs(st["raw_90d_gb"] - 231.0) < 1e-6, st  # Wazuh docs example: 80 / 10 / 10 -> 231 GB
    po = price_options(10.0, 14.0, 0.2, 100)
    assert po == {"fixed_pd": 12.0, "fixed": 1200.0, "tm_pd": 10.0, "tm": 1000.0, "cap_pd": 14.0, "cap": 1400.0}
    print("selftest OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="PRO-01 effort, price and storage estimate")
    ap.add_argument("input", nargs="?", help="JSON input, e.g. PRO-01-estimate-nmp.json")
    ap.add_argument("--markdown", help="also write the report as a Markdown code block to this file")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.input:
        ap.error("input JSON required")
    try:
        with open(a.input, encoding="utf-8") as fh:
            cfg = json.load(fh)
        text = report(cfg)
    except (OSError, ValueError, KeyError) as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 2
    print(text)
    if a.markdown:
        with open(a.markdown, "w", encoding="utf-8") as fh:
            fh.write(report(cfg, md=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
