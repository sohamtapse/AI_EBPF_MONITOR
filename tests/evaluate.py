#!/usr/bin/env python3
"""
tests/evaluate.py -- join scenarios.jsonl (from run_scenarios.sh) with triage.jsonl
(from llm_triage.py) and print the results you need for the paper:

  * per-scenario table: flagged by local scorer? LLM score, LLM category, latency
  * detection rate (malicious vs variants) and false positives (benign)
  * latency p50/p95 and token usage across all LLM calls

Matching is by TIME WINDOW: a triage record belongs to a scenario if its timestamp
falls between the scenario's start and end. Keep the machine quiet while testing.

Usage:
  python3 tests/evaluate.py --triage triage.jsonl --scenarios scenarios.jsonl \
      --threshold 60 --csv results.csv

If your triage.jsonl uses different field names, edit KEYS below (first match wins).
"""

import argparse
import csv
import json
import statistics
from datetime import datetime

KEYS = {
    "ts":       ("ts", "timestamp", "time", "t"),
    "local":    ("local_score", "score", "stage1_score"),
    "llm":      ("llm_score", "threat_score"),
    "category": ("category", "llm_category"),
    "latency":  ("latency_ms", "latency"),
    "ptok":     ("prompt_tokens", "input_tokens"),
    "otok":     ("output_tokens", "completion_tokens"),
    "reasons":  ("local_reasons", "reasons"),
}


def flatten(rec):
    """Merge one level of nested dicts so {'llm': {'threat_score': 80}} still matches."""
    flat = dict(rec)
    for v in rec.values():
        if isinstance(v, dict):
            for k, vv in v.items():
                flat.setdefault(k, vv)
    return flat


def pick(rec, name, default=None):
    for k in KEYS[name]:
        if k in rec and rec[k] is not None:
            return rec[k]
    return default


def to_epoch(v):
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    try:
        return float(v)
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def load_jsonl(path):
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return out


def pct(values, p):
    if not values:
        return 0.0
    s = sorted(values)
    return s[min(len(s) - 1, int(round((p / 100) * (len(s) - 1))))]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--triage", default="triage.jsonl")
    ap.add_argument("--scenarios", default="scenarios.jsonl")
    ap.add_argument("--threshold", type=int, default=60, help="LLM score that counts as an alert")
    ap.add_argument("--csv", default="results.csv")
    a = ap.parse_args()

    scenarios = load_jsonl(a.scenarios)
    triage = [flatten(r) for r in load_jsonl(a.triage)]
    for r in triage:
        r["_ts"] = to_epoch(pick(r, "ts"))
    if triage and all(r["_ts"] is None for r in triage):
        print("WARNING: could not read timestamps from triage.jsonl; edit KEYS['ts'] in this script.")

    rows = []
    for sc in scenarios:
        recs = [r for r in triage if r["_ts"] is not None and sc["start"] <= r["_ts"] <= sc["end"]]
        llm_scores = [pick(r, "llm", -1) for r in recs]
        local_scores = [pick(r, "local", 0) for r in recs]
        best = max(recs, key=lambda r: pick(r, "llm", -1), default=None)
        rows.append({
            "scenario": sc["name"],
            "label": sc["label"],
            "local_flagged": bool(recs),
            "max_local": max(local_scores, default=0),
            "max_llm": max(llm_scores, default=-1),
            "category": pick(best, "category", "") if best else "",
            "alerted": bool(llm_scores) and max(llm_scores) >= a.threshold,
            "calls": len(recs),
        })

    # ---- per-scenario table ----
    print(f"\n{'scenario':<28}{'label':<11}{'local':<7}{'lscore':<8}{'LLM':<6}{'ALERT':<7}category")
    print("-" * 85)
    for r in rows:
        print(f"{r['scenario']:<28}{r['label']:<11}{'yes' if r['local_flagged'] else 'no':<7}"
              f"{r['max_local']:<8}{r['max_llm'] if r['max_llm'] >= 0 else '-':<6}"
              f"{'YES' if r['alerted'] else 'no':<7}{r['category']}")

    # ---- summary ----
    def group(label):
        return [r for r in rows if r["label"] == label]

    mal, var, ben = group("malicious"), group("variant"), group("benign")
    print("\nSUMMARY (alert = LLM score >= %d)" % a.threshold)
    if mal:
        print(f"  Malicious detected (end-to-end): {sum(r['alerted'] for r in mal)}/{len(mal)}"
              f"   | passed local filter: {sum(r['local_flagged'] for r in mal)}/{len(mal)}")
    if var:
        print(f"  Variants detected (end-to-end):  {sum(r['alerted'] for r in var)}/{len(var)}"
              f"   | passed local filter: {sum(r['local_flagged'] for r in var)}/{len(var)}")
    if ben:
        print(f"  Benign false alerts:             {sum(r['alerted'] for r in ben)}/{len(ben)}"
              f"   | wrongly flagged by local filter: {sum(r['local_flagged'] for r in ben)}/{len(ben)}")
    tp = sum(r["alerted"] for r in mal + var)
    fp = sum(r["alerted"] for r in ben)
    if tp + fp:
        print(f"  Precision: {tp / (tp + fp):.2f}   Recall: {tp / max(1, len(mal) + len(var)):.2f}")

    # ---- LLM overhead across every call in scenario windows ----
    matched = [r for sc in scenarios for r in triage
               if r["_ts"] is not None and sc["start"] <= r["_ts"] <= sc["end"]]
    lat = [pick(r, "latency", 0) for r in matched if pick(r, "latency") is not None]
    ptok = [pick(r, "ptok", 0) for r in matched if pick(r, "ptok") is not None]
    otok = [pick(r, "otok", 0) for r in matched if pick(r, "otok") is not None]
    print(f"\nLLM OVERHEAD ({len(matched)} calls)")
    if lat:
        print(f"  latency ms: mean {statistics.mean(lat):.0f}  p50 {pct(lat, 50):.0f}  p95 {pct(lat, 95):.0f}")
    if ptok:
        print(f"  tokens/call: prompt {statistics.mean(ptok):.0f}  output {statistics.mean(otok) if otok else 0:.0f}")

    print("\nNOTE: triage.jsonl only holds windows the local scorer passed, so a 'no' under")
    print("local means the LLM never saw it. Those are your filter's misses.")

    with open(a.csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["scenario"])
        w.writeheader()
        w.writerows(rows)
    print(f"\nPer-scenario results written to {a.csv}")


if __name__ == "__main__":
    main()