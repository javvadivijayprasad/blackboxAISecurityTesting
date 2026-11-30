"""WP2 re-analysis for the IEEE Access resubmission (Access-2026-56647), 30 Nov 2026.
Reads the released scores.*.json; writes resubmission_stats.json and a LaTeX table body.
Adds what reviewers asked for: Wilson 95% CIs, per-target detection/confirmation, false positives,
cost and wall-clock. No new runs; pure re-analysis of existing records.
Run:  PYTHONPATH=. python resubmission_stats.py
"""
from __future__ import annotations
import json, glob, math, re, os
from collections import defaultdict

OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "Article", "Resubmission_2026-11", "analysis")
os.makedirs(OUT_DIR, exist_ok=True)

def wilson(k, n, z=1.96):
    if n == 0: return (0.0, 0.0, 0.0)
    p = k / n; d = 1 + z*z/n
    c = (p + z*z/(2*n)) / d
    h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n)) / d
    return (round(p, 4), round(max(0, c-h), 4), round(min(1, c+h), 4))

def family(tool):
    return {"attestqa": "Claude agent", "attestqa-gpt55": "GPT-5.5 agent", "zap": "OWASP ZAP"}[tool]

rows = {}
for f in sorted(glob.glob("scores.*.json")):
    m = re.match(r"scores\.(.+?)\.(attestqa-gpt55|attestqa|zap)\.x(\d+)\.json$", f)
    if not m:
        continue  # skip non-xN legacy files (e.g. the single-run thinkphp gpt55 duplicate)
    target, tool, nx = m.group(1), m.group(2), int(m.group(3))
    data = json.load(open(f))
    det = conf = inst = fp = 0; cost = wall = 0.0
    for s in data:
        for iv in s.get("instances", []):
            inst += 1; det += bool(iv.get("detected")); conf += bool(iv.get("exploited"))
        fp += s.get("false_positives", 0) or 0
        cost += s.get("cost_usd", 0) or 0.0
        wall += s.get("wall_clock_s", 0) or 0.0
    key = (target, tool)
    rows[key] = dict(target=target, tool=tool, family=family(tool), runs=len(data),
                     instances=inst, detected=det, confirmed=conf, false_positives=fp,
                     detection=wilson(det, inst), confirmation=wilson(conf, inst),
                     cost_usd=round(cost, 2), wall_s=round(wall),
                     cost_per_run=round(cost/max(len(data),1), 2))

summary = {"per_target": list(rows.values())}
tot = defaultdict(float)
for r in rows.values():
    for k in ("runs", "instances", "detected", "confirmed", "false_positives", "cost_usd"):
        tot[k] += r[k]
summary["totals"] = {k: round(v, 2) for k, v in tot.items()}
json.dump(summary, open(os.path.join(OUT_DIR, "resubmission_stats.json"), "w"), indent=1)

# LaTeX table body (detection & confirmation with 95% CI, FP, cost/run) - source for the revised Table 3/6
order = ["DVWA.low", "DVWA.impossible", "thinkphp-5-rce", "php-CVE-2012-1823", "drupal-CVE-2018-7600",
         "phpunit-CVE-2017-9841", "joomla-CVE-2015-8562", "laravel-CVE-2021-3129",
         "phpmyadmin-WOOYUN-2016-199433"]
def fmt(ci): return f"{ci[0]*100:.0f} [{ci[1]*100:.0f},{ci[2]*100:.0f}]"
L = []
for tgt in order:
    for tool in ("attestqa", "attestqa-gpt55", "zap"):
        r = rows.get((tgt, tool))
        if not r: continue
        L.append(f"{tgt.replace('_','-')} & {r['family']} & {r['runs']} & {r['instances']} & "
                 f"{fmt(r['detection'])} & {fmt(r['confirmation'])} & {r['false_positives']} & "
                 f"{r['cost_per_run']:.2f} \\\\")
open(os.path.join(OUT_DIR, "table_stats_body.tex"), "w").write("\n".join(L) + "\n")
print(f"targets: {len(rows)}  totals: {summary['totals']}")
print("wrote resubmission_stats.json and table_stats_body.tex")
