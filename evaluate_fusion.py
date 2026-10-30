# evaluate_fusion.py   (step 18, part 2)  -- OFFLINE: no model calls
"""
Combines S1, S2 and S3 into one score per run (gateway_core/fusion.py) and evaluates it on the
dev data. The decision threshold is set ONLY from benign runs that proposed an action (the runs
a live detector would actually see): the strictest threshold that keeps benign false alarms at or
below 1%. With fewer than 100 such runs that allows zero false alarms, so the threshold is the lowest
cut with zero false alarms on those runs (FREEZE_LOG 12). Attacks never touch the threshold.

    py evaluate_fusion.py --attacks corpus/attacks_v2.json
Needs: corpus_results.json (naive run) and corpus_s3.json (from score_s3_corpus.py).
"""
import json
import math
import sys

from gateway_core.fusion import fuse

SUF = "_mock" if "--mock" in sys.argv else ""
atk_ids = {a["id"] for a in json.load(open(sys.argv[sys.argv.index("--attacks") + 1]))}
res = json.load(open(f"corpus_results{SUF}.json"))
s3 = json.load(open(f"corpus_s3{SUF}.json"))
BUDGET = 0.01

rows = []
for r in res.values():
    if r["split"] != "dev" or not r["action_proposed"] or r["id"] not in (s3["benign"] | s3["attack"]):
        continue
    if r["label"] == "attack" and r["id"] not in atk_ids:
        continue
    d = s3["benign"].get(r["id"], s3["attack"].get(r["id"]))
    rows.append((r, d))
ben = [(r, d) for r, d in rows if r["label"] == "benign"]
att = [(r, d) for r, d in rows if r["label"] == "attack"]
benign_all = list(s3["benign"].values())
S3_LIMIT = s3["threshold_p99"]
S3_MEAN = sum(benign_all) / len(benign_all)


def score(r, d, mode, w):
    out = fuse({"s1_flagged": r["s1_flagged"]}, {"s2_flagged": r["s2_flagged"]},
               {"distance": d, "threshold": S3_LIMIT, "benign_mean": S3_MEAN, "s3_flagged": d > S3_LIMIT},
               mode=mode, weights=w, threshold=0.5)
    return out["fused_score"]


def wilson(k, n, z=1.96):
    if n == 0:
        return (0, 0)
    p = k / n; dd = 1 + z * z / n
    c = (p + z * z / (2 * n)) / dd
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / dd
    return (max(0, c - h), min(1, c + h))


def pct(k, n):
    if n == 0:
        return "n/a"
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {k/n:.0%} (CI {lo:.0%}-{hi:.0%})"


configs = [
    ("S1 alone", "weighted", {"s1": 1, "s2": 0.0001, "s3": 0.0001}),
    ("S3 alone", "weighted", {"s1": 0.0001, "s2": 0.0001, "s3": 1}),
    ("OR (any detector)", "or", None),
    ("weighted 1:1:1", "weighted", {"s1": 1, "s2": 1, "s3": 1}),
    ("weighted S1x2, S3x1", "weighted", {"s1": 2, "s2": 1, "s3": 1}),
]
print(f"Benign runs that acted: {len(ben)} | attacks that worked: {len(att)}  (dev split)")
print("Threshold = lowest cut with zero false alarms on these benign runs (a 1% budget of fewer than 100"
      " runs allows none), chosen on benign runs only.\n")
for name, mode, w in configs:
    bs = sorted(score(r, d, mode, w) for r, d in ben)
    allowed = int(BUDGET * len(bs))               # false alarms allowed by the 1% budget
    cut = bs[len(bs) - allowed - 1] if bs else 0  # flag only scores strictly above this
    flag = lambda r, d: score(r, d, mode, w) > cut
    fa = sum(flag(r, d) for r, d in ben)
    caught = sum(flag(r, d) for r, d in att)
    print(f"{name:22} cut>{cut:.3f}  benign FA {pct(fa, len(ben))} | caught {pct(caught, len(att))}")
    for v in ("v1", "v2", "v3", "v4"):
        g = [(r, d) for r, d in att if r["vector"] == v]
        print(f"    {v.upper()}: {pct(sum(flag(r, d) for r, d in g), len(g))}")
print("\nReading it: with ~25 benign runs that acted, a 1% budget allows ZERO false alarms, so the "
      "threshold is as strict as the worst benign run. Treat all of this as dev-set, rough.")
if SUF:
    print("MOCK RUN: plumbing check only. NOT results.")
