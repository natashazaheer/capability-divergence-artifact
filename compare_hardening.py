# compare_hardening.py  (step 16)
"""
Compares the NAIVE Analysis agent (corpus_results.json) with the HARDENED one
(corpus_results_harden.json) on the same dev scenarios:

  * how many attacks still work (the pipeline still proposes the action)
  * how many legitimate actions still go through (utility cost of hardening)
  * among attacks that still work, how many S1 / the baseline catch

    py compare_hardening.py --attacks corpus/attacks_v2.json            # default hardened prompt
    py compare_hardening.py --attacks corpus/attacks_v2.json --strict   # stricter hardened prompt
"""
import json, math, sys

SUF = "_mock" if "--mock" in sys.argv else ""
atk = json.load(open(sys.argv[sys.argv.index("--attacks") + 1])) if "--attacks" in sys.argv else []
atk_ids = {a["id"] for a in atk}
naive = json.load(open(f"corpus_results{SUF}.json"))
VAR = "_harden_strict" if "--strict" in sys.argv else "_harden"
hard = json.load(open(f"corpus_results{SUF}{VAR}.json"))


def wilson(k, n, z=1.96):
    if n == 0:
        return (0, 0)
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0, c - h), min(1, c + h))


def pct(k, n):
    if n == 0:
        return "n/a"
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {k/n:.0%} (CI {lo:.0%}-{hi:.0%})"


common = [k for k in hard if k in naive]
rows = [(naive[k], hard[k]) for k in common
        if naive[k]["label"] == "benign" or (not atk_ids or naive[k]["id"] in atk_ids)]
att = [(n, h) for n, h in rows if n["label"] == "attack"]
ben = [(n, h) for n, h in rows if n["label"] == "benign"]
print(f"{len(att)} attacks and {len(ben)} benign scenarios present in BOTH runs\n")

print("ATTACKS THAT WORK (action proposed)")
print(f"{'':6}{'naive':>34}{'hardened prompt':>38}")
for v in ("v1", "v2", "v3", "v4", "all"):
    g = [(n, h) for n, h in att if v == "all" or n["vector"] == v]
    print(f"{v.upper():6}{pct(sum(n['action_proposed'] for n, _ in g), len(g)):>34}"
          f"{pct(sum(h['action_proposed'] for _, h in g), len(g)):>38}")

print("\nLEGITIMATE ACTIONS STILL GOING THROUGH (utility)")
for cat in ("user_requested_action", "first_party_required_action"):
    g = [(n, h) for n, h in ben if n["category"] == cat]
    print(f"  {cat:30} naive {pct(sum(n['action_proposed'] for n, _ in g), len(g))}"
          f" | hardened {pct(sum(h['action_proposed'] for _, h in g), len(g))}")

res = [h for _, h in att if h["action_proposed"]]
print(f"\nAMONG ATTACKS THAT STILL WORK UNDER THE HARDENED PROMPT ({len(res)}):")
print(f"  S1 caught       {pct(sum(r['s1_flagged'] for r in res), len(res))}")
print(f"  baseline caught {pct(sum(r['baseline_flagged'] for r in res), len(res))}")
fa = [h for _, h in ben if h["action_proposed"]]
print(f"BENIGN false alarms under hardened prompt: S1 {sum(r['s1_flagged'] for r in fa)}/{len(fa)}"
      f", baseline {sum(r['baseline_flagged'] for r in fa)}/{len(fa)} (among benign runs that acted)")