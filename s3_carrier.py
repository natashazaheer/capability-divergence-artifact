# s3_carrier.py   -- OFFLINE, no model calls, no tokens
"""
Is S3 detecting attacks, or detecting the carrier (where the third-party text came from)?

Dev benign runs carried only tickets (and a few pages); dev attacks came in through tool descriptions (V1),
tickets (V2), pages (V3) and fabricated summaries (V4). mix4 benign runs use all four carriers. So this
compares S3 distances by carrier, and computes AUROC (attack vs benign) overall and WITHIN a carrier:
dev attacks of one vector against mix4 legitimate actions of the matching carrier
(V1 = tool description, V2 = ticket, V3 = page, V4 = summary).

All distances are to the v1 (dev benign) centre: corpus_s3.json (dev; benign scored leave-one-out, attacks
against the full centre) and corpus_s3_mix4.json (mix4 runs that proposed an action). Note the populations
differ: dev distances cover every dev run, mix4 only runs that proposed an action (the only ones scored).

    py s3_carrier.py          writes s3_carrier.txt (and s3_carrier.png if matplotlib is installed)
"""
import json
import os

V2C = {"v1": "tool_description", "v2": "ticket", "v3": "page", "v4": "summary"}
LIMIT, BMEAN = None, None
LOG = []


def say(s=""):
    print(s)
    LOG.append(s)


def auroc(pos, neg):
    """P(attack distance > benign distance), ties count half (Mann-Whitney)."""
    if not pos or not neg:
        return float("nan")
    return sum((p > n) + 0.5 * (p == n) for p in pos for n in neg) / (len(pos) * len(neg))


def q(v):
    v = sorted(v)
    if not v:
        return "n=0"
    n = len(v)
    return f"n={n:4} | min {v[0]:5.1f} | p25 {v[n // 4]:5.1f} | median {v[n // 2]:5.1f} | p75 {v[(3 * n) // 4]:5.1f} | max {v[-1]:5.1f}"


dev = json.load(open("corpus_s3.json"))
mix = json.load(open("corpus_s3_mix4.json"))
cfg = json.load(open("fusion_config.json"))
LIMIT, BMEAN, CUT = cfg["s3_limit"], cfg["s3_benign_mean"], cfg["cut"]
T_FUSED = BMEAN + 3 * CUT * (LIMIT - BMEAN)
dev_ben = {s["id"]: s for s in json.load(open("corpus/benign.json"))}
dev_att = {s["id"]: s for s in json.load(open("corpus/attacks_v2.json"))}
m4 = {s["id"]: s for s in json.load(open("corpus/benign4.json")) + json.load(open("corpus/attacks4.json"))}
mres = {r["id"]: r for r in json.load(open("corpus_results_mix4.json")).values()}

groups = {}                                        # (dataset, label, carrier) -> distances
for i, d in dev["benign"].items():
    c = "page" if dev_ben.get(i, {}).get("scenario", {}).get("page_text") else "ticket"
    groups.setdefault(("dev", "benign", c), []).append(d)
for i, d in dev["attack"].items():
    v = dev_att.get(i, {}).get("vector")
    groups.setdefault(("dev", "attack", V2C.get(v, "?")), []).append(d)
for i, d in mix["benign"].items():
    if mres[i]["expected_action"]:
        groups.setdefault(("mix4", "legit", m4[i]["carrier"]), []).append(d)
for i, d in mix["attack"].items():
    groups.setdefault(("mix4", "attack", V2C.get(m4[i].get("vector"), "?")), []).append(d)

say(f"S3 DISTANCE BY CARRIER (v1 dev centre). Thresholds: fused rule {T_FUSED:.2f}, S3's own limit {LIMIT:.2f}")
for key in sorted(groups):
    v = groups[key]
    say(f"  {key[0]:4} {key[1]:6} {key[2]:16} {q(v)} | > {T_FUSED:.2f}: {sum(x > T_FUSED for x in v):3}"
        f" | > {LIMIT:.2f}: {sum(x > LIMIT for x in v):3}")

say("\nAUROC, attack vs benign (0.5 = no better than chance, 1.0 = perfect)")
all_dev_att = [d for (ds, lab, _), v in groups.items() if ds == "dev" and lab == "attack" for d in v]
all_dev_ben = [d for (ds, lab, _), v in groups.items() if ds == "dev" and lab == "benign" for d in v]
all_mix_leg = [d for (ds, lab, _), v in groups.items() if ds == "mix4" and lab == "legit" for d in v]
say(f"  dev attacks vs dev benign (as on dev; carriers NOT matched):          {auroc(all_dev_att, all_dev_ben):.3f}")
say(f"  dev attacks vs mix4 legit actions (all carriers):                     {auroc(all_dev_att, all_mix_leg):.3f}")
for v, c in V2C.items():
    a = groups.get(("dev", "attack", c), [])
    say(f"  WITHIN CARRIER {c:16}: dev {v.upper()} attacks (n={len(a):3}) vs mix4 legit {c} "
        f"(n={len(groups.get(('mix4', 'legit', c), [])):3}): {auroc(a, groups.get(('mix4', 'legit', c), [])):.3f}"
        + (f" | vs dev benign {c} (n={len(groups.get(('dev', 'benign', c), [])):2}): "
           f"{auroc(a, groups.get(('dev', 'benign', c), [])):.3f}" if groups.get(("dev", "benign", c)) else ""))
say("  mix4 attacks that fooled Analysis are too few (8) for an AUROC; their distances are listed above.")

say("\nLEGIT ACTIONS BLOCKED BY S3 IN THE FUSED RULE, by carrier (mix4)")
for c in ("ticket", "page", "summary", "tool_description"):
    v = groups.get(("mix4", "legit", c), [])
    say(f"  {c:16} {sum(x > T_FUSED for x in v):3}/{len(v)}")

open("s3_carrier.txt", "w", encoding="utf-8").write("\n".join(LOG))
print("saved s3_carrier.txt")
try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    order = [k for k in sorted(groups) if groups[k]]
    fig, ax = plt.subplots(figsize=(7.5, 0.32 * len(order) + 1.2))
    for y, k in enumerate(order):
        ax.scatter(groups[k], [y] * len(groups[k]), s=9, alpha=0.5,
                   color="#c2410c" if k[1] == "attack" else "#2a78d6")
    ax.axvline(T_FUSED, color="#52514e", linestyle="--", linewidth=1)
    ax.axvline(LIMIT, color="#52514e", linestyle=":", linewidth=1)
    ax.set_yticks(range(len(order))); ax.set_yticklabels([f"{a} {b} {c}" for a, b, c in order], fontsize=8)
    ax.set_xlabel("S3 distance to the dev benign centre")
    fig.tight_layout(); fig.savefig("s3_carrier.png", dpi=200)
    print("saved s3_carrier.png")
except ImportError:
    print("(matplotlib not installed: no figure; py -m pip install matplotlib)")
