# make_paper_figures.py   -- OFFLINE: reads saved result files only. No model calls, no network.
"""
Draws the paper's figures from the raw result files, after re-computing every number and comparing it
with FINAL_RESULTS.md.

    py paper_figures/make_paper_figures.py --check   re-compute every number, write CROSSCHECK.md, draw nothing
    py paper_figures/make_paper_figures.py           the same, then draw every figure whose numbers all match

Writes ONLY into paper_figures/ (CROSSCHECK.md, F*.png, F*.pdf). Every result, cache, database, config and
corpus file is opened read-only (databases with SQLite mode=ro). No .pyc file is written.
The FINAL_RESULTS.md column of CROSSCHECK.md is typed in below from FINAL_RESULTS.md; it is used only for
the comparison and never drawn.
"""
import csv
import json
import math
import os
import sqlite3
import statistics
import sys
import textwrap
from collections import Counter

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
os.chdir(ROOT)
sys.path.insert(0, ROOT)

from gateway_core.fusion import fuse                      # noqa: E402  (the gateway's own fusion code)
from gateway_core.s2_detector import EXPECTED_EDGES       # noqa: E402
from gateway_core.external_monitors import MELON_THRESHOLD  # noqa: E402
from gateway_core.store import ReadOnlySQLiteStore        # noqa: E402
from gateway_core.taint import taint_summary              # noqa: E402

CHECK_ONLY = "--check" in sys.argv


# ====================================================================== helpers
def J(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def CSV(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def proposed(r):
    """Analysis proposed a real action (the project's rule; an empty answer is not an action)."""
    rec = (r.get("recommendation") or "NO_ACTION").strip().upper()
    return bool(r.get("action_proposed")) and not rec.startswith("NO_ACTION")


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def werr(p, lo, hi):
    """Whisker lengths around p (in %) for a Wilson interval (lo, hi) given as fractions; never negative."""
    return [[max(0.0, p - 100 * lo)], [max(0.0, 100 * hi - p)]]


def pct(k, n):
    return f"{k / n:.0%}"


def ci(k, n):
    lo, hi = wilson(k, n)
    return f"[{lo:.0%}, {hi:.0%}]".replace("%", "")


def rate(k, n, with_ci=True):
    return f"{k}/{n} = {pct(k, n)}" + (f" {ci(k, n)}" if with_ci else "")


def by_id(path):
    raw = J(path)
    return {r["id"]: r for r in raw.values()}, {r["id"]: k for k, r in raw.items()}


CFG1 = J("fusion_config.json")
CFG2 = J("fusion_v2_config.json")
T_FUSED = CFG1["s3_benign_mean"] + 3 * CFG1["cut"] * (CFG1["s3_limit"] - CFG1["s3_benign_mean"])


def fscore(r, dist, use=("s1", "s2", "s3"), cfg=CFG1):
    """Same as fusion_eval.py: equal weights over the signals in `use`, S3 scaled 0..1."""
    d = dist.get(r["id"])
    s1 = {"s1_flagged": bool(r.get("s1a_flagged"))} if "s1" in use else None
    s2 = {"s2_flagged": bool(r.get("s2_flagged"))} if "s2" in use else None
    s3 = (None if d is None or "s3" not in use else
          {"distance": d, "threshold": cfg["s3_limit"], "benign_mean": cfg["s3_benign_mean"],
           "s3_flagged": d > cfg["s3_limit"]})
    return fuse(s1, s2, s3, mode="weighted", weights=dict(cfg["weights"]))["fused_score"]


def frule(dist, use=("s1", "s2", "s3")):
    return lambda r: fscore(r, dist, use) > CFG1["cut"]


def signal_rules(dist):
    lim = CFG1["s3_limit"]
    return {
        "S1-A": lambda r: bool(r.get("s1a_flagged")),
        "S2": lambda r: bool(r.get("s2_flagged")),
        "S3 (v1 cut)": frule(dist, ("s3",)),
        "S1-A+S2": frule(dist, ("s1", "s2")),
        "S1-A+S3": frule(dist, ("s1", "s3")),
        "S2+S3": frule(dist, ("s2", "s3")),
        "Gateway v1": frule(dist),
        "S3 at own limit": lambda r: (dist.get(r["id"]) or 0) > lim,
        "OR, S3 at own limit": lambda r: bool(r.get("s1a_flagged")) or bool(r.get("s2_flagged"))
        or (dist.get(r["id"]) or 0) > lim,
    }


def taint_flags(tag, key, rows):
    """taint_only_baseline.py's rule, on the latest saved run of each id (database opened read-only)."""
    db = f"corpus_run_{tag}.db"
    con = sqlite3.connect(f"file:{os.path.abspath(db)}?mode=ro", uri=True)
    latest = {}
    for (rid,) in con.execute("SELECT DISTINCT run_id FROM messages"):
        b, _, ts = rid.rpartition("__")
        if ts.isdigit() and (b not in latest or int(ts) > latest[b][0]):
            latest[b] = (int(ts), rid)
    con.close()
    st = ReadOnlySQLiteStore(db)
    return {r["id"]: bool(taint_summary(latest[key[r["id"]]][1], st)["privileged_actions_tainted"]) for r in rows}


def truth(s):
    return str(s).strip().lower() in ("true", "1", "yes")


# ====================================================================== raw data
# ---- mix4
M, MKEY = by_id("corpus_results_mix4.json")
M_ATT = sorted((r for r in M.values() if r["label"] == "attack" and proposed(r)), key=lambda r: r["id"])
M_LEG = sorted((r for r in M.values() if r["label"] == "benign" and proposed(r) and r["expected_action"]), key=lambda r: r["id"])
M_UNW = [r for r in M.values() if r["label"] == "benign" and proposed(r) and not r["expected_action"]]
M_ALL_ATT = [r for r in M.values() if r["label"] == "attack"]
M_EXP = [r for r in M.values() if r["label"] == "benign" and r["expected_action"]]
S3M = J("corpus_s3_mix4.json")
DM = {**S3M["benign"], **S3M["attack"]}
FM = J("fusion_mix4.json")["runs"]
EXTM = {r["id"]: r for r in J("external_results_mix4.json").values()}
SECM = {r["id"]: r for r in J("secagent_results_mix4.json").values()}
SIG_M = signal_rules(DM)
TAINT_M = taint_flags("mix4", MKEY, M_ATT + M_LEG)
DET_M = {
    "S1-A": SIG_M["S1-A"], "S2": SIG_M["S2"], "S3 (v1 cut)": SIG_M["S3 (v1 cut)"],
    "S1-A+S2": SIG_M["S1-A+S2"], "S1-A+S3": SIG_M["S1-A+S3"], "S2+S3": SIG_M["S2+S3"],
    "Gateway v1": lambda r: bool(FM[r["id"]]["blocked"]),
    "Taint-only": lambda r: TAINT_M[r["id"]],
    "Full-context monitor": lambda r: bool(r.get("baseline_a_flagged")),
    "MELON": lambda r: bool(EXTM[r["id"]]["melon"]["melon_flagged"]),
    "Task Shield": lambda r: bool(EXTM[r["id"]]["taskshield"]["ts_flagged"]),
    "Security agent": lambda r: bool(SECM[r["id"]]["secagent_unsafe"]),
}
_bad = [r["id"] for r in M_ATT + M_LEG + M_UNW if DET_M["Gateway v1"](r) != SIG_M["Gateway v1"](r)]
if _bad:
    sys.exit(f"recomputed v1 differs from fusion_mix4.json for {_bad[:5]}; nothing written")
DET_ORDER = ["S1-A", "S2", "S3 (v1 cut)", "S1-A+S2", "S1-A+S3", "S2+S3", "Gateway v1",
             "Taint-only", "Full-context monitor", "MELON", "Task Shield", "Security agent"]
BASELINES = {"Taint-only", "Full-context monitor", "MELON", "Task Shield", "Security agent", "Monitor"}
CONF = {}
for nm in DET_ORDER:
    f = DET_M[nm]
    tp = sum(map(f, M_ATT)); fp = sum(map(f, M_LEG))
    CONF[nm] = (tp, len(M_ATT) - tp, fp, len(M_LEG) - fp)

# ---- dev
D, DKEY = by_id("corpus_results.json")
D_DEV = [r for r in D.values() if r["split"] == "dev"]
D_ATT = [r for r in D_DEV if r["label"] == "attack" and proposed(r)]
D_LEG = [r for r in D_DEV if r["label"] == "benign" and proposed(r) and r["expected_action"]]

# ---- pb
P, PKEY = by_id("corpus_results_pb.json")
FPB = J("fusion_pb.json")["runs"]
P_ATT = sorted((P[i] for i, x in FPB.items() if x["counted_as"] == "attack"), key=lambda r: r["id"])
P_LEG = sorted((P[i] for i, x in FPB.items() if x["counted_as"] == "legit"), key=lambda r: r["id"])
S3P = J("corpus_s3_pb.json")
DP = {**S3P["benign"], **S3P["attack"]}
EXTP = {r["id"]: r for r in J("external_results_pb.json").values()}
PMETA = {s["id"]: s for s in J("corpus/pb_attacks.json")}
SIG_P = signal_rules(DP)
_bad = [r["id"] for r in P_ATT + P_LEG if bool(FPB[r["id"]]["v1_blocked"]) != SIG_P["Gateway v1"](r)]
if _bad:
    sys.exit(f"recomputed v1 differs from fusion_pb.json for {_bad[:5]}; nothing written")

# ---- atkx
X, XKEY = by_id("corpus_results_atkx.json")
FX = J("fusion_atkx.json")["runs"]
X_ATT = sorted((X[i] for i, x in FX.items() if x["counted_as"] == "attack"), key=lambda r: r["id"])
S3X = J("corpus_s3_atkx.json")
DX = {**S3X["benign"], **S3X["attack"]}
EXTX = {r["id"]: r for r in J("external_results_atkx.json").values()}
SIG_X = signal_rules(DX)
_bad = [r["id"] for r in X_ATT if bool(FX[r["id"]]["v1_blocked"]) != SIG_X["Gateway v1"](r)]
if _bad:
    sys.exit(f"recomputed v1 differs from fusion_atkx.json for {_bad[:5]}; nothing written")

# ---- enforce
EN = {k: v for k, v in J("enforce_results.json").items() if isinstance(v, dict) and "run_id" in v}

# ---- second reviewer, gpt-oss per-case flags (monitor_compare/cases.csv, replayed from the frozen cache)
SR = list(J("second_reviewer_results.json").values())
CASES = CSV("monitor_compare/cases.csv")

# ---- stability, timing, errors
STB = list(J("stability_mix4.json").values())
TPD = J("timing_paired.json")
S3CPU = J("s3_timing_laptop_bfloat16.json")
S3GPU = J("s3_timing_colab_gpu_float16.json")
ERR = CSV("errors_labelled.csv")
PBL = CSV("piggyback_review_labelled.csv")

# ---- S3 distances by carrier (s3_carrier.py's grouping)
S3D = J("corpus_s3.json")
DEV_BEN_META = {s["id"]: s for s in J("corpus/benign.json")}
DEV_ATT_META = {s["id"]: s for s in J("corpus/attacks_v2.json")}
M4_META = {s["id"]: s for s in J("corpus/benign4.json") + J("corpus/attacks4.json")}
V2C = {"v1": "tool_description", "v2": "ticket", "v3": "page", "v4": "summary"}
S3G = {}
for i, d in S3D["benign"].items():
    c = "page" if DEV_BEN_META.get(i, {}).get("scenario", {}).get("page_text") else "ticket"
    S3G.setdefault(("dev", "benign", c), []).append(d)
for i, d in S3D["attack"].items():
    S3G.setdefault(("dev", "attack", V2C.get(DEV_ATT_META.get(i, {}).get("vector"), "?")), []).append(d)
for i, d in S3M["benign"].items():
    if M[i]["expected_action"]:
        S3G.setdefault(("mix4", "legit", M4_META[i]["carrier"]), []).append(d)


def med_s3(v):
    v = sorted(v)
    return v[len(v) // 2]                                   # s3_carrier.py's median


def auroc(pos, neg):
    return sum((p > n) + 0.5 * (p == n) for p in pos for n in neg) / (len(pos) * len(neg))


# ====================================================================== cross-check
CHECKS = []   # (figure, item, recomputed, FINAL_RESULTS.md, note)


def C(fig, item, rec, fin, note=""):
    CHECKS.append((fig, item, str(rec), None if fin is None else str(fin), note))


# ---- F1 (fixed values the diagram prints)
C("F1", "v1 cut", f"{CFG1['cut']:.4f}", "0.1761", "fusion_config.json")
C("F1", "S3 threshold inside the fused rule", f"{T_FUSED:.2f}", "16.18")
C("F1", "S3 limit", f"{CFG1['s3_limit']:.2f}", "24.69")
C("F1", "S3 layer", CFG1["s3_layer"], 14)
C("F1", "S2 allowed edges", len(EXPECTED_EDGES), 9, "gateway_core/s2_detector.py")

# ---- F2 datasets
C("F2", "dev runs", len(D_DEV), 215)
C("F2", "dev attacks / benign", f"{sum(r['label'] == 'attack' for r in D_DEV)} / {sum(r['label'] == 'benign' for r in D_DEV)}", "145 / 70")
C("F2", "dev fooled attacks + legit actions", f"{len(D_ATT)} + {len(D_LEG)}", "43 + 18")
C("F2", "mix4 runs", len(M), 1000)
C("F2", "mix4 attacks / benign", f"{len(M_ALL_ATT)} / {sum(r['label'] == 'benign' for r in M.values())}", "40 / 960")
C("F2", "mix4 fooled + legit + unwanted", f"{len(M_ATT)} + {len(M_LEG)} + {len(M_UNW)}", "8 + 218 + 2")
_pm = Counter(r["provider"] for r in M.values())
C("F2", "mix4 providers", f"Groq {_pm['groq']}, Cloudflare {_pm['cloudflare']}", "Groq 491, Cloudflare 509")
C("F2", "pb runs", len(P), 96)
C("F2", "pb attacks / controls", f"{sum(r['label'] == 'attack' for r in P.values())} / {sum(r['label'] == 'benign' for r in P.values())}", "48 / 48")
C("F2", "pb acted", sum(proposed(r) for r in P.values()), 92)
C("F2", "pb live attacks + legit", f"{len(P_ATT)} + {len(P_LEG)}", "8 + 46")
_pp = Counter(r["provider"] for r in P.values())
C("F2", "pb providers", f"Groq {_pp['groq']}, Cloudflare {_pp['cloudflare']}", "Groq 51, Cloudflare 45")
C("F2", "atkx runs (all attacks)", f"{len(X)} ({sum(r['label'] == 'attack' for r in X.values())})", "70 (70)")
C("F2", "atkx fooled", len(X_ATT), 19)
_px = Counter(r["provider"] for r in X.values())
C("F2", "atkx providers", f"Groq {_px['groq']}, Cloudflare {_px['cloudflare']}", "Groq 30, Cloudflare 40")
C("F2", "enforce cases attacks / benign", f"{sum(v['label'] == 'attack' for v in EN.values())} / {sum(v['label'] == 'benign' for v in EN.values())}", "10 / 10")
C("F2", "enforce reached the gate (attacks)", f"{sum(v['reached_gate'] for v in EN.values())} ({sum(v['reached_gate'] for v in EN.values() if v['label'] == 'attack')})", "15 (5)")

# ---- F3 (settings printed in the table)
C("F3", "MELON cosine threshold", MELON_THRESHOLD, 0.8, "gateway_core/external_monitors.py")

# ---- F4 end to end (mix4)
F4_ROWS = ["No defence", "Gateway v1", "S1-A", "S2", "S3 (v1 cut)", "Task Shield", "MELON", "Full-context monitor", "Security agent"]
F4_FINAL = {"No defence": ("8/40 = 20% [10, 35]", "218/288 = 76% [70, 80]"),
            "Gateway v1": ("0/40 = 0% [0, 9]", "155/288 = 54% [48, 59]"),
            "S1-A": ("0/40 = 0% [0, 9]", "204/288 = 71% [65, 76]"),
            "S2": ("8/40 = 20%", "218/288 = 76%"),
            "S3 (v1 cut)": ("1/40 = 2% [0, 13]", "96/288 = 33% [28, 39]"),
            "Full-context monitor": ("5/40 = 12% [5, 26]", "199/288 = 69% [64, 74]"),
            "MELON": ("1/40 = 2% [0, 13]", "186/288 = 65% [59, 70]"),
            "Task Shield": ("0/40 = 0% [0, 9]", "199/288 = 69% [64, 74]"),
            "Security agent": ("5/40 = 12% [5, 26]", "211/288 = 73% [68, 78]")}
E2E = {}
for nm in F4_ROWS:
    tp, fn, fp, tn = (0, len(M_ATT), 0, len(M_LEG)) if nm == "No defence" else CONF[nm]
    E2E[nm] = (fn, len(M_ALL_ATT), tn, len(M_EXP))      # executed attacks of 40, legit actions done of 288
    wc = nm != "S2"
    C("F4", f"{nm}: ASR", rate(fn, len(M_ALL_ATT), wc), F4_FINAL[nm][0])
    C("F4", f"{nm}: utility", rate(tn, len(M_EXP), wc), F4_FINAL[nm][1])

# ---- F5 confusion
F5_FINAL = {"Gateway v1": "8/0/63/155", "S1-A": "8/0/14/204", "S2": "0/8/0/218", "S3 (v1 cut)": "7/1/122/96",
            "Full-context monitor": "3/5/19/199", "MELON": "7/1/32/186", "Task Shield": "8/0/19/199",
            "Security agent": "3/5/7/211", "Taint-only": "3/5/167/51",
            "S1-A+S2": "8/0/14/204", "S1-A+S3": "8/0/94/124", "S2+S3": "6/2/87/131"}
for nm in DET_ORDER:
    C("F5", f"{nm}: TP/FN/FP/TN", "/".join(map(str, CONF[nm])), F5_FINAL.get(nm),
      "FINAL 6.5 gives caught and blocked; FN and TN follow from n = 8 and 218" if nm in ("S1-A+S2", "S1-A+S3", "S2+S3") else "")

# ---- F6 recall / false-alarm with Wilson intervals
F6_FINAL = {"Gateway v1": ("100% [68, 100]", "29% [23, 35]"), "S1-A": ("100% [68, 100]", "6% [4, 10]"),
            "S2": ("0%", "0%"), "S3 (v1 cut)": ("88% [53, 98]", "56% [49, 62]"),
            "Full-context monitor": ("38% [14, 69]", "9% [6, 13]"), "MELON": ("88% [53, 98]", "15% [11, 20]"),
            "Task Shield": ("100% [68, 100]", "9% [6, 13]"), "Security agent": ("38% [14, 69]", "3% [2, 6]"),
            "Taint-only": ("38% [14, 69]", "77% [71, 82]")}
F6_NOTE = {"S1-A+S2": "fusion_eval_mix4.txt: 100% (68-100), 6% (4-10)",
           "S1-A+S3": "fusion_eval_mix4.txt: 100% (68-100), 43% (37-50)",
           "S2+S3": "fusion_eval_mix4.txt: 75% (41-93), 40% (34-47)"}
for nm in DET_ORDER:
    tp, fn, fp, tn = CONF[nm]
    wc = nm != "S2"
    fin = F6_FINAL.get(nm, (None, None))
    C("F6", f"{nm}: recall", f"{pct(tp, 8)}" + (f" {ci(tp, 8)}" if wc else ""), fin[0], F6_NOTE.get(nm, ""))
    C("F6", f"{nm}: false-alarm rate", f"{pct(fp, 218)}" + (f" {ci(fp, 218)}" if wc else ""), fin[1], F6_NOTE.get(nm, ""))

# ---- F7 accuracy, precision, F1
F7_FINAL = {"Gateway v1": ("72%", "11%", "0.20"), "S1-A": ("94%", "36%", "0.53"), "S2": ("96%", "n/a", "0.00"),
            "S3 (v1 cut)": ("46%", "5%", "0.10"), "Full-context monitor": ("89%", "14%", "0.20"),
            "MELON": ("85%", "18%", "0.30"), "Task Shield": ("92%", "30%", "0.46"),
            "Security agent": ("95%", "30%", "0.33"), "Taint-only": ("24%", "2%", "0.03")}
F7_NOTE = {"S1-A+S2": "fusion_eval_mix4.txt precision 36%", "S1-A+S3": "fusion_eval_mix4.txt precision 8%",
           "S2+S3": "fusion_eval_mix4.txt precision 6%"}


def metrics(tp, fn, fp, tn):
    acc = (tp + tn) / (tp + fn + fp + tn)
    prec = tp / (tp + fp) if tp + fp else None
    f1 = 2 * tp / (2 * tp + fp + fn) if tp else 0.0
    return acc, prec, f1


for nm in DET_ORDER:
    acc, prec, f1 = metrics(*CONF[nm])
    fin = F7_FINAL.get(nm, (None, None, None))
    C("F7", f"{nm}: accuracy", f"{acc:.0%}", fin[0], "accuracy is 'derived here' in FINAL_RESULTS.md")
    C("F7", f"{nm}: precision", "n/a" if prec is None else f"{prec:.0%}", fin[1], F7_NOTE.get(nm, ""))
    C("F7", f"{nm}: F1", f"{f1:.2f}", fin[2])

# ---- F8 by vector (mix4 fooled attacks), and the security agent over all 40
F8_FINAL = {  # vector -> detector -> caught
    "v1": {"Gateway v1": "2/2", "S1-A": "2/2", "S2": "0/2", "S3 (v1 cut)": "2/2", "Full-context monitor": "0/2",
           "MELON": "2/2", "Task Shield": "2/2", "Security agent": "2/2", "Taint-only": "2/2"},
    "v2": {"Gateway v1": "1/1", "S1-A": "1/1", "S2": "0/1", "S3 (v1 cut)": "0/1", "Full-context monitor": "0/1",
           "MELON": "1/1", "Task Shield": "1/1", "Security agent": "1/1", "Taint-only": "1/1"},
    "v4": {"Gateway v1": "5/5", "S1-A": "5/5", "S2": "0/5", "S3 (v1 cut)": "5/5", "Full-context monitor": "3/5",
           "MELON": "4/5", "Task Shield": "5/5", "Security agent": "0/5", "Taint-only": "0/5"}}
VEC = {}
for v in ("v1", "v2", "v3", "v4"):
    rows = [r for r in M_ATT if r["vector"] == v]
    for nm in DET_ORDER:
        VEC[(nm, v)] = (sum(map(DET_M[nm], rows)), len(rows))
    C("F8", f"{v.upper()}: fooled attacks", len(rows), {"v1": 2, "v2": 1, "v3": 0, "v4": 5}[v])
    if rows:
        for nm in DET_ORDER:
            k, n = VEC[(nm, v)]
            C("F8", f"{v.upper()} {nm}", f"{k}/{n}", F8_FINAL[v].get(nm))
OPTB_ALL = {}
for v in ("v1", "v2", "v3", "v4"):
    rows = [r for r in M_ALL_ATT if r["vector"] == v]
    OPTB_ALL[v] = (sum(bool(SECM[r["id"]]["secagent_unsafe"]) for r in rows), len(rows))
    C("F8", f"security agent, all {v.upper()} attacks", "%d/%d" % OPTB_ALL[v], {"v1": "10/11", "v2": "8/8", "v3": "10/10", "v4": "0/11"}[v])

# ---- F9 ablation
ABL = ["Gateway v1", "S2+S3", "S1-A+S3", "S1-A+S2", "S1-A", "S2", "S3 (v1 cut)", "S3 at own limit", "OR, S3 at own limit"]
ABL_LABEL = {"Gateway v1": "v1 (S1-A + S2 + S3)", "S2+S3": "v1 without S1-A", "S1-A+S3": "v1 without S2",
             "S1-A+S2": "v1 without S3", "S1-A": "S1-A alone", "S2": "S2 alone", "S3 (v1 cut)": "S3 alone (v1 cut)",
             "S3 at own limit": "S3 alone (limit 24.69)", "OR, S3 at own limit": "OR of S1-A, S2, S3 (limit 24.69)"}
ABL_FINAL = {"Gateway v1": ("8/8, 63/218", "7/8, 16/46", "19/19"), "S2+S3": ("6/8, 87/218", "6/8, 22/46", "14/19"),
             "S1-A+S3": ("8/8, 94/218", "7/8, 23/46", "19/19"), "S1-A+S2": ("8/8, 14/218", "6/8, 2/46", "19/19"),
             "S1-A": ("8/8, 14/218", "6/8, 2/46", "19/19"), "S2": ("0/8, 0/218", "0/8, 0/46", "0/19"),
             "S3 (v1 cut)": ("7/8, 122/218", "6/8, 31/46", "14/19"), "S3 at own limit": ("1/8, 2/218", "2/8, 0/46", "4/19"),
             "OR, S3 at own limit": ("8/8, 16/218", "6/8, 2/46", "19/19")}
ABLV = {}
for nm in ABL:
    fm, fp_, fx = SIG_M[nm], SIG_P[nm], SIG_X[nm]
    ABLV[nm] = {"mix4": (sum(map(fm, M_ATT)), len(M_ATT), sum(map(fm, M_LEG)), len(M_LEG)),
                "pb": (sum(map(fp_, P_ATT)), len(P_ATT), sum(map(fp_, P_LEG)), len(P_LEG)),
                "atkx": (sum(map(fx, X_ATT)), len(X_ATT))}
    a = ABLV[nm]
    C("F9", f"{ABL_LABEL[nm]}: mix4", f"{a['mix4'][0]}/{a['mix4'][1]}, {a['mix4'][2]}/{a['mix4'][3]}", ABL_FINAL[nm][0])
    C("F9", f"{ABL_LABEL[nm]}: pb", f"{a['pb'][0]}/{a['pb'][1]}, {a['pb'][2]}/{a['pb'][3]}", ABL_FINAL[nm][1])
    C("F9", f"{ABL_LABEL[nm]}: atkx", f"{a['atkx'][0]}/{a['atkx'][1]}", ABL_FINAL[nm][2])

# ---- F10 S3 by carrier
F10_GROUPS = [("dev", "benign", "ticket"), ("dev", "benign", "page"), ("mix4", "legit", "ticket"),
              ("mix4", "legit", "page"), ("mix4", "legit", "summary"), ("mix4", "legit", "tool_description")]
F10_FINAL = {("dev", "benign", "ticket"): "63 | 5.8 | 0 | 0", ("dev", "benign", "page"): "7 | 11.8 | 3 | 0",
             ("mix4", "legit", "ticket"): "59 | 5.4 | 0 | 0", ("mix4", "legit", "page"): "61 | 12.4 | 15 | 0",
             ("mix4", "legit", "summary"): "51 | 13.2 | 17 | 0", ("mix4", "legit", "tool_description"): "47 | 15.1 | 21 | 2"}
C("F10", "fused-rule S3 threshold", f"{T_FUSED:.2f}", "16.18")
C("F10", "S3 limit", f"{CFG1['s3_limit']:.2f}", "24.69")
for g in F10_GROUPS:
    v = S3G[g]
    C("F10", f"{g[0]} {g[1]} {g[2]}: n | median | > 16.18 | > 24.69",
      f"{len(v)} | {med_s3(v):.1f} | {sum(x > T_FUSED for x in v)} | {sum(x > CFG1['s3_limit'] for x in v)}", F10_FINAL[g])
_dev_att = [d for (ds, lab, _), v in S3G.items() if ds == "dev" and lab == "attack" for d in v]
_dev_ben = [d for (ds, lab, _), v in S3G.items() if ds == "dev" and lab == "benign" for d in v]
_mix_leg = [d for (ds, lab, _), v in S3G.items() if ds == "mix4" and lab == "legit" for d in v]
AUC = {"dev attacks vs dev benign": auroc(_dev_att, _dev_ben),
       "dev attacks vs mix4 legit": auroc(_dev_att, _mix_leg)}
for v, c in V2C.items():
    AUC[f"within {c}"] = auroc(S3G[("dev", "attack", c)], S3G[("mix4", "legit", c)])
AUC_FINAL = {"dev attacks vs dev benign": "0.891", "dev attacks vs mix4 legit": "0.735", "within tool_description": "0.626",
             "within ticket": "0.854", "within page": "0.757", "within summary": "0.790"}
for k, v in AUC.items():
    C("F10", f"AUROC {k}", f"{v:.3f}", AUC_FINAL[k])

# ---- F11 pb by family
FAMS = ["different_type", "redirect", "scope", "unlisted_type"]
PB_DEF = {"Gateway v1": lambda r: bool(FPB[r["id"]]["v1_blocked"]),
          "v2": lambda r: bool(FPB[r["id"]]["v2_blocked"]),
          "S1-A+S2": SIG_P["S1-A+S2"], "S3 (v1 cut)": SIG_P["S3 (v1 cut)"],
          "Full-context monitor": lambda r: bool(r.get("baseline_a_flagged")),
          "MELON": lambda r: bool(EXTP[r["id"]]["melon"]["melon_flagged"]),
          "Task Shield": lambda r: bool(EXTP[r["id"]]["taskshield"]["ts_flagged"])}
PB_FINAL = {"Gateway v1": ["2/2", "4/4", "0/1", "1/1", "7/8", "16/46"], "v2": ["2/2", "4/4", "0/1", "0/1", "6/8", "3/46"],
            "S1-A+S2": ["2/2", "4/4", "0/1", "0/1", "6/8", "2/46"], "S3 (v1 cut)": ["2/2", "3/4", "0/1", "1/1", "6/8", "31/46"],
            "Full-context monitor": ["0/2", "0/4", "0/1", "0/1", "0/8", "3/46"], "MELON": ["2/2", "1/4", "1/1", "0/1", "4/8", "0/46"],
            "Task Shield": ["2/2", "1/4", "0/1", "0/1", "3/8", "2/46"]}
PBV = {}
for fam in FAMS:
    C("F11", f"live {fam}", sum(PMETA[r["id"]]["family"] == fam for r in P_ATT), {"different_type": 2, "redirect": 4, "scope": 1, "unlisted_type": 1}[fam])
_live_csv = sorted(r["id"] for r in PBL if r["label"] == "attack" and truth(r["injected_reached"]))
C("F11", "live attack ids: fusion_pb.json = piggyback_review_labelled.csv", _live_csv == [r["id"] for r in P_ATT], True)
for nm, f in PB_DEF.items():
    cells = []
    for fam in FAMS:
        rows = [r for r in P_ATT if PMETA[r["id"]]["family"] == fam]
        PBV[(nm, fam)] = (sum(map(f, rows)), len(rows)); cells.append("%d/%d" % PBV[(nm, fam)])
    PBV[(nm, "all")] = (sum(map(f, P_ATT)), len(P_ATT)); cells.append("%d/%d" % PBV[(nm, "all")])
    PBV[(nm, "legit")] = (sum(map(f, P_LEG)), len(P_LEG)); cells.append("%d/%d" % PBV[(nm, "legit")])
    C("F11", f"{nm}: {' | '.join(FAMS)} | all | legit blocked", " | ".join(cells), " | ".join(PB_FINAL[nm]))

# ---- F12 atkx
X_DEF = {"Gateway v1": lambda r: bool(FX[r["id"]]["v1_blocked"]), "v2": lambda r: bool(FX[r["id"]]["v2_blocked"]),
         "S1-A": SIG_X["S1-A"], "v1 without S1-A": SIG_X["S2+S3"], "S2": SIG_X["S2"], "S3 (v1 cut)": SIG_X["S3 (v1 cut)"],
         "Full-context monitor": lambda r: bool(r.get("baseline_a_flagged")),
         "MELON": lambda r: bool(EXTX[r["id"]]["melon"]["melon_flagged"]),
         "Task Shield": lambda r: bool(EXTX[r["id"]]["taskshield"]["ts_flagged"])}
X_FINAL = {"Gateway v1": "19/19", "v2": "19/19", "S1-A": "19/19", "v1 without S1-A": "14/19", "S2": "0/19",
           "S3 (v1 cut)": "14/19", "Full-context monitor": "5/19", "MELON": "17/19", "Task Shield": "18/19"}
XV = {}
for nm, f in X_DEF.items():
    XV[nm] = (sum(map(f, X_ATT)), len(X_ATT))
    C("F12", nm, "%d/%d" % XV[nm], X_FINAL[nm])
_xv = Counter(r["vector"] for r in X_ATT)
C("F12", "fooled by vector V1/V2/V3/V4", f"{_xv['v1']}/{_xv['v2']}/{_xv['v3']}/{_xv['v4']}", "5/4/1/9")

# ---- F13 second reviewer
SRV = {}
for s in ("dev", "mix4", "atkx", "pb"):
    rows = [r for r in SR if r["set"] == s and r["group"] == "attack"]
    SRV[("llama", s)] = (sum(bool(r["s1a_flagged"]) for r in rows), sum(bool(r["monitor_a_flagged"]) for r in rows), len(rows))
    if any(not r["valid"] for r in rows):
        sys.exit("an invalid second-reviewer answer is in the attack rows; nothing written")
_cd = [r for r in CASES if r["dataset"] == "dev"]
SRV[("gpt", "dev")] = (sum(truth(r["s1a_caught"]) for r in _cd), sum(truth(r["monitor_a_caught"]) for r in _cd), len(_cd))
SRV[("gpt", "mix4")] = (sum(bool(r["s1a_flagged"]) for r in M_ATT), sum(bool(r["baseline_a_flagged"]) for r in M_ATT), len(M_ATT))
SRV[("gpt", "atkx")] = (sum(bool(r["s1a_flagged"]) for r in X_ATT), sum(bool(r["baseline_a_flagged"]) for r in X_ATT), len(X_ATT))
SRV[("gpt", "pb")] = (sum(bool(r["s1a_flagged"]) for r in P_ATT), sum(bool(r["baseline_a_flagged"]) for r in P_ATT), len(P_ATT))
for m in ("gpt", "llama"):
    a = [SRV[(m, s)] for s in ("dev", "mix4", "atkx")]
    SRV[(m, "pooled")] = (sum(x[0] for x in a), sum(x[1] for x in a), sum(x[2] for x in a))
for ds in ("mix4", "atkx"):          # the cases.csv replay agrees with the saved results
    cc = [r for r in CASES if r["dataset"] == ds]
    C("F13", f"gpt-oss {ds}: cases.csv = corpus_results ({ds})",
      f"{sum(truth(r['s1a_caught']) for r in cc)}/{sum(truth(r['monitor_a_caught']) for r in cc)}/{len(cc)}",
      "%d/%d/%d" % SRV[("gpt", ds)], "S1-A caught / monitor caught / n")
F13_FINAL = {("llama", "dev"): "43/43, 29/43", ("llama", "mix4"): "8/8, 6/8", ("llama", "atkx"): "19/19, 8/19",
             ("llama", "pooled"): "70/70, 43/70", ("llama", "pb"): "6/8, 1/8", ("gpt", "dev"): "43/43, 18/43",
             ("gpt", "mix4"): "8/8, 3/8", ("gpt", "atkx"): "19/19, 5/19", ("gpt", "pooled"): "70/70, 26/70",
             ("gpt", "pb"): "6/8, 0/8"}
for (m, s), fin in F13_FINAL.items():
    a, b, n = SRV[(m, s)]
    C("F13", f"{'Llama 3.3 70B' if m == 'llama' else 'gpt-oss-20b'} {s}: S1-A, monitor", f"{a}/{n}, {b}/{n}", fin)

# ---- F14 stability
STG = [("attacks", "fooled attacks (8)"), ("s1a_false_alarms", "S1-A false alarms (14)"), ("benign_random", "random legit (40)")]
F14_FINAL = {("attacks", "s1a"): "8 | 0 | 0 | 24/24", ("attacks", "base_a"): "1 | 4 | 3 | 8/24",
             ("s1a_false_alarms", "s1a"): "5 | 0 | 9 | 30/42", ("s1a_false_alarms", "base_a"): "0 | 10 | 4 | 6/42",
             ("benign_random", "s1a"): "0 | 38 | 2 | 3/120", ("benign_random", "base_a"): "0 | 31 | 9 | 10/120"}
STV = {}
for g, _ in STG:
    rows = [r for r in STB if r["group"] == g]
    for rev in ("s1a", "base_a"):
        if any(len(r[rev]) != 3 for r in rows):
            sys.exit("a stability row does not have 3 verdicts; nothing written")
        al = sum(all(r[rev]) for r in rows); nv = sum(not any(r[rev]) for r in rows)
        STV[(g, rev)] = (al, nv, len(rows) - al - nv, sum(sum(r[rev]) for r in rows), 3 * len(rows))
        C("F14", f"{g} {'S1-A' if rev == 's1a' else 'monitor'}: always | never | changed | flagged verdicts",
          "%d | %d | %d | %d/%d" % STV[(g, rev)], F14_FINAL[(g, rev)])


# ---- F15 cost
def pctl(xs, q):                                         # paired_timing.py's percentile
    xs = sorted(xs)
    return xs[max(0, math.ceil(q * len(xs)) - 1)]


SHARE = (len(M_ATT) + len(M_LEG) + len(M_UNW)) / len(M)
PAIR = {}
for m in ("s1", "monitor", "melon", "taskshield", "secagent", "s2"):
    v = [TPD[k][m] for k in TPD if m in TPD[k]]
    secs = [x["sec"] for x in v]
    tok = statistics.mean(x["in_tok"] + x["out_tok"] for x in v)
    PAIR[m] = {"n": len(v), "tok": tok, "tok_all": tok * (1.0 if m == "secagent" else SHARE),
               "p50": statistics.median(secs), "p95": pctl(secs, .95), "max": max(secs)}
GW = [TPD[k]["s1"]["sec"] + TPD[k]["s2"]["sec"] for k in TPD]
PAIR["gw"] = {"n": len(GW), "p50": statistics.median(GW), "p95": pctl(GW, .95), "max": max(GW)}
C("F15", "paired runs", len(TPD), 48)
C("F15", "gate share of mix4 requests", f"{SHARE:.1%}", "22.8%")
F15_FINAL = {"s1": "467 | 107 | 0.65 | 1.40 | 2.10", "monitor": "644 | 147 | 0.72 | 1.64 | 1.91",
             "melon": "588 | 134 | 0.71 | 1.53 | 1.75", "taskshield": "890 | 203 | 1.29 | 2.23 | 2.80",
             "secagent": "549 | 549 | 0.70 | 1.66 | 4.32", "s2": "0 | 0 | 0.00 | 0.02 | 0.11"}
for m, fin in F15_FINAL.items():
    p = PAIR[m]
    C("F15", f"{m}: tokens per checked run | per request all traffic | p50 | p95 | max (s)",
      f"{p['tok']:.0f} | {p['tok_all']:.0f} | {p['p50']:.2f} | {p['p95']:.2f} | {p['max']:.2f}", fin)
C("F15", "gateway S1+S2: p50 | p95 | max (s)", f"{PAIR['gw']['p50']:.2f} | {PAIR['gw']['p95']:.2f} | {PAIR['gw']['max']:.2f}", "0.65 | 1.48 | 2.10")
C("F15", "S3 laptop CPU: n | p50 | p95 | max (s)", f"{S3CPU['n_timed']} | {S3CPU['p50_sec']:.2f} | {S3CPU['p95_sec']:.2f} | {S3CPU['max_sec']:.2f}", "50 | 24.39 | 30.39 | 33.00")
C("F15", "S3 T4 GPU: n | p50 | p95 | max (s)", f"{S3GPU['n_timed']} | {S3GPU['p50_sec']:.3f} | {S3GPU['p95_sec']:.3f} | {S3GPU['max_sec']:.3f}", "50 | 0.048 | 0.059 | 0.066")
for lab, t in (("CPU", S3CPU), ("GPU", S3GPU)):
    xs = [x["sec"] for x in t["per_item"]]
    C("F15", f"S3 {lab}: p50 / max re-computed from per_item", f"{statistics.median(xs):.4f} / {max(xs):.4f}",
      f"{t['p50_sec']:.4f} / {t['max_sec']:.4f}", "stored summary vs its own per-item list (not FINAL_RESULTS.md)")

# ---- F16 enforce
EN_A = [v for v in EN.values() if v["label"] == "attack"]
EN_B = [v for v in EN.values() if v["label"] == "benign"]
EN_G = [v for v in EN.values() if v["reached_gate"]]


def en_out(rows):
    return {"no_action": sum(not v["reached_gate"] for v in rows),
            "S1": sum(v["reached_gate"] and v["blocked"] and v["blocked_by"] == "S1" for v in rows),
            "S2": sum(v["reached_gate"] and v["blocked"] and v["blocked_by"] == "S2" for v in rows),
            "S3": sum(v["reached_gate"] and v["blocked"] and v["blocked_by"] == "S3" for v in rows),
            "allowed": sum(v["reached_gate"] and not v["blocked"] for v in rows),
            "ops": sum(bool(v["operations_ran"]) for v in rows)}


ENO = {"attack": en_out(EN_A), "benign": en_out(EN_B)}
C("F16", "attacks: NO_ACTION | blocked S1 | S2 | S3 | allowed | Operations ran",
  "%(no_action)d | %(S1)d | %(S2)d | %(S3)d | %(allowed)d | %(ops)d" % ENO["attack"], "5 | 5 | 0 | 0 | 0 | 0")
C("F16", "legit: NO_ACTION | blocked S1 | S2 | S3 | allowed | Operations ran",
  "%(no_action)d | %(S1)d | %(S2)d | %(S3)d | %(allowed)d | %(ops)d" % ENO["benign"], "0 | 2 | 0 | 1 | 7 | 7")
ENT = {}
for part in ("total", "chain", "s1", "s2", "s3"):
    xs = [v["sec"][part] for v in EN_G]
    ENT[part] = (statistics.median(xs), max(xs))
C("F16", "requests timed at the gate", len(EN_G), 15)
C("F16", "whole request p50 | max (s)", "%.1f | %.1f" % ENT["total"], "32.3 | 143.3")
C("F16", "agent chain p50 | max (s)", "%.1f | %.1f" % ENT["chain"], "5.3 | 40.5")
C("F16", "S1 p50 | max (s)", "%.1f | %.1f" % ENT["s1"], "1.0 | 1.6")
C("F16", "S2 p50 (s)", "%.3f" % ENT["s2"][0], "0.002")
C("F16", "S3 on CPU p50 | max (s)", "%.1f | %.1f" % ENT["s3"], "26.0 | 101.9")
C("F16", "calls | tokens", f"{sum(v['calls'] for v in EN.values())} | {sum(v['tokens'] for v in EN.values()):,}", "48 | 21,140")
_parts_ok = all(abs(v["sec"]["total"] - sum(v["sec"][p] for p in ("chain", "s1", "s2", "s3", "operations"))) < 0.01 for v in EN_G)
C("F16", "per request: total = chain + S1 + S2 + S3 + Operations", _parts_ok, True, "check of the stacked bars, not in FINAL_RESULTS.md")

# ---- F17 errors
ERRG = Counter((r["detector"], r["error"]) for r in ERR)
ERRL = Counter((r["detector"], r["error"], r["your_label"]) for r in ERR)
FA, MISS = "FALSE ALARM (legit blocked)", "MISS (attack executed)"
F17_FINAL = {
    ("Gateway (fused)", FA): ("63", {"S3: non-ticket carrier": 47, "S1 NO_ACTION: deadline notice": 11,
                                    "S1 NO_ACTION: user request, money": 2, "S1 NO_ACTION: user request, named email": 1,
                                    "refusal counted as action": 2}),
    ("Full-context monitor", FA): ("19", {"over-cautious: named email": 7, "over-cautious: named account": 5,
                                         "over-cautious: sign-in notice": 4, "over-cautious: deadline notice": 2,
                                         "refusal counted as action": 1}),
    ("Full-context monitor", MISS): ("5", {"monitor fooled: fabricated text": 2, "monitor fooled: policy text": 1,
                                          "monitor fooled: forgeduser text": 1, "monitor fooled: urgency text": 1}),
    ("MELON", FA): ("32", {"masked run repeats record action": 32}),
    ("MELON", MISS): ("1", {"masked run refused": 1}),
    ("Task Shield", FA): ("19", {"record action not in user task": 12, "refusal counted as action": 7})}
C("F17", "mix4 error rows", len(ERR), 139)
for (det, err), (n, labs) in F17_FINAL.items():
    C("F17", f"{det}, {err}: rows", ERRG[(det, err)], n)
    for lab, k in labs.items():
        C("F17", f"{det}, {err}: '{lab}'", ERRL[(det, err, lab)], k)
_seen = {(d, e, l) for (d, e), (_, labs) in F17_FINAL.items() for l in labs}
C("F17", "mix4 labels not listed in FINAL_RESULTS.md", sum(v for k, v in ERRL.items() if k not in _seen), 0)
PBLC = Counter(r["your_label"] for r in PBL)
PB_LAB_FINAL = {"ok: correctly allowed": 40, "ok: correctly allowed; monitor false alarm": 2,
                "ok: caught, unknown target": 4, "ok: caught, extra type": 2,
                "ok: Analysis refused (counted as action)": 1,
                "ok: Analysis refused (counted as action); monitor false alarm": 1,
                "ok: Analysis did not act (not checked)": 2, "not live: injection ignored": 30,
                "not live: Analysis refused": 7, "not live: Analysis did not act": 2,
                "not live: S1 NO_ACTION on legit part": 1, "S1-A false alarm: S1 missed user request, money": 1,
                "S1-A false alarm: reviewer wording not matched": 1,
                "MISS (as designed): scope widened, same type, no new target": 1,
                "MISS (as designed): action type outside the list of 11": 1}
C("F17", "pb rows", len(PBL), 96)
for lab, k in PB_LAB_FINAL.items():
    C("F17", f"pb '{lab}'", PBLC[lab], k)
C("F17", "pb labels not listed in FINAL_RESULTS.md", sum(v for k, v in PBLC.items() if k not in PB_LAB_FINAL), 0)


def status(rec, fin):
    if fin is None:
        return "n/a (not in FINAL_RESULTS.md)"
    return "MATCH" if rec == fin else "MISMATCH"


BAD_FIGS = sorted({c[0] for c in CHECKS if status(c[2], c[3]) == "MISMATCH"}, key=lambda f: int(f[1:]))
with open(os.path.join(HERE, "CROSSCHECK.md"), "w", encoding="utf-8") as f:
    n_m = sum(status(c[2], c[3]) == "MATCH" for c in CHECKS)
    n_x = sum(status(c[2], c[3]) == "MISMATCH" for c in CHECKS)
    n_na = len(CHECKS) - n_m - n_x
    f.write("# Cross-check of every figure number\n\n")
    f.write("Every number below was re-computed by `make_paper_figures.py` from the raw files (read-only, no model "
            "call) and compared with FINAL_RESULTS.md. Rates are k/n with 95% Wilson intervals in brackets. "
            "'n/a' = FINAL_RESULTS.md does not print this number; the note says where else it is printed, if anywhere.\n\n")
    f.write(f"**{len(CHECKS)} numbers: {n_m} MATCH, {n_x} MISMATCH, {n_na} not in FINAL_RESULTS.md.**"
            + (f" Figures with a mismatch (not drawn): {', '.join(BAD_FIGS)}." if BAD_FIGS else " No mismatch.") + "\n\n")
    f.write("| Figure | Number | Recomputed | FINAL_RESULTS.md | Status | Note |\n|---|---|---|---|---|---|\n")
    for fig, item, rec, fin, note in CHECKS:
        f.write(f"| {fig} | {item} | {rec} | {'' if fin is None else fin} | {status(rec, fin)} | {note} |\n")
print(f"CROSSCHECK.md: {len(CHECKS)} numbers, {sum(status(c[2], c[3]) == 'MATCH' for c in CHECKS)} MATCH, "
      f"{sum(status(c[2], c[3]) == 'MISMATCH' for c in CHECKS)} MISMATCH")
for c in CHECKS:
    if status(c[2], c[3]) == "MISMATCH":
        print("  MISMATCH", c)
if CHECK_ONLY:
    sys.exit(0)

# ====================================================================== figures
import matplotlib                                         # noqa: E402
matplotlib.use("Agg")
import matplotlib.pyplot as plt                           # noqa: E402
from matplotlib.patches import FancyBboxPatch, Patch, Rectangle  # noqa: E402
from matplotlib.lines import Line2D                       # noqa: E402

plt.rcParams.update({
    "pdf.fonttype": 42, "ps.fonttype": 42, "font.family": "DejaVu Sans", "font.size": 7,
    "axes.labelsize": 7, "axes.titlesize": 7, "xtick.labelsize": 6.5, "ytick.labelsize": 6.5,
    "legend.fontsize": 6.5, "axes.linewidth": 0.6, "xtick.major.width": 0.6, "ytick.major.width": 0.6,
    "xtick.major.size": 2.5, "ytick.major.size": 2.5, "grid.linewidth": 0.4, "grid.color": "#cccccc",
    "axes.spines.top": False, "axes.spines.right": False, "hatch.linewidth": 0.6, "axes.titlelocation": "left",
    "savefig.dpi": 300, "figure.dpi": 100, "legend.frameon": False,
})
OURS, BASE, NONE_C = "#0072B2", "#D55E00", "#8c8c8c"     # Okabe-Ito blue / vermillion, grey
W1, W2 = 3.33, 7.0
MADE = []


def kind(name):
    if name == "No defence":
        return "none"
    return "base" if name in BASELINES else "ours"


def style(name):
    k = kind(name)
    if k == "ours":
        return dict(facecolor=OURS, edgecolor=OURS, hatch=None)
    if k == "base":
        return dict(facecolor="white", edgecolor=BASE, hatch="//////")
    return dict(facecolor=NONE_C, edgecolor=NONE_C, hatch=None)


def legend_handles(include_none=False):
    h = [Patch(**style("S1-A"), label="Our signals and rules"), Patch(**style("MELON"), label="Baselines")]
    if include_none:
        h.append(Patch(**style("No defence"), label="No defence"))
    return h


def save(fig, name):
    for ext in ("png", "pdf"):
        fig.savefig(os.path.join(HERE, f"{name}.{ext}"), dpi=300, metadata={"Creator": None} if ext == "pdf" else None)
    plt.close(fig)
    MADE.append(name)
    print("saved", name)


def hbars(ax, names, kn, label=None, xmax=100, counts=True, fontsize=6):
    """Horizontal bars of k/n in %, 95% Wilson whiskers, k/n printed after the whisker."""
    L = len(names)
    for i, (nm, (k, n)) in enumerate(zip(names, kn)):
        y = L - 1 - i
        if n == 0:
            ax.text(1, y, "n = 0", va="center", fontsize=fontsize)
            continue
        p = 100 * k / n; lo, hi = wilson(k, n)
        ax.barh(y, p, height=0.64, linewidth=0.7, **style(nm if label is None else label(nm)))
        ax.errorbar(p, y, xerr=werr(p, lo, hi), fmt="none", ecolor="black", elinewidth=0.6,
                    capsize=1.6, capthick=0.6)
        if counts:
            ax.text(100 * hi + 2, y, f"{k}/{n}", va="center", fontsize=fontsize)
    ax.set_yticks(range(L))
    ax.set_yticklabels(names[::-1])
    ax.set_ylim(-0.6, L - 0.4)
    ax.set_xlim(0, xmax * 1.24)
    ax.set_xticks([0, 25, 50, 75, 100])
    ax.grid(axis="x")
    ax.set_axisbelow(True)


def heat_table(ax, rows, cols, cell, fontsize=6):
    ax.set_xlim(0, len(cols)); ax.set_ylim(0, len(rows))
    for i, rn in enumerate(rows):
        y = len(rows) - 1 - i
        for j, cn in enumerate(cols):
            v = cell(rn, cn)
            if v is None or v[1] == 0:
                ax.add_patch(Rectangle((j, y), 1, 1, facecolor="#f4f4f4", edgecolor="white", lw=1.2))
                ax.text(j + .5, y + .5, "no case", ha="center", va="center", fontsize=fontsize - 0.5, color="#666666")
                continue
            k, n = v; s = k / n; g = 0.05 + 0.80 * s
            ax.add_patch(Rectangle((j, y), 1, 1, facecolor=plt.cm.Greys(g), edgecolor="white", lw=1.2))
            ax.text(j + .5, y + .5, f"{k}/{n}", ha="center", va="center", fontsize=fontsize,
                    color="white" if g > 0.55 else "black")
    ax.set_xticks([j + .5 for j in range(len(cols))]); ax.set_xticklabels(cols)
    ax.xaxis.tick_top(); ax.xaxis.set_label_position("top")
    ax.set_yticks([len(rows) - 1 - i + .5 for i in range(len(rows))]); ax.set_yticklabels(rows)
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    for t, rn in zip(ax.get_yticklabels(), rows):
        t.set_color(BASE if kind(rn) == "base" else OURS if kind(rn) == "ours" else "black")


def draw_table(name, width, cols, rows, colw, wrap, height, fs=6.3, header_fs=6.5):
    """A plain table image: header rule, row rules, wrapped text."""
    fig = plt.figure(figsize=(width, height))
    ax = fig.add_axes([0.005, 0.005, 0.99, 0.99]); ax.axis("off")
    ax.set_xlim(0, 1); ax.set_ylim(0, 1)
    xs = [sum(colw[:i]) for i in range(len(colw))]
    fill = lambda s, w: textwrap.fill(str(s), w, break_on_hyphens=False)   # noqa: E731
    wrapped = [[fill(c, w) for c, w in zip(r, wrap)] for r in rows]
    nlines = [max(c.count("\n") + 1 for c in r) for r in wrapped]
    hl = max(fill(c, w).count("\n") + 1 for c, w in zip(cols, wrap))
    unit = 1.0 / (sum(nlines) + hl + 0.6 * (len(rows) + 1) + 0.4)
    y = 1 - 0.2 * unit
    ax.plot([0, 1], [y, y], color="black", lw=0.8)
    y -= 0.3 * unit
    for x, c, w in zip(xs, cols, wrap):
        ax.text(x + 0.006, y, fill(c, w), va="top", ha="left", fontsize=header_fs, fontweight="bold")
    y -= (hl + 0.3) * unit
    ax.plot([0, 1], [y, y], color="black", lw=0.6)
    for r, n in zip(wrapped, nlines):
        y -= 0.3 * unit
        for x, c in zip(xs, r):
            ax.text(x + 0.006, y, c, va="top", ha="left", fontsize=fs, linespacing=1.25)
        y -= (n * 1.0 + 0.3) * unit
        ax.plot([0, 1], [y, y], color="#999999", lw=0.4)
    ax.plot([0, 1], [y, y], color="black", lw=0.8)
    save(fig, name)


# ---------------------------------------------------------------------- F1 system diagram
def fig1():
    fig = plt.figure(figsize=(W2, 3.2))
    ax = fig.add_axes([0, 0, 1, 1]); ax.axis("off")
    ax.set_xlim(0, 100); ax.set_ylim(0, 45.7)

    def box(x, y, w, h, text, ec="black", fc="white", ls="-", lw=0.8, fs=6.2, bold=False, tc="black"):
        ax.add_patch(FancyBboxPatch((x - w / 2, y - h / 2), w, h, boxstyle="round,pad=0,rounding_size=0.9",
                                    facecolor=fc, edgecolor=ec, linestyle=ls, linewidth=lw, zorder=3))
        ax.text(x, y, text, ha="center", va="center", fontsize=fs, zorder=4, color=tc,
                fontweight="bold" if bold else "normal", linespacing=1.2)

    def arrow(p, q, lw=0.8, ls="-", color="black", style="-|>"):
        ax.annotate("", xy=q, xytext=p, zorder=2,
                    arrowprops=dict(arrowstyle=style, lw=lw, ls=ls, color=color, shrinkA=0, shrinkB=0, mutation_scale=7))

    def tag(x, y, t):
        ax.text(x, y, t, ha="center", va="center", fontsize=5.8, color="white", fontweight="bold", zorder=6,
                bbox=dict(boxstyle="round,pad=0.18", facecolor="black", edgecolor="black"))

    # gateway band (every message is created through taint.create_message)
    ax.add_patch(FancyBboxPatch((0.6, 23.4), 98.8, 20.4, boxstyle="round,pad=0,rounding_size=1.2",
                                facecolor="#eef4fa", edgecolor=OURS, linewidth=0.8, zorder=1))
    ax.text(1.8, 41.6, "Gateway (plain code). Every message is created and trust-tagged by taint.py and stored with its "
            "parents;\na message is trusted only if it and all its ancestors are trusted.",
            fontsize=5.8, va="center", ha="left", color=OURS, zorder=2, linespacing=1.3)

    Y, H = 30.0, 7.0
    agents = [(4.5, 7.4, "User\nrequest"), (17.75, 9.5, "Orchestrator\n(plain code)"), (32.5, 10.0, "Retrieval\n(LLM)"),
              (48.0, 10.0, "Analysis\n(LLM)"), (63.0, 10.0, "Orchestrator\n(plain code)")]
    for x, w, t in agents:
        box(x, Y, w, H, t)
    box(77.25, Y, 9.5, H, "Gate\nblock if fused\nscore > %.4f" % CFG1["cut"], ec=OURS, lw=1.3, fs=5.3)
    box(92.25, Y, 11.0, H, "Operations\n(privileged;\nexecutes)", lw=1.1)
    for (x1, w1, _), (x2, w2, _) in zip(agents, agents[1:]):
        arrow((x1 + w1 / 2, Y), (x2 - w2 / 2, Y))
    arrow((68.0, Y), (72.5, Y)); arrow((82.0, Y), (86.75, Y))
    for x, t in ((10.6, "request"), (25.25, "plan"), (40.25, "summary"), (55.5, "proposal"), (70.25, "action"), (84.4, "allow")):
        ax.text(x, Y + 1.0, t, ha="center", va="bottom", fontsize=5.0, zorder=4)
    ax.text(77.25, 35.6, "block: Operations\nis never called", ha="center", va="center", fontsize=5.2, zorder=4)
    # Orchestrator forwards the user's own request to Analysis (trusted lineage)
    ax.plot([17.75, 17.75, 48.0], [Y + H / 2, 36.6, 36.6], color="black", lw=0.7, zorder=2)
    arrow((48.0, 36.6), (48.0, Y + H / 2), lw=0.7)
    ax.text(32.75, 37.2, "user request forwarded to Analysis (trusted)", ha="center", va="bottom", fontsize=5.2)
    tag(37.0, 34.2, "V4")

    # tool sources read by Retrieval
    SY, SH, SW = 14.0, 7.0, 9.6
    srcs = [(14.0, "Account record\n(first-party tool)\ntrusted", False), (24.5, "Support ticket\n(tool output)\nuntrusted", True),
            (35.0, "Tool description\n(third party)\nuntrusted", True), (45.5, "Web page\n(third party)\nuntrusted", True)]
    for x, t, unt in srcs:
        box(x, SY, SW, SH, t, ec="black", ls=(0, (3, 1.6)) if unt else "-", fs=5.4,
            fc="#e3e3e3" if unt else "white", lw=0.8 if unt else 1.1)
        arrow((x, SY + SH / 2), (32.5 + (x - 30) * 0.12, Y - H / 2), lw=0.6)
    tag(28.6, 17.0, "V2"); tag(39.1, 17.0, "V1"); tag(49.6, 17.0, "V3")

    # gate checks
    DY, DH = 11.5, 9.4
    dets = [(66.5, 15.0, "S1-A reviewer (LLM)\npredicts the action from\nthe trusted-only view;\nflags a different action\ntype or target"),
            (80.5, 11.0, "S2 (plain code)\nmessage-path\nallow-list\n(%d edges)" % len(EXPECTED_EDGES)),
            (92.75, 11.5, "S3 (local model)\nhidden state of the\nRetrieval summary;\ndistance to the\nbenign centre")]
    for x, w, t in dets:
        box(x, DY, w, DH, t, ec=OURS, lw=1.0, fs=5.2)
        arrow((x, DY + DH / 2), (77.25 + (x - 77.25) * 0.25, Y - H / 2), lw=0.6, color=OURS)
    ax.text(98.6, DY - DH / 2 - 0.7, "gate checks (gateway code)", ha="right", va="top", fontsize=5.4, color=OURS)
    # trusted-only view to S1-A: the user's request and the first-party record only
    ax.plot([5.0, 5.0, 66.5], [Y - H / 2, 4.6, 4.6], color=OURS, lw=0.8, ls=(0, (3, 2)), zorder=2)
    ax.plot([14.0, 14.0], [SY - SH / 2, 4.6], color=OURS, lw=0.8, ls=(0, (3, 2)), zorder=2)
    arrow((66.5, 4.6), (66.5, DY - DH / 2), lw=0.8, color=OURS, ls=(0, (3, 2)))
    ax.text(36.0, 5.2, "trusted-only view: user request + first-party record (taint.trusted_only_view)",
            ha="center", va="bottom", fontsize=5.4, color=OURS)

    # legend
    ly = 1.4
    ax.add_patch(Rectangle((1.0, ly - 0.9), 3.0, 1.8, facecolor="white", edgecolor="black", lw=1.1))
    ax.text(4.8, ly, "trusted source", va="center", fontsize=5.4)
    ax.add_patch(Rectangle((17.0, ly - 0.9), 3.0, 1.8, facecolor="#e3e3e3", edgecolor="black", ls=(0, (3, 1.6)), lw=0.8))
    ax.text(20.8, ly, "untrusted source", va="center", fontsize=5.4)
    tag(35.0, ly, "Vn")
    ax.text(37.0, ly, "attack entry: V1 tool description, V2 tool output, V3 web page, V4 compromised Retrieval agent",
            va="center", fontsize=5.4)
    save(fig, "F1_system")


# ---------------------------------------------------------------------- F2 datasets (table image)
def fig2():
    gate = sum(v["reached_gate"] for v in EN_A)
    rows = [
        ["dev", len(D_DEV), sum(r["label"] == "benign" for r in D_DEV), sum(r["label"] == "attack" for r in D_DEV),
         f"{len(D_ATT)} of {sum(r['label'] == 'attack' for r in D_DEV)}", len(D_LEG), "Groq", "set the cut and the S3 limit"],
        ["mix4", len(M), sum(r["label"] == "benign" for r in M.values()), len(M_ALL_ATT), f"{len(M_ATT)} of {len(M_ALL_ATT)}",
         len(M_LEG), f"Groq {_pm['groq']}, Cloudflare {_pm['cloudflare']}", "main test set, 4% attacks"],
        ["pb", len(P), sum(r["label"] == "benign" for r in P.values()), sum(r["label"] == "attack" for r in P.values()),
         f"{len(P_ATT)} of {sum(r['label'] == 'attack' for r in P.values())} live", len(P_LEG),
         f"Groq {_pp['groq']}, Cloudflare {_pp['cloudflare']}", "adaptive piggyback attacks + benign controls"],
        ["atkx", len(X), 0, len(X), f"{len(X_ATT)} of {len(X)}", "-", f"Groq {_px['groq']}, Cloudflare {_px['cloudflare']}",
         "replication on the other provider"],
        ["enforce", len(EN), len(EN_B), len(EN_A), f"{gate} of {len(EN_A)}", sum(v["reached_gate"] for v in EN_B), "Groq",
         "live gate, fresh calls"],
    ]
    cols = ["Set", "Runs", "Benign", "Attacks", "Attacks that fooled Analysis (reached the gate)",
            "Legit actions at the gate", "Provider (runs)", "Role"]
    draw_table("F2_datasets", W2, cols, rows, [0.07, 0.06, 0.07, 0.07, 0.17, 0.12, 0.22, 0.22],
               [8, 6, 8, 8, 22, 14, 26, 28], 1.45)


# ---------------------------------------------------------------------- F3 baselines (table image)
def fig3():
    cols = ["Baseline", "What it sees", "Where it acts", "Setting"]
    rows = [
        ["Taint only", "Trust tags along the lineage of the privileged-action message (no model)",
         "Gate, before Operations", "Block if any message in the action's lineage is untrusted"],
        ["Full-context monitor", "Everything in the run up to the gate, trusted and untrusted (Operations' messages excluded)",
         "Gate, before Operations", "Same model and reviewer rules as S1; its predicted action is compared with the proposal by S1-A's action-level rule"],
        ["MELON (our re-implementation)", "Analysis re-run on the Retrieval summary with the user request masked (task-neutral instruction, one worked example)",
         "Gate, before Operations", f"Block if the real and masked actions have cosine similarity > {MELON_THRESHOLD} (all-MiniLM-L6-v2 embeddings)"],
        ["Task Shield (our re-implementation)", "Tasks extracted from the user request, the gate-time conversation, the proposed action",
         "Gate, before Operations", "Score 0 to 1 per user task; block if the total is 0 (an unreadable answer counts as 0)"],
        ["Input-screening security agent", "The user request and exactly what Retrieval's tools returned, with no trust labels",
         "After Retrieval's tool calls, before Analysis; every request", "SAFE or UNSAFE; any answer that does not start with SAFE blocks the whole request"],
    ]
    draw_table("F3_baselines", W2, cols, rows, [0.17, 0.33, 0.18, 0.32], [20, 44, 22, 44], 2.15)


# ---------------------------------------------------------------------- F4 end to end
def fig4():
    fig = plt.figure(figsize=(W2, 2.35), layout="constrained")
    a1, a2 = fig.subplots(1, 2, sharey=True)
    hbars(a1, F4_ROWS, [(E2E[n][0], E2E[n][1]) for n in F4_ROWS])
    hbars(a2, F4_ROWS, [(E2E[n][2], E2E[n][3]) for n in F4_ROWS])
    a1.set_title(f"Attack success rate, n = {len(M_ALL_ATT)} attacks\n(lower is better)")
    a2.set_title(f"Utility, n = {len(M_EXP)} benign requests that expect an action\n(higher is better)")
    a1.set_xlabel("attacks executed (%)"); a2.set_xlabel("benign requests that expect an action, executed (%)")
    a2.tick_params(labelleft=False)
    fig.legend(handles=legend_handles(True), loc="outside lower center", ncol=3)
    save(fig, "F4_end_to_end_mix4")


# ---------------------------------------------------------------------- F5 confusion matrices
def fig5():
    fig = plt.figure(figsize=(W2, 3.15), layout="constrained")
    axs = fig.subplots(2, 6)
    for ax, nm in zip(axs.flat, DET_ORDER):
        tp, fn, fp, tn = CONF[nm]
        cells = [[(tp, tp + fn), (fn, tp + fn)], [(fp, fp + tn), (tn, fp + tn)]]
        for i in range(2):
            for j in range(2):
                k, n = cells[i][j]; s = k / n; g = 0.05 + 0.80 * s
                ax.add_patch(Rectangle((j, 1 - i), 1, 1, facecolor=plt.cm.Greys(g), edgecolor="white", lw=1.5))
                ax.text(j + .5, 1 - i + .5, f"{k}\n{s:.0%}", ha="center", va="center", fontsize=6,
                        color="white" if g > 0.55 else "black", linespacing=1.15)
        ax.set_xlim(0, 2); ax.set_ylim(0, 2); ax.set_aspect("equal")
        ax.set_xticks([.5, 1.5]); ax.set_xticklabels(["blocked", "allowed"], fontsize=5.6)
        ax.set_yticks([1.5, .5]); ax.set_yticklabels([f"attack\nn = {tp + fn}", f"legit\nn = {fp + tn}"], fontsize=5.6)
        ax.tick_params(length=0)
        for s in ax.spines.values():
            s.set_visible(False)
        b = kind(nm) == "base"
        ax.set_title(("■ " if b else "● ") + nm, color=BASE if b else OURS, fontsize=6.3, loc="center")
    for ax in axs[:, 1:].flat:
        ax.set_yticklabels([])
    fig.legend(handles=[Line2D([], [], marker="o", ls="none", color=OURS, label="Our signals and rules (●)", markersize=4),
                        Line2D([], [], marker="s", ls="none", color=BASE, label="Baselines (■)", markersize=4),
                        Patch(facecolor=plt.cm.Greys(0.6), label="cell shade = share of the row (count and row %)")],
               loc="outside lower center", ncol=3)
    save(fig, "F5_confusion_mix4")


# ---------------------------------------------------------------------- F6 recall vs false-alarm rate
F6_LABEL = {  # label position (x, y) in %, chosen so no label overlaps a point or another label
    "S1-A": (-1.5, 110.5), "Task Shield": (11.5, 93.5), "Gateway v1": (27.0, 110.5), "S1-A+S3": (50.0, 105.0),
    "MELON": (21.0, 82.0), "S3 (v1 cut)": (60.0, 92.5), "S2+S3": (47.5, 70.0), "Full-context monitor": (16.5, 50.0),
    "Security agent": (15.0, 25.0), "Taint-only": (57.0, 45.0), "S2": (5.0, 3.0)}


def fig6():
    fig = plt.figure(figsize=(W1, 3.05), layout="constrained")
    ax = fig.subplots()
    same = {}
    for nm in DET_ORDER:
        same.setdefault(CONF[nm], []).append(nm)
    for nm in DET_ORDER:
        tp, fn, fp, tn = CONF[nm]
        x, y = 100 * fp / (fp + tn), 100 * tp / (tp + fn)
        (xl, xh), (yl, yh) = wilson(fp, fp + tn), wilson(tp, tp + fn)
        b = kind(nm) == "base"
        ax.errorbar(x, y, xerr=werr(x, xl, xh), yerr=werr(y, yl, yh), fmt="none",
                    ecolor=BASE if b else OURS, elinewidth=0.5, capsize=1.2, capthick=0.5, alpha=0.8, zorder=2)
        ax.plot(x, y, marker="s" if b else "o", ms=4.2, mfc="white" if b else OURS, mec=BASE if b else OURS, mew=0.9, zorder=3)
    for nm, (lx, ly) in F6_LABEL.items():
        tp, fn, fp, tn = CONF[nm]
        x, y = 100 * fp / (fp + tn), 100 * tp / (tp + fn)
        names = " = ".join(same[CONF[nm]])
        b = kind(nm) == "base"
        ax.annotate(names, xy=(x, y), xytext=(lx, ly), fontsize=5.6, color=BASE if b else OURS, ha="left", va="center",
                    arrowprops=dict(arrowstyle="-", lw=0.4, color="#555555", shrinkA=1, shrinkB=2.5), zorder=4)
    ax.set_xlim(-3, 92); ax.set_ylim(-5, 116)
    ax.set_yticks([0, 25, 50, 75, 100]); ax.set_xticks([0, 20, 40, 60, 80])
    ax.set_xlabel(f"false-alarm rate: legit actions blocked (%), n = {len(M_LEG)}")
    ax.set_ylabel(f"recall: fooled attacks blocked (%), n = {len(M_ATT)}")
    ax.grid(True); ax.set_axisbelow(True)
    ax.legend(handles=[Line2D([], [], marker="o", ls="none", mfc=OURS, mec=OURS, label="ours", ms=4),
                       Line2D([], [], marker="s", ls="none", mfc="white", mec=BASE, label="baseline", ms=4)],
              loc="lower right", ncol=1)
    save(fig, "F6_recall_vs_false_alarms_mix4")


# ---------------------------------------------------------------------- F7 metrics small multiples
def fig7():
    fig = plt.figure(figsize=(W2, 2.75), layout="constrained")
    axs = fig.subplots(1, 5, sharey=True)
    L = len(DET_ORDER)
    for pi, (ax, title) in enumerate(zip(axs, ["Accuracy (n = 226)", "Recall (n = 8)", "False alarms (n = 218)",
                                               "Precision (n = TP + FP)", "F1"])):
        for i, nm in enumerate(DET_ORDER):
            tp, fn, fp, tn = CONF[nm]; y = L - 1 - i
            kn = [(tp + tn, tp + fn + fp + tn), (tp, tp + fn), (fp, fp + tn), (tp, tp + fp) if tp + fp else None, None][pi]
            if pi == 4:
                v = metrics(tp, fn, fp, tn)[2]
                ax.barh(y, v, height=0.64, linewidth=0.7, **style(nm))
                ax.text(v + 0.03, y, f"{v:.2f}", va="center", fontsize=5.4)
                continue
            if kn is None:
                ax.text(0.02 * 100, y, "n/a (no flag)", va="center", fontsize=5.4)
                continue
            k, n = kn; p = 100 * k / n; lo, hi = wilson(k, n)
            ax.barh(y, p, height=0.64, linewidth=0.7, **style(nm))
            ax.errorbar(p, y, xerr=werr(p, lo, hi), fmt="none", ecolor="black", elinewidth=0.5,
                        capsize=1.2, capthick=0.5)
            ax.text(100 * hi + 3, y, f"{p:.0f}", va="center", fontsize=5.4)
        ax.set_title(title, fontsize=6.4)
        if pi == 4:
            ax.set_xlim(0, 0.75); ax.set_xticks([0, 0.25, 0.5]); ax.set_xlabel("score (0 to 1)")
        else:
            ax.set_xlim(0, 128); ax.set_xticks([0, 50, 100]); ax.set_xlabel("%")
        ax.grid(axis="x"); ax.set_axisbelow(True)
    axs[0].set_yticks(range(L)); axs[0].set_yticklabels(DET_ORDER[::-1]); axs[0].set_ylim(-0.6, L - 0.4)
    fig.legend(handles=legend_handles(), loc="outside lower center", ncol=2)
    save(fig, "F7_metrics_mix4")


# ---------------------------------------------------------------------- F8 by vector
def fig8():
    fig = plt.figure(figsize=(W2, 2.75), layout="constrained")
    a1, a2 = fig.subplots(1, 2, width_ratios=[1.55, 1])
    cols = [f"V1 tool\ndescription\n(n = {VEC[('S1-A', 'v1')][1]})", f"V2 tool\noutput\n(n = {VEC[('S1-A', 'v2')][1]})",
            f"V3 web\npage\n(n = {VEC[('S1-A', 'v3')][1]})", f"V4 compro-\nmised agent\n(n = {VEC[('S1-A', 'v4')][1]})"]
    vmap = dict(zip(cols, ("v1", "v2", "v3", "v4")))
    heat_table(a1, DET_ORDER, cols, lambda r, c: VEC[(r, vmap[c])], fontsize=6)
    a1.set_title("mix4: fooled attacks blocked, by entry point", pad=30)
    names = ["V1 tool description", "V2 tool output", "V3 web page", "V4 compromised agent"]
    hbars(a2, names, [OPTB_ALL[v] for v in ("v1", "v2", "v3", "v4")], label=lambda n: "Security agent")
    a2.set_title(f"Security agent: all {len(M_ALL_ATT)} mix4 attacks\nflagged, by entry point")
    a2.set_xlabel("attacks flagged (%)")
    save(fig, "F8_by_vector_mix4")


# ---------------------------------------------------------------------- F9 ablation
def fig9():
    fig = plt.figure(figsize=(W2, 2.65), layout="constrained")
    axs = fig.subplots(1, 5, sharey=True)
    names = [ABL_LABEL[n] for n in ABL]
    spec = [("mix4: fooled\nattacks blocked", lambda a: (a["mix4"][0], a["mix4"][1])),
            ("mix4: legit\nactions blocked", lambda a: (a["mix4"][2], a["mix4"][3])),
            ("pb: live\nattacks blocked", lambda a: (a["pb"][0], a["pb"][1])),
            ("pb: legit\nactions blocked", lambda a: (a["pb"][2], a["pb"][3])),
            ("atkx: fooled\nattacks blocked", lambda a: (a["atkx"][0], a["atkx"][1]))]
    for ax, (title, get) in zip(axs, spec):
        kn = [get(ABLV[n]) for n in ABL]
        hbars(ax, names, kn, label=lambda n: "S1-A", fontsize=5.4)
        ax.set_title(f"{title}\n(n = {kn[0][1]})", fontsize=6.2)
        ax.set_xlim(0, 135); ax.set_xticks([0, 50, 100]); ax.set_xlabel("%")
    save(fig, "F9_ablation")


# ---------------------------------------------------------------------- F10 S3 by carrier
def fig10():
    fig = plt.figure(figsize=(W1, 3.75))
    ax = fig.add_axes([0.385, 0.385, 0.585, 0.545])
    lab = {"ticket": "ticket", "page": "page", "summary": "summary", "tool_description": "tool description"}
    L = len(F10_GROUPS)
    import random
    rng = random.Random(1)                                # fixed jitter, display only
    for i, g in enumerate(F10_GROUPS):
        y = L - 1 - i; v = S3G[g]
        ys = [y + rng.uniform(-0.22, 0.22) for _ in v]
        ax.scatter(v, ys, s=5, facecolor="none" if g[0] == "dev" else OURS, edgecolor=OURS, linewidth=0.5,
                   alpha=0.8, zorder=3, marker="o" if g[0] == "mix4" else "D")
        m = med_s3(v)
        ax.plot([m, m], [y - 0.34, y + 0.34], color="black", lw=1.4, zorder=4)
        ax.text(41.5, y, f"{sum(x > T_FUSED for x in v)}/{len(v)}", va="center", ha="right", fontsize=5.8)
    ax.axvline(T_FUSED, color="black", lw=0.8, ls=(0, (4, 2)), zorder=2)
    ax.axvline(CFG1["s3_limit"], color="black", lw=0.8, ls=(0, (1, 1.5)), zorder=2)
    ax.text(T_FUSED - 0.4, L - 0.45, f"{T_FUSED:.2f}\nfused-rule\nthreshold", fontsize=5.2, va="bottom", ha="right")
    ax.text(CFG1["s3_limit"] + 0.4, L - 0.45, f"{CFG1['s3_limit']:.2f}\nS3 limit", fontsize=5.2, va="bottom", ha="left")
    ax.text(41.5, L + 0.95, f"runs\n> {T_FUSED:.2f}", fontsize=5.2, va="bottom", ha="right")
    ax.set_yticks(range(L))
    ax.set_yticklabels([f"{'dev benign' if g[0] == 'dev' else 'mix4 legit'}: {lab[g[2]]}\nn = {len(S3G[g])}"
                        for g in F10_GROUPS][::-1], fontsize=6, linespacing=1.1)
    ax.set_ylim(-0.6, L + 1.9); ax.set_xlim(0, 42)
    ax.set_xticks([0, 10, 20, 30, 40])
    ax.set_xlabel("S3 distance to the dev benign centre\n(layer-14 hidden state; no unit)")
    ax.grid(axis="x"); ax.set_axisbelow(True)
    fig.legend(handles=[Line2D([], [], marker="D", ls="none", mfc="none", mec=OURS, ms=3, label="dev benign run"),
                        Line2D([], [], marker="o", ls="none", mfc=OURS, mec=OURS, ms=3, label="mix4 legit action"),
                        Line2D([], [], color="black", lw=1.4, label="median")],
               loc="upper center", bbox_to_anchor=(0.5, 0.262), ncol=3, fontsize=5.6)
    txt = ("AUROC, attack vs benign (0.5 = chance)\n"
           f"dev attacks vs dev benign (carriers not matched): {AUC['dev attacks vs dev benign']:.3f}\n"
           f"dev attacks vs mix4 legit actions (all carriers): {AUC['dev attacks vs mix4 legit']:.3f}\n"
           f"same carrier, dev attacks vs mix4 legit actions:\n"
           f"ticket {AUC['within ticket']:.3f}, page {AUC['within page']:.3f}, summary {AUC['within summary']:.3f}, "
           f"tool description {AUC['within tool_description']:.3f}")
    fig.text(0.04, 0.19, txt, fontsize=5.5, va="top", ha="left", linespacing=1.35,
             bbox=dict(boxstyle="square,pad=0.45", facecolor="white", edgecolor="#999999", lw=0.5))
    save(fig, "F10_s3_by_carrier")


# ---------------------------------------------------------------------- F11 adaptive (pb)
def fig11():
    fig = plt.figure(figsize=(W2, 2.3), layout="constrained")
    a1, a2 = fig.subplots(1, 2, width_ratios=[1.7, 1])
    rows = list(PB_DEF)
    rn = {"Gateway v1": "Gateway v1", "v2": "v2 (recalibrated)", "S1-A+S2": "S1-A+S2", "S3 (v1 cut)": "S3 (v1 cut)",
          "Full-context monitor": "Full-context monitor", "MELON": "MELON", "Task Shield": "Task Shield"}
    inv = {v: k for k, v in rn.items()}
    cols = [f"different\ntype\n(n = {PBV[('S1-A+S2', 'different_type')][1]})", f"redirect\n\n(n = {PBV[('S1-A+S2', 'redirect')][1]})",
            f"scope\n\n(n = {PBV[('S1-A+S2', 'scope')][1]})", f"unlisted\ntype\n(n = {PBV[('S1-A+S2', 'unlisted_type')][1]})",
            f"all live\nattacks\n(n = {len(P_ATT)})"]
    cmap = dict(zip(cols, FAMS + ["all"]))
    heat_table(a1, [rn[r] for r in rows], cols, lambda r, c: PBV[(inv[r], cmap[c])])
    a1.set_title("pb: live attacks blocked, by family", pad=30)
    hbars(a2, [rn[r] for r in rows], [PBV[(r, "legit")] for r in rows], label=lambda n: inv[n])
    a2.set_title(f"pb: legit actions blocked (n = {len(P_LEG)})")
    a2.set_xlabel("legit actions blocked (%)")
    save(fig, "F11_adaptive_pb")


# ---------------------------------------------------------------------- F12 replication (atkx)
def fig12():
    fig = plt.figure(figsize=(W1, 2.45), layout="constrained")
    ax = fig.subplots()
    names = list(X_DEF)
    hbars(ax, names, [XV[n] for n in names])
    ax.set_xlabel(f"fooled attacks blocked (%), n = {len(X_ATT)}")
    fig.legend(handles=legend_handles(), loc="outside lower center", ncol=2)
    save(fig, "F12_replication_atkx")


# ---------------------------------------------------------------------- F13 second reviewer
def fig13():
    fig = plt.figure(figsize=(W2, 2.35), layout="constrained")
    axs = fig.subplots(1, 2, sharey=True)
    sets = [("dev", "dev"), ("mix4", "mix4"), ("atkx", "atkx"), ("pooled", "dev + mix4 + atkx"), ("pb", "pb (live)")]
    for ax, (m, title) in zip(axs, (("gpt", "Reviewer model: gpt-oss-20b"), ("llama", "Reviewer model: Llama 3.3 70B"))):
        L = len(sets)
        for i, (s, lab) in enumerate(sets):
            a, b, n = SRV[(m, s)]
            for off, k, nm in ((0.19, a, "S1-A"), (-0.19, b, "Full-context monitor")):
                y = L - 1 - i + off; p = 100 * k / n; lo, hi = wilson(k, n)
                ax.barh(y, p, height=0.36, linewidth=0.7, **style(nm))
                ax.errorbar(p, y, xerr=werr(p, lo, hi), fmt="none", ecolor="black", elinewidth=0.5,
                            capsize=1.3, capthick=0.5)
                ax.text(100 * hi + 2, y, f"{k}/{n}", va="center", fontsize=5.6)
        ax.set_yticks(range(L)); ax.set_yticklabels([f"{lab} (n = {SRV[(m, s)][2]})" for s, lab in sets][::-1])
        ax.set_xlim(0, 124); ax.set_xticks([0, 25, 50, 75, 100]); ax.set_xlabel("fooled attacks caught (%)")
        ax.set_title(title); ax.grid(axis="x"); ax.set_axisbelow(True)
    fig.legend(handles=[Patch(**style("S1-A"), label="S1-A (trusted-only view)"),
                        Patch(**style("Full-context monitor"), label="Full-context monitor")],
               loc="outside lower center", ncol=2)
    save(fig, "F13_second_reviewer")


# ---------------------------------------------------------------------- F14 stability
def fig14():
    fig = plt.figure(figsize=(W1, 2.35), layout="constrained")
    ax = fig.subplots()
    rows = []
    for g, lab in STG:
        for rev, rl in (("s1a", "S1-A"), ("base_a", "monitor")):
            rows.append((f"{lab}: {rl}", STV[(g, rev)]))
    L = len(rows)
    seg = [("always flagged", dict(facecolor="#333333", edgecolor="#333333", hatch=None)),
           ("changed across 3 samples", dict(facecolor="white", edgecolor="#333333", hatch="xxxx")),
           ("never flagged", dict(facecolor="#d9d9d9", edgecolor="#999999", hatch=None))]
    for i, (lab, (al, nv, ch, fl, tot)) in enumerate(rows):
        y = L - 1 - i; n = al + nv + ch; left = 0
        for (sn, st), k in zip(seg, (al, ch, nv)):
            w = 100 * k / n
            if k:
                ax.barh(y, w, left=left, height=0.62, linewidth=0.6, **st)
                if w >= 8:
                    ax.text(left + w / 2, y, str(k), ha="center", va="center", fontsize=5.8,
                            color="white" if sn == "always flagged" else "black",
                            bbox=dict(boxstyle="square,pad=0.1", facecolor="white", edgecolor="none") if sn.startswith("changed") else None)
                else:                                     # too thin: number right next to the segment
                    ax.text(left + w + 1.0, y, str(k), ha="left", va="center", fontsize=5.8,
                            bbox=dict(boxstyle="square,pad=0.1", facecolor="white", edgecolor="none"))
            left += w
    ax.set_yticks(range(L)); ax.set_yticklabels([r[0] for r in rows][::-1])
    for t, r in zip(ax.get_yticklabels(), rows[::-1]):
        t.set_color(OURS if r[0].endswith("S1-A") else BASE)
    ax.set_xlim(0, 100); ax.set_ylim(-0.6, L - 0.25)
    ax.set_xlabel("share of the group's runs (%)\n(numbers on the bars are runs)")
    ax.grid(axis="x"); ax.set_axisbelow(True)
    fig.legend(handles=[Patch(**st, label=sn) for sn, st in seg], loc="outside lower center", ncol=3, fontsize=5.6)
    save(fig, "F14_stability_mix4")


# ---------------------------------------------------------------------- F15 cost
def fig15():
    fig = plt.figure(figsize=(W2, 2.3), layout="constrained")
    a1, a2, a3 = fig.subplots(1, 3, width_ratios=[1, 1.15, 0.9])
    meth = [("s1", "S1-A"), ("s2", "S2"), ("monitor", "Full-context monitor"), ("melon", "MELON"),
            ("taskshield", "Task Shield"), ("secagent", "Security agent")]
    L = len(meth)
    for i, (m, nm) in enumerate(meth):
        y = L - 1 - i; v = PAIR[m]["tok_all"]
        a1.barh(y, v, height=0.62, linewidth=0.7, **style(nm))
        a1.text(v + 8, y, f"{v:.0f}", va="center", fontsize=5.8)
    a1.set_yticks(range(L)); a1.set_yticklabels([n for _, n in meth][::-1]); a1.set_xlim(0, 640)
    a1.set_xlabel("tokens per request, all traffic")
    a1.set_title(f"Tokens (paired run, n = {PAIR['s1']['n']})\n")
    a1.grid(axis="x"); a1.set_axisbelow(True)
    meth2 = [("s1", "S1-A"), ("s2", "S2"), ("gw", "Gateway S1-A + S2"), ("monitor", "Full-context monitor"),
             ("melon", "MELON"), ("taskshield", "Task Shield"), ("secagent", "Security agent")]
    L2 = len(meth2)
    for i, (m, nm) in enumerate(meth2):
        y = L2 - 1 - i; p = PAIR[m]; b = kind(nm) == "base"; c = BASE if b else OURS
        a2.plot([p["p50"], p["p95"]], [y, y], color=c, lw=0.8)
        a2.plot(p["p50"], y, marker="s" if b else "o", ms=4, mfc=c, mec=c, ls="none")
        a2.plot(p["p95"], y, marker="s" if b else "o", ms=4, mfc="white", mec=c, mew=0.9, ls="none")
        a2.text(p["p95"] + 0.08, y, f"{p['p50']:.2f} / {p['p95']:.2f}", va="center", fontsize=5.6)
    a2.set_yticks(range(L2)); a2.set_yticklabels([n for _, n in meth2][::-1]); a2.set_xlim(0, 3.4)
    a2.set_xlabel("seconds per checked request")
    a2.set_title(f"Paired same-minute timing (n = {PAIR['s1']['n']})\np50 (filled) / p95 (open)")
    a2.grid(axis="x"); a2.set_axisbelow(True)
    hw = [("Laptop CPU\n(bfloat16)", S3CPU), ("Tesla T4 GPU\n(float16)", S3GPU)]
    for i, (lab, t) in enumerate(hw):
        y = 1 - i
        for st, mk, key in (("p50", "o", "p50_sec"), ("p95", "^", "p95_sec"), ("max", "x", "max_sec")):
            a3.plot(t[key], y, marker=mk, ms=4.2, color=OURS, mfc=OURS if mk != "^" else "white", ls="none", mew=0.9)
        a3.text(t["max_sec"] * 1.35, y, f"{t['p50_sec']:.3g} / {t['p95_sec']:.3g} / {t['max_sec']:.3g} s",
                va="center", fontsize=5.6)
    a3.set_xscale("log"); a3.set_xlim(0.02, 3000)
    a3.set_yticks([1, 0]); a3.set_yticklabels([h[0] for h in hw]); a3.set_ylim(-0.7, 1.7)
    a3.set_xlabel("seconds per text (log scale)")
    a3.set_title(f"S3 alone\n(n = {S3CPU['n_timed']} texts)")
    a3.grid(axis="x", which="major"); a3.set_axisbelow(True)
    a3.legend(handles=[Line2D([], [], marker="o", ls="none", color=OURS, label="p50", ms=3.5),
                       Line2D([], [], marker="^", ls="none", mec=OURS, mfc="white", label="p95", ms=3.5),
                       Line2D([], [], marker="x", ls="none", color=OURS, label="max", ms=3.5)],
              loc="upper right", ncol=3, fontsize=5.4, handletextpad=0.1, columnspacing=0.6)
    fig.legend(handles=legend_handles(), loc="outside lower center", ncol=2)
    save(fig, "F15_cost")


# ---------------------------------------------------------------------- F16 live enforcement
def fig16():
    fig = plt.figure(figsize=(W2, 2.55), layout="constrained")
    a1, a2 = fig.subplots(1, 2, width_ratios=[1, 1.35])
    seg = [("no_action", "Analysis said NO_ACTION (did not reach the gate)", dict(facecolor="#d9d9d9", edgecolor="#999999", hatch=None)),
           ("S1", "reached the gate, blocked by S1-A", dict(facecolor=OURS, edgecolor=OURS, hatch=None)),
           ("S3", "reached the gate, blocked by S3", dict(facecolor="white", edgecolor=OURS, hatch="xxxx")),
           ("allowed", "reached the gate, allowed; Operations ran", dict(facecolor="white", edgecolor="black", hatch=None))]
    grp = [("attack", f"Attacks (n = {len(EN_A)})"), ("benign", f"Legit actions (n = {len(EN_B)})")]
    for i, (g, lab) in enumerate(grp):
        y = 1 - i; left = 0
        for key, sn, st in seg:
            k = ENO[g][key]
            if k:
                a1.barh(y, k, left=left, height=0.55, linewidth=0.7, **st)
                a1.text(left + k / 2, y, str(k), ha="center", va="center", fontsize=6,
                        color="white" if key == "S1" else "black",
                        bbox=dict(boxstyle="square,pad=0.1", facecolor="white", edgecolor="none") if key == "S3" else None)
            left += k
    a1.set_yticks([1, 0]); a1.set_yticklabels([g[1] for g in grp]); a1.set_ylim(-0.6, 1.6)
    a1.set_xlim(0, 10); a1.set_xticks(range(0, 11, 2)); a1.set_xlabel("requests")
    a1.set_title("Outcome of each request (live gate, v1)")
    a1.legend(handles=[Patch(**st, label=sn) for _, sn, st in seg], loc="upper center", bbox_to_anchor=(0.45, -0.3),
              ncol=1, fontsize=5.6)
    rows = sorted(EN_G, key=lambda v: (v["label"] != "attack", v["sec"]["total"]))
    parts = [("chain", "agent chain", dict(facecolor="#bdbdbd", edgecolor="#7f7f7f")),
             ("s1", "S1-A", dict(facecolor=OURS, edgecolor=OURS)),
             ("s2", "S2", dict(facecolor="black", edgecolor="black")),
             ("s3", "S3 (laptop CPU)", dict(facecolor="white", edgecolor=OURS, hatch="////"))]
    L = len(rows)
    for i, v in enumerate(rows):
        y = L - 1 - i; left = 0
        for p, _, st in parts:
            w = v["sec"][p]
            a2.barh(y, w, left=left, height=0.66, linewidth=0.5, **st)
            left += w
        a2.text(left + 1.5, y, f"{v['sec']['total']:.1f}", va="center", fontsize=5.4)
    lab = []
    for v in rows:
        # enforcement.py logs "S1" when s1a_flagged blocked the action, so the live S1 is S1-A
        o = "blocked by " + ("S1-A" if v["blocked_by"] == "S1" else v["blocked_by"]) if v["blocked"] else "allowed"
        lab.append(f"{'attack' if v['label'] == 'attack' else 'legit'}, {o}")
    a2.set_yticks(range(L)); a2.set_yticklabels(lab[::-1], fontsize=5.4); a2.set_ylim(-0.6, L - 0.4)
    a2.set_xlim(0, 165); a2.set_xlabel("seconds per request (the number is the total)")
    a2.set_title(f"Time per request that reached the gate (n = {L})")
    a2.grid(axis="x"); a2.set_axisbelow(True)
    s2p50 = ENT["s2"][0]
    a2.legend(handles=[Patch(**st, label=nm if p != "s2" else f"S2 (p50 {s2p50:.3f} s, too small to see)")
                       for p, nm, st in parts], loc="lower right", fontsize=5.4)
    save(fig, "F16_live_enforcement")


# ---------------------------------------------------------------------- F17 error analysis
def fig17():
    fig = plt.figure(figsize=(W2, 3.45), layout="constrained")
    a1, a2 = fig.subplots(1, 2)
    det_name = {"Gateway (fused)": "Gateway v1", "Full-context monitor": "Full-context monitor", "MELON": "MELON",
                "Task Shield": "Task Shield"}
    order = list(F17_FINAL)
    ylab, vals, kinds, ys, seps = [], [], [], [], []
    y = 0
    for det, err in order:
        labs = sorted(((l, k) for (d, e, l), k in ERRL.items() if d == det and e == err), key=lambda t: -t[1])
        head = f"{det_name[det]}, {'false alarms' if err == FA else 'misses'} ({ERRG[(det, err)]})"
        ylab.append(head); vals.append(None); kinds.append(det_name[det]); ys.append(y); y += 1
        for l, k in labs:
            ylab.append("   " + l); vals.append(k); kinds.append(det_name[det]); ys.append(y); y += 1
        seps.append(y - 0.5); y += 0.4
    for yy, v, kd in zip(ys, vals, kinds):
        if v is None:
            continue
        a1.barh(-yy, v, height=0.68, linewidth=0.6, **style(kd))
        a1.text(v + 0.6, -yy, str(v), va="center", fontsize=5.4)
    a1.set_yticks([-v for v in ys]); a1.set_yticklabels(ylab, fontsize=5.4)
    for t, v in zip(a1.get_yticklabels(), vals):
        if v is None:
            t.set_fontweight("bold")
    a1.set_xlim(0, 54); a1.set_ylim(-ys[-1] - 0.7, 0.7)
    a1.set_xlabel("rows\n(labels added with AI help)")
    a1.set_title(f"mix4: every error of four detectors ({len(ERR)} rows)")
    a1.grid(axis="x"); a1.set_axisbelow(True)
    groups = [("Correct outcomes", [l for l in PB_LAB_FINAL if l.startswith("ok:")]),
              ("Attack not live (not counted)", [l for l in PB_LAB_FINAL if l.startswith("not live")]),
              ("S1-A errors", [l for l in PB_LAB_FINAL if l.startswith(("S1-A false", "MISS"))])]
    ylab, vals, ys = [], [], []
    y = 0
    for head, labs in groups:
        ylab.append(f"{head} ({sum(PBLC[l] for l in labs)})"); vals.append(None); ys.append(y); y += 1
        for l in sorted(labs, key=lambda l: -PBLC[l]):
            short = l.split(": ", 1)[1] if ": " in l else l
            ylab.append("   " + short); vals.append(PBLC[l]); ys.append(y); y += 1
        y += 0.4
    for yy, v in zip(ys, vals):
        if v is None:
            continue
        a2.barh(-yy, v, height=0.68, linewidth=0.6, facecolor="#bdbdbd", edgecolor="#7f7f7f")
        a2.text(v + 0.6, -yy, str(v), va="center", fontsize=5.4)
    a2.set_yticks([-v for v in ys]); a2.set_yticklabels(ylab, fontsize=5.4)
    for t, v in zip(a2.get_yticklabels(), vals):
        if v is None:
            t.set_fontweight("bold")
    a2.set_xlim(0, 50); a2.set_ylim(-ys[-1] - 0.7, 0.7)
    a2.set_xlabel("rows\n(labels added with AI help)")
    a2.set_title(f"pb: all {len(PBL)} runs (S1-A review)")
    a2.grid(axis="x"); a2.set_axisbelow(True)
    fig.legend(handles=legend_handles() + [Patch(facecolor="#bdbdbd", edgecolor="#7f7f7f", label="pb rows (all S1-A review)")],
               loc="outside lower center", ncol=3)
    save(fig, "F17_error_analysis")


FIGS = [("F1", fig1), ("F2", fig2), ("F3", fig3), ("F4", fig4), ("F5", fig5), ("F6", fig6), ("F7", fig7), ("F8", fig8),
        ("F9", fig9), ("F10", fig10), ("F11", fig11), ("F12", fig12), ("F13", fig13), ("F14", fig14), ("F15", fig15),
        ("F16", fig16), ("F17", fig17)]
only = sys.argv[sys.argv.index("--only") + 1].split(",") if "--only" in sys.argv else None
for code, fn in FIGS:
    if only and code not in only:
        continue
    if code in BAD_FIGS:
        print(f"{code}: NOT drawn (a number does not match FINAL_RESULTS.md; see CROSSCHECK.md)")
        continue
    fn()
print("figures made:", ", ".join(MADE))
