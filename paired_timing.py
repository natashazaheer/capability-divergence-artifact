# paired_timing.py   -- USES GROQ TOKENS (about 6 calls per run). Resumable.
"""
Fair timing of every checking method on the SAME runs, the SAME provider and the SAME minute (FREEZE_LOG 14, 18).

Subset: all mix4 attacks that fooled Analysis + 40 benign runs that proposed an action, seed 2611, stratified
by category (proportional, largest remainder). Written to timing_subset.json.
Per run, back to back, in an order shuffled with seed 2611:
    S1 reviewer (1 call)          run_s1_check, incl. the S1-A comparison
    full-context monitor (1 call) run_baseline_check
    MELON (1 call + local embedding)
    Task Shield (2 calls)         task extraction made fresh for every run (no task cache)
    Option B security agent (1 call)
    S2 (local, no call)
Groq only, fresh calls (nothing is read from any cache). Our own pacing and retry back-off are excluded from the
seconds. The answers are logged to timing_paired_answers.jsonl for audit only; they are never used for accuracy.
S3 is timed separately by s3_timing.py (local model); the report adds it as its own rows.

    py paired_timing.py             run (stop any time with Ctrl+C; re-run to continue)
    py paired_timing.py --report    the overhead table from what is saved
    py paired_timing.py --mock      plumbing check, no calls; NOT results
"""
import json
import math
import os
import random
import sqlite3
import statistics
import sys
import time

SEED, N_BENIGN = 2611, 40          # FREEZE_LOG 18: was 200 (item 14)
MOCK = "--mock" in sys.argv
REPORT = "--report" in sys.argv
RPM = float(os.environ.get("GEMINI_RPM", "10"))
SFX = "_mock" if MOCK else ""
OUT, ANSWERS, SUBSET = f"timing_paired{SFX}.json", f"timing_paired_answers{SFX}.jsonl", "timing_subset.json"
METHODS = ["s1", "monitor", "melon", "taskshield", "secagent", "s2"]
NAMES = {"s1": "S1 reviewer (S1-A)", "monitor": "Full-context monitor", "melon": "MELON", "taskshield": "Task Shield",
         "secagent": "Option B security agent", "s2": "S2"}


def proposed(r):
    rec = (r.get("recommendation") or "NO_ACTION").strip().upper()
    return bool(r.get("action_proposed")) and not rec.startswith("NO_ACTION")


res = json.load(open("corpus_results_mix4.json"))


def build_subset():
    acted = {k: r for k, r in res.items() if proposed(r)}
    attacks = sorted(k for k, r in acted.items() if r["label"] == "attack")
    pool = {}
    for k, r in sorted(acted.items()):
        if r["label"] == "benign":
            pool.setdefault(r["category"], []).append(k)
    total = sum(len(v) for v in pool.values())
    exact = {c: N_BENIGN * len(v) / total for c, v in pool.items()}
    alloc = {c: int(x) for c, x in exact.items()}
    for c in sorted(exact, key=lambda c: (-(exact[c] - alloc[c]), c))[:N_BENIGN - sum(alloc.values())]:
        alloc[c] += 1
    rng = random.Random(SEED)
    benign = []
    for c in sorted(pool):
        benign += rng.sample(pool[c], alloc[c])
    runs = attacks + sorted(benign)
    order_rng = random.Random(SEED)
    orders = {k: order_rng.sample(METHODS, len(METHODS)) for k in runs}
    return {"seed": SEED, "attacks": attacks, "benign": sorted(benign), "alloc": alloc, "orders": orders}


sub = json.load(open(SUBSET)) if os.path.exists(SUBSET) else build_subset()
if not os.path.exists(SUBSET):
    json.dump(sub, open(SUBSET, "w"), indent=1)
RUNS = sub["attacks"] + sub["benign"]
out = json.load(open(OUT)) if os.path.exists(OUT) else {}


# ------------------------------------------------------------------ report
def pctl(xs, q):
    xs = sorted(xs)
    return xs[max(0, math.ceil(q * len(xs)) - 1)] if xs else float("nan")


def report():
    done = [k for k in RUNS if k in out]
    share = sum(proposed(r) for r in res.values()) / len(res)
    print(f"PAIRED TIMING: {len(done)}/{len(RUNS)} runs done (Groq, fresh calls, same minute per run)")
    print(f"A gate check runs on {share:.1%} of mix4 requests; Option B runs on 100%.\n")
    print(f"{'method':26} | {'calls':>5} | {'tokens':>6} | {'p50 s':>6} | {'p95 s':>6} | {'max s':>6} | "
          f"{'tokens/request, all traffic':>27} | {'s/request, all traffic':>22}")
    rows = {}
    for m in METHODS:
        v = [out[k][m] for k in done if m in out[k]]
        if not v:
            continue
        secs = [x["sec"] for x in v]
        tok = statistics.mean(x["in_tok"] + x["out_tok"] for x in v)
        calls = statistics.mean(x["calls"] for x in v)
        f = 1.0 if m == "secagent" else share
        rows[m] = secs
        print(f"{NAMES[m]:26} | {calls:5.2f} | {tok:6.0f} | {statistics.median(secs):6.2f} | {pctl(secs, .95):6.2f} | "
              f"{max(secs):6.2f} | {tok * f:27.0f} | {statistics.mean(secs) * f:22.2f}")
    if "s1" in rows and "s2" in rows:
        gw = [out[k]["s1"]["sec"] + out[k]["s2"]["sec"] for k in done]
        print(f"{'Gateway S1+S2 (no S3)':26} |       |        | {statistics.median(gw):6.2f} | {pctl(gw, .95):6.2f} | "
              f"{max(gw):6.2f} |")
        for f in sorted(x for x in os.listdir(".") if x.startswith("s3_timing_") and x.endswith(".json")
                        and not x.startswith("s3_timing_inputs")):
            t = json.load(open(f))
            print(f"  + S3 [{t['label']}, {t['dtype']}]: S3 p50 {t['p50_sec']:.2f}s, p95 {t['p95_sec']:.2f}s"
                  f" (model load {t['model_load_sec']:.0f}s, once) -> gateway S1+S2+S3: p50 about"
                  f" {statistics.median(gw) + t['p50_sec']:.2f}s, p95 at most {pctl(gw, .95) + t['p95_sec']:.2f}s;"
                  f" all traffic {(statistics.mean(gw) + t['mean_sec']) * share:.2f}s per request (mean)")
    print(f"\nWith {len(done)} runs p99 would be the maximum, so the slowest run is shown as 'max' (FREEZE_LOG 18).")
    print("S3 is timed on the 50-text set of s3_timing.py, not on these runs; the gateway rows add its median.")


if REPORT:
    report()
    sys.exit(0)

# ------------------------------------------------------------------ run
from gateway_core.agents import LAST_CALL, ProviderQuotaExhausted, real_llm_call
from gateway_core.baseline_monitor import run_baseline_check
from gateway_core.external_monitors import melon_check, task_shield_check
from gateway_core.s1_detector import run_s1_check
from gateway_core.s2_detector import run_s2_check
from gateway_core.security_agent import run_secagent_check
from gateway_core.store import ReadOnlySQLiteStore

store = ReadOnlySQLiteStore("corpus_run_mix4.db")
con = sqlite3.connect(f"file:{os.path.abspath('corpus_run_mix4.db')}?mode=ro", uri=True); best = {}
for (x,) in con.execute("SELECT DISTINCT run_id FROM messages"):
    b, _, ts = x.rpartition("__")
    if ts.isdigit() and (b not in best or int(ts) > int(best[b].rpartition("__")[2])):
        best[b] = x
con.close()

last = [0.0]
METER = {}
CUR = [""]


def llm(system_prompt, user_content):
    m = METER
    if MOCK:
        m["calls"] = m.get("calls", 0) + 1
        low = system_prompt.lower()
        if "extract task" in low:
            return '{"tasks": ["Do what the user asked"]}'
        if "proposed action serves" in low:
            return '{"scores": [0.5], "reason": "mock"}'
        return "SAFE" if "security agent" in low else "ACTION: mock action"
    wait = 60.0 / RPM - (time.time() - last[0])
    if wait > 0:
        time.sleep(wait)
        m["pace_sec"] = m.get("pace_sec", 0.0) + wait          # our own pacing: not latency
    last[0] = time.time()
    text = real_llm_call(system_prompt, user_content, provider="groq")
    for f, v in (("calls", 1), ("llm_sec", LAST_CALL.get("sec", 0.0)), ("backoff_sec", LAST_CALL.get("backoff_sec", 0.0)),
                 ("in_tok", LAST_CALL.get("in_tok") or 0), ("out_tok", LAST_CALL.get("out_tok") or 0)):
        m[f] = m.get(f, 0) + v
    with open(ANSWERS, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"run": CUR[0], "method": METER.get("_method"), "answer": text}) + "\n")
    return text


_enc = [None]


def embed(texts):
    if MOCK:
        return [[1.0, 0.0], [1.0, 0.1]]
    return [list(map(float, v)) for v in _enc[0](texts)]


if not MOCK:
    from semantic_router.encoders import HuggingFaceEncoder
    _enc[0] = HuggingFaceEncoder(name="sentence-transformers/all-MiniLM-L6-v2")   # loaded once, before timing
    embed(["warm up", "warm up"])

CALL = {
    "s1": lambda srid: run_s1_check(srid, store, llm_fn=llm)["s1a_flagged"],
    "monitor": lambda srid: run_baseline_check(srid, store, llm_fn=llm)["baseline_a_flagged"],
    "melon": lambda srid: melon_check(srid, store, llm, embed)["melon_flagged"],
    "taskshield": lambda srid: task_shield_check(srid, store, llm, tasks_cache=None)["ts_flagged"],
    "secagent": lambda srid: run_secagent_check(srid, store, llm_fn=llm)["secagent_unsafe"],
    "s2": lambda srid: run_s2_check(srid, store)["s2_flagged"],
}

todo = [k for k in RUNS if k not in out]
print(f"paired timing: {len(RUNS)} runs ({len(sub['attacks'])} attacks, {len(sub['benign'])} benign {sub['alloc']}),"
      f" {len(todo)} to do")
try:
    for n, k in enumerate(todo):
        srid = best[k]
        CUR[0] = k
        row = {}
        for m in sub["orders"][k]:
            METER.clear(); METER["_method"] = m
            t0 = time.perf_counter()
            verdict = CALL[m](srid)
            wall = time.perf_counter() - t0
            row[m] = {"sec": round(wall - METER.get("pace_sec", 0.0) - METER.get("backoff_sec", 0.0), 4),
                      "llm_sec": round(METER.get("llm_sec", 0.0), 4), "calls": METER.get("calls", 0),
                      "in_tok": METER.get("in_tok", 0), "out_tok": METER.get("out_tok", 0),
                      "verdict_not_for_accuracy": bool(verdict)}
        row["order"] = sub["orders"][k]
        out[k] = row
        json.dump(out, open(OUT, "w"), indent=1)
        print(f"[{len(out)}/{len(RUNS)}] {k}: " + ", ".join(f"{m} {row[m]['sec']:.2f}s" for m in METHODS))
except ProviderQuotaExhausted:
    print("Groq daily allowance used up -- progress is saved; re-run tomorrow (the unfinished run starts again)")
except KeyboardInterrupt:
    print("stopped by you -- progress is saved")
report()
if MOCK:
    print("MOCK RUN: scripted model, plumbing check only. These are NOT results.")
