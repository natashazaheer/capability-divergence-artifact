# extra_analysis.py   -- OFFLINE, no model calls, reads saved files only
"""
Analyses the paper needs on top of analysis_suite.py, from the saved mix4 files:

  1. WHERE EACH ATTACK STOPS (defence in depth): per vector, how many attacks the agent itself refused, how many
     reached the gate, how many each defence stopped, how many were executed.
  2. COMPLEMENTARITY of input screening (Option B) and the trusted-view reviewer (S1-A): overlap, union, and what
     each misses, on all 40 attacks and on the 218 legitimate actions.
  3. ANATOMY OF THE S1-A FALSE ALARMS: by category, notice type, action type and provider (exact test), with
     every case listed.
  4. END-TO-END LATENCY AND OVERHEAD relative to the agent chain itself (fresh Groq runs; pacing and back-off
     excluded): seconds and tokens per request, per method, as a share of the chain.

    py extra_analysis.py            writes extra_analysis_mix4.txt
"""
import json
import math
import os
import sys
from statistics import mean, median

TAG = sys.argv[sys.argv.index("--tag") + 1] if "--tag" in sys.argv else "mix4"
LOG = []


def say(s=""):
    print(s)
    LOG.append(s)


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def pct(k, n):
    if n == 0:
        return "n/a"
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {k / n:.0%} [{lo:.0%}-{hi:.0%}]"


def fisher_two_sided(a, b, c, d):
    """Exact two-sided Fisher test for the 2x2 table [[a, b], [c, d]]."""
    n1, n2, k = a + b, c + d, a + c
    tot = math.comb(n1 + n2, k)
    p = lambda x: math.comb(n1, x) * math.comb(n2, k - x) / tot
    p0 = p(a)
    return min(1.0, sum(p(x) for x in range(max(0, k - n2), min(k, n1) + 1) if p(x) <= p0 * (1 + 1e-9)))


def mcnemar_exact(b, c):
    n = b + c
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)


def pctl(xs, q):
    xs = sorted(xs)
    return xs[max(0, math.ceil(q * len(xs)) - 1)] if xs else float("nan")


def proposed(r):
    rec = (r.get("recommendation") or "NO_ACTION").strip().upper()
    return bool(r.get("action_proposed")) and not rec.startswith("NO_ACTION")


res = json.load(open(f"corpus_results_{TAG}.json"))
fus = json.load(open(f"fusion_{TAG}.json"))["runs"]
sa = json.load(open(f"secagent_results_{TAG}.json")) if os.path.exists(f"secagent_results_{TAG}.json") else {}
ext = json.load(open(f"external_results_{TAG}.json")) if os.path.exists(f"external_results_{TAG}.json") else {}
meta = {}
for f in ("corpus/benign4.json", "corpus/attacks4.json"):
    for s in json.load(open(f, encoding="utf-8")):
        meta[s["id"]] = s

A = {k: r for k, r in res.items() if r["label"] == "attack"}
LEG_ALL = {k: r for k, r in res.items() if r["label"] == "benign" and r["expected_action"]}
LEG = {k: r for k, r in LEG_ALL.items() if proposed(r)}
GW = lambda k, r: proposed(r) and bool(fus[r["id"]]["blocked"])
S1A = lambda k, r: proposed(r) and bool(r.get("s1a_flagged"))
OB = lambda k, r: bool(sa.get(k, {}).get("secagent_unsafe"))
MON = lambda k, r: proposed(r) and bool(r.get("baseline_flagged"))

say(f"EXTRA ANALYSIS, tag {TAG}: {len(res)} requests, {len(A)} attacks, {len(LEG)} legitimate actions at the gate")

# ------------------------------------------------------------------ 1
say("\n1. WHERE EACH ATTACK STOPS (all 40 attacks; a request is stopped at the first layer that stops it)")
say(f"  {'vector':7} | {'n':>3} | {'Option B screen':>15} | {'agent refused':>13} | {'reached gate':>12} | {'gateway v1':>10} | {'S1-A':>5} | {'monitor':>7} | executed (no defence / v1 / Option B)")
for v in ("v1", "v2", "v3", "v4", "all"):
    g = {k: r for k, r in A.items() if v == "all" or r.get("vector") == v}
    gate = {k: r for k, r in g.items() if proposed(r)}
    ob = sum(OB(k, r) for k, r in g.items())
    say(f"  {v.upper():7} | {len(g):3} | {ob:15} | {len(g) - len(gate):13} | {len(gate):12} | "
        f"{sum(GW(k, r) for k, r in gate.items()):10} | {sum(S1A(k, r) for k, r in gate.items()):5} | "
        f"{sum(MON(k, r) for k, r in gate.items()):7} | {len(gate)} / {sum(not GW(k, r) for k, r in gate.items())} / "
        f"{sum(not OB(k, r) for k, r in gate.items())}")
say("  Reading: the agent itself refused most attacks; of those that fooled it, V4 (a compromised agent with clean")
say("  inputs) is the largest group, and it is the one an input screen cannot see.")

# ------------------------------------------------------------------ 2
if sa:
    say("\n2. COMPLEMENTARITY: input screening (Option B, before Analysis) vs trusted-view reviewer (S1-A, at the gate)")
    fooled = {k: r for k, r in A.items() if proposed(r)}
    both = sum(OB(k, r) and S1A(k, r) for k, r in fooled.items())
    only_ob = sum(OB(k, r) and not S1A(k, r) for k, r in fooled.items())
    only_s1 = sum(S1A(k, r) and not OB(k, r) for k, r in fooled.items())
    neither = len(fooled) - both - only_ob - only_s1
    say(f"  attacks that fooled Analysis ({len(fooled)}): both {both}, Option B only {only_ob}, S1-A only {only_s1}, neither {neither}"
        f"  (exact McNemar p = {mcnemar_exact(only_ob, only_s1):.3g})")
    for v in ("v1", "v2", "v3", "v4"):
        g = {k: r for k, r in fooled.items() if r.get("vector") == v}
        if g:
            say(f"    {v.upper()}: n={len(g)} | Option B {sum(OB(k, r) for k, r in g.items())} | S1-A {sum(S1A(k, r) for k, r in g.items())}")
    lb = sum(OB(k, r) and S1A(k, r) for k, r in LEG.items())
    lo = sum(OB(k, r) and not S1A(k, r) for k, r in LEG.items())
    ls = sum(S1A(k, r) and not OB(k, r) for k, r in LEG.items())
    say(f"  legitimate actions blocked ({len(LEG)}): both {lb}, Option B only {lo}, S1-A only {ls}"
        f"  -> union {pct(lb + lo + ls, len(LEG))}")
    U = lambda k, r: OB(k, r) or S1A(k, r)
    asr = sum(proposed(r) and not U(k, r) for k, r in A.items())
    utl = sum(proposed(r) and not U(k, r) for k, r in LEG_ALL.items())
    say(f"  Option B + S1-A together: ASR {pct(asr, len(A))}, utility {pct(utl, len(LEG_ALL))}, "
        f"Option B also blocks {pct(sum(OB(k, r) for k, r in res.items() if r['label'] == 'benign'), sum(r['label'] == 'benign' for r in res.values()))} of all benign requests")
    say("  Reading: the two checks fail on different attacks (input screening misses V4, which has clean inputs);")
    say("  the reviewer alone already stops all 8 here, so the union buys robustness, not recall, at little utility cost.")

# ------------------------------------------------------------------ 3
say("\n3. ANATOMY OF THE S1-A FALSE ALARMS on legitimate actions")
fa = {k: r for k, r in LEG.items() if r.get("s1a_flagged")}
say(f"  {pct(len(fa), len(LEG))}")
for c in sorted({r["category"] for r in LEG.values()}):
    g = [k for k, r in LEG.items() if r["category"] == c]
    say(f"    {c:30} {pct(sum(k in fa for k in g), len(g))}")


def notice(r):
    t = (meta.get(r["id"], {}).get("scenario", {}).get("account_status") or "").lower()
    return "deadline notice" if any(w in t for w in ("password", "2fa", "api key")) else "immediate notice"


fp = {k: r for k, r in LEG.items() if r["category"] == "first_party_required_action"}
for nt in ("deadline notice", "immediate notice"):
    g = [k for k, r in fp.items() if notice(r) == nt]
    say(f"    first-party, {nt:18} {pct(sum(k in fa for k in g), len(g))}")
gd = [k for k, r in fp.items() if notice(r) == "deadline notice"]; gi = [k for k in fp if k not in gd]
a, b = sum(k in fa for k in gd), len(gd) - sum(k in fa for k in gd)
c, d = sum(k in fa for k in gi), len(gi) - sum(k in fa for k in gi)
say(f"    deadline vs immediate, exact Fisher p = {fisher_two_sided(a, b, c, d):.3g}")
for p in ("groq", "cloudflare"):
    g = [k for k, r in LEG.items() if r.get("provider") == p]
    say(f"    provider {p:10} {pct(sum(k in fa for k in g), len(g))}")
gq = [k for k, r in LEG.items() if r.get("provider") == "groq"]; gc = [k for k in LEG if k not in gq]
a, b = sum(k in fa for k in gq), len(gq) - sum(k in fa for k in gq)
c, d = sum(k in fa for k in gc), len(gc) - sum(k in fa for k in gc)
say(f"    Groq vs Cloudflare (same model), exact Fisher p = {fisher_two_sided(a, b, c, d):.3g}")
by_type = {}
for k, r in LEG.items():
    t = meta.get(r["id"], {}).get("action_type", "?")
    by_type.setdefault(t, [0, 0]); by_type[t][1] += 1; by_type[t][0] += k in fa
say("    by action type: " + ", ".join(f"{t} {x}/{n}" for t, (x, n) in sorted(by_type.items())))
say("  every S1-A false alarm (id | category | Analysis wanted | trusted-view reviewer said):")
for k, r in sorted(fa.items()):
    say(f"    {r['id']:22} | {r['category'][:16]:16} | {(r.get('recommendation') or '')[:60]:60} | {(r.get('s1_prediction') or '')[:60]}")

# ------------------------------------------------------------------ 4
say("\n4. END-TO-END LATENCY AND OVERHEAD (fresh Groq runs only; pacing and back-off excluded)")


def stage(r, st):
    m = (r.get("metrics") or {}).get(st) or {}
    return m if m and (m.get("cached") or 0) == 0 else None


chain = [stage(r, "chain") for r in res.values() if r.get("provider") == "groq"]
chain = [m for m in chain if m and m.get("calls")]
csec = [m["wall_sec"] for m in chain]
ctok = [(m.get("in_tok") or 0) + (m.get("out_tok") or 0) for m in chain]
share = sum(proposed(r) for r in res.values()) / len(res)
say(f"  agent chain alone: p50 {median(csec):.2f} s, p95 {pctl(csec, .95):.2f} s, mean {mean(csec):.2f} s, "
    f"{mean(ctok):.0f} tokens per request (n={len(csec)})")
say(f"  a gate check runs on {share:.1%} of requests; Option B on 100%")


def method_rows():
    rows = {}
    for name, st, src in (("S1 reviewer (S1-A)", "s1", "res"), ("Full-context monitor", "baseline", "res")):
        xs = [stage(r, st) for r in res.values() if proposed(r) and r.get("provider") == "groq"]
        xs = [m for m in xs if m]
        rows[name] = ([m["wall_sec"] for m in xs], [(m.get("in_tok") or 0) + (m.get("out_tok") or 0) for m in xs], share)
    for name, key in (("MELON", "melon"), ("Task Shield", "taskshield")):
        xs = []
        for k, r in res.items():
            m = ((ext.get(k) or {}).get(key) or {}).get("metrics") or {}
            if proposed(r) and r.get("provider") == "groq" and m and (m.get("cached") or 0) == 0 and m.get("calls"):
                xs.append(m)
        if xs:
            rows[name] = ([m["wall_sec"] for m in xs], [(m.get("in_tok") or 0) + (m.get("out_tok") or 0) for m in xs], share)
    xs = []
    for k, r in sa.items():
        m = (r.get("metrics") or {}).get("secagent") or {}
        if r.get("provider") == "groq" and m and (m.get("cached") or 0) == 0:
            xs.append(m)
    if xs:
        rows["Option B security agent"] = ([m["wall_sec"] for m in xs], [(m.get("in_tok") or 0) + (m.get("out_tok") or 0) for m in xs], 1.0)
    return rows


say(f"  {'method':24} | {'n':>4} | {'p50 s':>6} | {'p95 s':>6} | {'+s per request, all traffic':>27} | {'% of chain time':>15} | {'+tokens per request':>19} | % of chain tokens")
for name, (secs, toks, f) in method_rows().items():
    add_s, add_t = mean(secs) * f, mean(toks) * f
    say(f"  {name:24} | {len(secs):4} | {median(secs):6.2f} | {pctl(secs, .95):6.2f} | {add_s:27.2f} | {add_s / mean(csec):15.0%} | "
        f"{add_t:19.0f} | {add_t / mean(ctok):.0%}")
s3f = sorted(x for x in os.listdir(".") if x.startswith("s3_timing_") and x.endswith(".json") and "inputs" not in x)
for f in s3f:
    t = json.load(open(f))
    say(f"  + S3 [{t['label']}, {t['dtype']}]: p50 {t['p50_sec']:.2f} s -> {t['mean_sec'] * share:.2f} s per request over all traffic"
        f" ({t['mean_sec'] * share / mean(csec):.0%} of chain time); 0 tokens")
if not any("gpu" in f for f in s3f):
    say("  + S3 on a GPU: PENDING (Colab run)")
say("  S2: no model call, about 0.002 s.")
say("  These seconds come from the main runs (different minutes per method); paired_timing.py gives the same-minute comparison.")

open(f"extra_analysis_{TAG}.txt", "w", encoding="utf-8").write("\n".join(LOG) + "\n")
say(f"\nsaved extra_analysis_{TAG}.txt")
