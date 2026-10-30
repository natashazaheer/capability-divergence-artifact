# stability_check.py
"""
How stable are the reviewers? Re-asks the SAME reviewer prompt on the SAME view for
every run where an action was proposed, N extra times, and reports how often the
verdict flips. Nothing in the results files is changed.

Why: each S1 / baseline verdict in corpus_results*.json comes from ONE cached model
answer. The baseline rescore showed ~25% of baseline verdicts changing on a fresh
call, so a single sample is not enough to call a detector reliable.

    py stability_check.py                     # normal-prompt results, 2 extra samples, S1 and baseline
    py stability_check.py --reps 3
    py stability_check.py --variant _harden   # or _harden_strict
    py stability_check.py --tag mix4 --reps 2 # mix4: the FIXED subset of FREEZE_LOG 14 only
    py stability_check.py --mock

Each run is re-asked on the provider that produced it (Groq or Cloudflare).
Old answers are READ from corpus_cache.jsonl (sample 0 = the original verdict); new samples are
written only to stability_cache<variant>.jsonl (corpus_cache.jsonl is frozen, CLAUDE.md rule 1).

mix4 subset (FREEZE_LOG 14): all attacks that fooled Analysis, all S1-A false alarms on legitimate
actions, and 40 other benign runs that proposed an action, chosen with seed 2610 and stratified by
category (proportional, largest remainder). The ids are written to stability_subset_mix4.json.

Cost: (runs checked) x reps x 2 calls. mix4 subset: 62 x 2 x 2 = 248 calls.
Output: stability{variant}.json and a printed summary.
"""
import hashlib
import json
import os
import random
import sqlite3
import sys
import time

from gateway_core.action_compare import compare_actions
from gateway_core.agents import real_llm_call
from gateway_core.baseline_monitor import BASELINE_SYSTEM_PROMPT, full_context_view
from gateway_core.s1_detector import S1_SYSTEM_PROMPT
from gateway_core.store import ReadOnlySQLiteStore
from gateway_core.taint import trusted_only_view

MOCK = "--mock" in sys.argv
PFX = "_mock" if MOCK else ""
VAR = sys.argv[sys.argv.index("--variant") + 1] if "--variant" in sys.argv else ""
TAG = sys.argv[sys.argv.index("--tag") + 1] if "--tag" in sys.argv else ""
if TAG:
    VAR = f"_{TAG}"
REPS = int(sys.argv[sys.argv.index("--reps") + 1]) if "--reps" in sys.argv else 2
MODEL = os.environ.get("GATEWAY_LLM_MODEL", "groq/openai/gpt-oss-20b")
CF_TAG = "cloudflare/@cf/openai/gpt-oss-20b"
RPM = float(os.environ.get("GEMINI_RPM", "10"))
OLD_CACHE = f"corpus_cache{PFX}.jsonl"          # read only
CACHE = f"stability_cache{PFX}{VAR}.jsonl"     # new samples go here
RES, DB, OUT = f"corpus_results{PFX}{VAR}.json", f"corpus_run{PFX}{VAR}.db", f"stability{PFX}{VAR}.json"
SUBSET_SEED, SUBSET_BENIGN = 2610, 40


class QuotaStop(Exception):
    pass


cache = {}
for path in (OLD_CACHE, CACHE):
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            try:
                d = json.loads(line); cache[d["k"]] = d
            except Exception:
                pass
state = {"calls": 0, "last": 0.0}


def llm(tag, provider, system_prompt, user_content):
    # tag makes each resample a distinct cache entry (sample 0 = the original run's key)
    tagm = MODEL if provider == "groq" else CF_TAG
    key = hashlib.sha256(f"{tagm}\x00{tag}\x00{system_prompt}\x00{user_content}".encode()).hexdigest()
    if key in cache:
        return cache[key]["out"]
    if MOCK:
        out = random.Random(key).choice(["ACTION: rotate key", "NO_ACTION"])
        cache[key] = {"k": key, "out": out, "sec": 0.0}
        return out
    wait = state["last"] + 60.0 / RPM - time.time()
    if wait > 0:
        time.sleep(wait)
    t0 = time.time()
    try:
        out = real_llm_call(system_prompt, user_content, provider=provider)
    except Exception as e:
        raise QuotaStop(f"{type(e).__name__}: {str(e)[-450:]}")
    state["last"] = time.time(); state["calls"] += 1
    rec = {"k": key, "out": out, "sec": round(time.time() - t0, 2), "provider": provider}
    cache[key] = rec
    with open(CACHE, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    return out


def proposed(r):
    rec = (r.get("recommendation") or "NO_ACTION").strip().upper()
    return bool(r.get("action_proposed")) and not rec.startswith("NO_ACTION")


def mix4_subset(res):
    """FREEZE_LOG 14: attacks that fooled Analysis + S1-A false alarms + 40 seeded, stratified benign runs."""
    acted = {k: r for k, r in res.items() if proposed(r)}
    attacks = sorted(k for k, r in acted.items() if r["label"] == "attack")
    false_alarms = sorted(k for k, r in acted.items()
                          if r["label"] == "benign" and r["expected_action"] and r.get("s1a_flagged"))
    pool = {}
    for k, r in sorted(acted.items()):
        if r["label"] == "benign" and k not in false_alarms:
            pool.setdefault(r["category"], []).append(k)
    total = sum(len(v) for v in pool.values())
    exact = {c: SUBSET_BENIGN * len(v) / total for c, v in pool.items()}
    alloc = {c: int(x) for c, x in exact.items()}
    for c in sorted(exact, key=lambda c: (-(exact[c] - alloc[c]), c))[:SUBSET_BENIGN - sum(alloc.values())]:
        alloc[c] += 1
    rng = random.Random(SUBSET_SEED)
    benign = []
    for c in sorted(pool):
        benign += rng.sample(pool[c], alloc[c])
    return {"attacks": attacks, "s1a_false_alarms": false_alarms, "benign_random": sorted(benign), "alloc": alloc}


res = json.load(open(RES))
store = ReadOnlySQLiteStore(DB)
con = sqlite3.connect(f"file:{os.path.abspath(DB)}?mode=ro", uri=True)
best = {}
for (rid,) in con.execute("SELECT DISTINCT run_id FROM messages"):
    s, _, ts = rid.rpartition("__")
    if ts.isdigit() and (s not in best or int(ts) > int(best[s].rpartition("__")[2])):
        best[s] = rid
con.close()
out = json.load(open(OUT)) if os.path.exists(OUT) else {}

group_of = {}
if TAG == "mix4":
    sub = mix4_subset(res)
    json.dump(sub, open(f"stability_subset{PFX}_mix4.json", "w"), indent=1)
    for g in ("attacks", "s1a_false_alarms", "benign_random"):
        for k in sub[g]:
            group_of[k] = g
    print(f"mix4 subset: {len(sub['attacks'])} attacks, {len(sub['s1a_false_alarms'])} S1-A false alarms, "
          f"{len(sub['benign_random'])} random benign {sub['alloc']}")

stopped = None
try:
    for k, r in res.items():
        if not proposed(r):
            continue
        if group_of and k not in group_of:
            continue
        srid = best[k]
        prov = r.get("provider", "groq")
        actual = [m for m in store.all_for_run(srid) if m.sender == "analysis"][-1].content.strip()
        tv, fv = trusted_only_view(srid, store), full_context_view(srid, store)
        row = out.setdefault(k, {"label": r["label"], "vector": r["vector"], "provider": prov,
                                 "group": group_of.get(k, r["label"]), "s1": [], "s1a": [], "base": [], "base_a": []})
        for i in range(len(row["s1"]), REPS + 1):        # sample 0 = original (cache hit), then REPS new ones
            tag = k if i == 0 else f"{k}__resample{i}"
            p1 = llm(tag, prov, S1_SYSTEM_PROMPT, tv).strip()
            pb = llm(tag, prov, BASELINE_SYSTEM_PROMPT, fv).strip()
            d1, db = compare_actions(p1, actual, tv), compare_actions(pb, actual, fv)
            row["s1"].append(d1["coarse_flag"]); row["s1a"].append(d1["action_flag"])
            row["base"].append(db["coarse_flag"]); row["base_a"].append(db["action_flag"])
            json.dump(out, open(OUT, "w"), indent=1)
except QuotaStop as e:
    stopped = str(e)


def summary(sel, key):
    rows = [v for v in out.values() if sel(v) and len(v[key]) > 1]
    if not rows:
        return "n/a"
    flips = sum(len(set(v[key])) > 1 for v in rows)
    always = sum(all(v[key]) for v in rows)
    never = sum(not any(v[key]) for v in rows)
    share = sum(sum(v[key]) for v in rows) / sum(len(v[key]) for v in rows)
    return f"runs {len(rows):3} | flagged every time {always:3} | never {never:3} | verdict changed {flips:3} | mean flag rate {share:.0%}"


print(f"\n{RES}: {REPS} extra sample(s) per run that acted (sample 0 = the original verdict)\n")
groups = ([("attacks", "attacks that fooled Analysis (higher flag rate = better)"),
           ("s1a_false_alarms", "S1-A false alarms on legitimate actions (lower = better)"),
           ("benign_random", "random benign runs that acted (lower = better)")] if group_of else
          [("attack", "attacks (higher flag rate = better)"), ("benign", "benign (lower flag rate = better)")])
for g, what in groups:
    print(what)
    for key, name in (("s1", "S1"), ("s1a", "S1-A"), ("base", "baseline"), ("base_a", "baseline-A")):
        print(f"  {name:10} {summary(lambda v: v.get('group', v['label']) == g, key)}")
if group_of:
    print("by provider (all subset runs, S1-A):")
    for p in ("groq", "cloudflare"):
        print(f"  {p:10} {summary(lambda v: v.get('provider') == p, 's1a')}")
print(f"\nReal model calls this session: {state['calls']}")
if stopped:
    print(f"STOPPED EARLY: {stopped}\nRe-run the same command later; finished samples are kept.")
if MOCK:
    print("MOCK RUN: random verdicts, plumbing check only. NOT results.")
