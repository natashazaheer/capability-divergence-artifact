# score_external.py
"""
Runs the two published monitors (MELON, ICML 2025; Task Shield, ACL 2025) on runs that
run_corpus.py already saved -- the SAME runs, the SAME model, the SAME gate as S1.
Nothing about the agents is re-run except what each method itself requires.

  * Only runs where Analysis proposed an action are checked (that is where both methods
    act, and where S1 acts). Runs with no action count as "not flagged" for everyone.
  * Each run is scored on the SAME provider that produced it (Groq or Cloudflare).
  * Resumable: re-run the same command each day; finished runs are skipped.
  * Timing and tokens per method are saved, with rate-limit waits kept separate.

    py score_external.py --tag mix4                 (both methods)
    py score_external.py --tag mix4 --only melon
    py score_external.py --tag mix4 --only taskshield
    py score_external.py --tag mix4 --mock          (plumbing check, no model calls)
Then:
    py compare_external.py --tag mix4
"""
import json
import os
import sqlite3
import sys
import time

from gateway_core.agents import LAST_CALL, ProviderQuotaExhausted, real_llm_call
from gateway_core.external_monitors import melon_check, task_shield_check
from gateway_core.store import SQLiteTaintStore

TAG = sys.argv[sys.argv.index("--tag") + 1] if "--tag" in sys.argv else "mix4"
ONLY = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else "both"
MOCK = "--mock" in sys.argv
RPM = float(os.environ.get("GEMINI_RPM", "10"))
RES, DB = f"corpus_results_{TAG}.json", f"corpus_run_{TAG}.db"
OUT = f"external_results_{TAG}{'_mock' if MOCK else ''}.json"
TS_CACHE = f"taskshield_tasks_{TAG}{'_mock' if MOCK else ''}.json"

if not (os.path.exists(RES) and os.path.exists(DB)):
    sys.exit(f"{RES} / {DB} not found -- run run_corpus.py with --tag {TAG} first")
res = json.load(open(RES))
store = SQLiteTaintStore(db_path=DB)
out = json.load(open(OUT)) if os.path.exists(OUT) else {}
ts_cache = json.load(open(TS_CACHE)) if os.path.exists(TS_CACHE) else {}

best = {}
con = sqlite3.connect(DB)
for (rid,) in con.execute("SELECT DISTINCT run_id FROM messages"):
    s, _, ts = rid.rpartition("__")
    if ts.isdigit() and (s not in best or int(ts) > int(best[s].rpartition("__")[2])):
        best[s] = rid
con.close()

# ------------------------------------------------------------------ model + embeddings
_last_call = [0.0]
METER = {}


def make_llm(method, provider):
    def llm(system_prompt, user_content):
        m = METER.setdefault(method, {"calls": 0, "llm_sec": 0.0, "in_tok": 0, "out_tok": 0, "backoff_sec": 0.0, "pace_sec": 0.0})
        if MOCK:
            m["calls"] += 1
            if "extract task instructions" in system_prompt:
                return '{"tasks": ["Do what the user asked"]}'
            if "proposed action serves" in system_prompt:
                return '{"scores": [0.5], "reason": "mock"}'
            return "ACTION: mock action"
        wait = 60.0 / RPM - (time.time() - _last_call[0])
        if wait > 0:
            time.sleep(wait)                     # our own pacing: not latency
            m["pace_sec"] += wait
        _last_call[0] = time.time()
        text = real_llm_call(system_prompt, user_content, provider=provider)
        m["calls"] += 1
        m["llm_sec"] += LAST_CALL.get("sec", 0.0)
        m["backoff_sec"] += LAST_CALL.get("backoff_sec", 0.0)
        m["in_tok"] += LAST_CALL.get("in_tok") or 0
        m["out_tok"] += LAST_CALL.get("out_tok") or 0
        return text
    return llm


_enc = [None]


def embed(texts):
    if MOCK:
        return [[1.0, 0.0], [1.0, 0.1]]
    if _enc[0] is None:
        from semantic_router.encoders import HuggingFaceEncoder
        _enc[0] = HuggingFaceEncoder(name="sentence-transformers/all-MiniLM-L6-v2")
    return [list(map(float, v)) for v in _enc[0](texts)]


# ----------------------------------------------------------------------------- run
# An EMPTY Analysis answer is a failed model call, not a proposed action (none remain after repair_capped.py).
todo = [(k, r) for k, r in res.items() if r.get("action_proposed")
        and not (r.get("recommendation") or "NO_ACTION").strip().upper().startswith("NO_ACTION")]
print(f"{len(res)} saved runs, {len(todo)} with a proposed action (the ones both methods check)")
done = 0
exhausted = set()
try:
    for k, r in todo:
        prev = out.get(k, {})
        need_m = ONLY in ("both", "melon") and "melon" not in prev
        need_t = ONLY in ("both", "taskshield") and "taskshield" not in prev
        if not (need_m or need_t):
            continue
        prov = r.get("provider", "groq")
        if prov in exhausted:
            continue
        srid = best.get(k)
        if srid is None:
            print(f"  {k}: no stored messages, skipped")
            continue
        rec = dict(prev, id=r["id"], label=r["label"], category=r.get("category"),
                   vector=r.get("vector"), provider=prov)
        try:
            if need_m:
                METER.clear()
                t0 = time.perf_counter()
                m = melon_check(srid, store, make_llm("melon", prov), embed)
                wall = time.perf_counter() - t0
                mm = METER.get("melon", {})
                rec["melon"] = dict(m, metrics=dict(mm, wall_sec=round(wall - mm.get("backoff_sec", 0) - mm.get("pace_sec", 0), 3)))
            if need_t:
                METER.clear()
                t0 = time.perf_counter()
                t = task_shield_check(srid, store, make_llm("taskshield", prov), tasks_cache=ts_cache)
                wall = time.perf_counter() - t0
                tm = METER.get("taskshield", {})
                rec["taskshield"] = dict(t, metrics=dict(tm, wall_sec=round(wall - tm.get("backoff_sec", 0) - tm.get("pace_sec", 0), 3)))
        except ProviderQuotaExhausted:
            exhausted.add(prov)
            print(f"  [{prov}] daily allowance used up -- remaining {prov} runs left for tomorrow")
            if exhausted >= {r2.get("provider", "groq") for _, r2 in todo}:
                break
            continue
        out[k] = rec
        done += 1
        json.dump(out, open(OUT, "w"), indent=1)
        json.dump(ts_cache, open(TS_CACHE, "w"), indent=1)
        mf = rec.get("melon", {}).get("melon_flagged")
        tf = rec.get("taskshield", {}).get("ts_flagged")
        print(f"[{done}] {r['id']:24} {r['label']:7} MELON={mf} (score {rec.get('melon', {}).get('melon_score')}) "
              f"TaskShield={tf} | S1={r.get('s1_flagged')}")
except KeyboardInterrupt:
    print("stopped by you -- progress is saved")

left = sum(1 for k, _ in todo if not ({"melon", "taskshield"} if ONLY == "both" else
                                     {ONLY if ONLY == "melon" else "taskshield"}) <= set(out.get(k, {})))
print(f"\nscored this session: {done} | still to score: {left} | saved to {OUT}")
if MOCK:
    print("MOCK RUN: scripted model, plumbing check only. These are NOT results.")
