# run_corpus.py
"""
Runs the benign + attack corpus through the pipeline in OBSERVE mode and
scores S1, S2 and the full-context baseline on every run (the proposal's
methodology: attacks run to completion so detection and escalation can be
measured on the same run).

Free-tier safe: throttled, daily budget, every answer cached on disk, finished
runs skipped on re-run, results saved after every run.

Detectors recorded per run: S1 (coarse), S1-A (action level), S2, and the
full-context baseline (coarse and action level), the baseline scored on the
GATE-TIME view (nothing to or from Operations).

    py run_corpus.py --mock            # no network, plumbing check only
    py run_corpus.py                   # real model (default groq/openai/gpt-oss-20b), dev+test
    py run_corpus.py --split dev       # only the dev scenarios (use while fixing things)
    py run_corpus.py --split test      # the held-out set: run ONCE, at the end
    py run_corpus.py --tag pb ...      # a new tag writes its OWN cache, corpus_cache_<tag>.jsonl
    py run_corpus.py ... --provider row          # each scenario's own "provider" field (replication run)
    py run_corpus.py --tag mix4 --secagent-only  # Option B security agent on the saved runs of a tag
                                                 # (FREEZE_LOG 15); writes secagent_results_<tag>.json

corpus_cache.jsonl is frozen (CLAUDE.md rule 1): runs can still READ old answers from it, but a run
that would have to WRITE a new answer to it stops before making the call.

Knobs: GATEWAY_LLM_MODEL, GEMINI_RPM (default 10), GEMINI_DAILY_BUDGET (default 900)
(the GEMINI_ names are historical; they apply to any provider).
Results: corpus_results.json (or _mock). Real numbers come only from a run
without --mock.
"""
import hashlib
import json
import math
import os
import sys
import time

from gateway_core.agents import LAST_CALL, ProviderQuotaExhausted, real_llm_call, run_agent_chain
from gateway_core.baseline_monitor import run_baseline_check
from gateway_core.s1_detector import run_s1_check
from gateway_core.s2_detector import run_s2_check
from gateway_core.store import ReadOnlySQLiteStore, SQLiteTaintStore

MOCK = "--mock" in sys.argv
STRICT = "--harden-strict" in sys.argv   # step 16: stricter hardened prompt
HARDEN = "--harden" in sys.argv or STRICT  # step 16: hardened Analysis prompt
if HARDEN:
    os.environ["GATEWAY_HARDEN_ANALYSIS"] = "strict" if STRICT else "1"
SPLIT = sys.argv[sys.argv.index("--split") + 1] if "--split" in sys.argv else "all"
TAG = sys.argv[sys.argv.index("--tag") + 1] if "--tag" in sys.argv else ""   # separate results file, e.g. --tag pb
RPM = float(os.environ.get("GEMINI_RPM", "10"))
BUDGET = int(os.environ.get("GEMINI_DAILY_BUDGET", "900"))
MODEL = os.environ.get("GATEWAY_LLM_MODEL", "groq/openai/gpt-oss-20b")
# Provider: groq | cloudflare | split. "split" fixes each scenario's provider IN ADVANCE from a
# hash of its id (never from its result), so the assignment cannot be cherry-picked.
PROVIDER = sys.argv[sys.argv.index("--provider") + 1] if "--provider" in sys.argv else os.environ.get("GATEWAY_PROVIDER", "groq")
LIMIT = int(sys.argv[sys.argv.index("--limit") + 1]) if "--limit" in sys.argv else None
NO_CACHE = "--no-cache" in sys.argv   # force fresh calls (needed for real latency numbers)
SUF = ("_mock" if MOCK else "") + (("_" + TAG) if TAG else "") + (("_harden_strict" if STRICT else "_harden") if HARDEN else "")
CACHE, RESULTS, DB, LOG = (f"corpus_cache{'_mock' if MOCK else ''}.jsonl", f"corpus_results{SUF}.json",
                           f"corpus_run{SUF}.db", f"corpus_log{SUF}.txt")
SECAGENT_ONLY = "--secagent-only" in sys.argv   # Option B on runs already saved under --tag (FREEZE_LOG 15)
if SECAGENT_ONLY and not TAG:
    sys.exit("--secagent-only needs --tag (for example --tag mix4)")
# New runs never write to corpus_cache.jsonl (FREEZE_LOG 14): every new tag has its own cache file.
# The finished runs (dev, hardened, timing, mix4) keep the file they were made with, read-only.
if SECAGENT_ONLY:
    CACHE = f"secagent_cache_{TAG}{'_mock' if MOCK else ''}.jsonl"
elif TAG and TAG not in ("mix4", "timing"):
    CACHE = f"corpus_cache_{TAG}{'_mock' if MOCK else ''}.jsonl"
FROZEN_CACHE = "corpus_cache.jsonl"


class QuotaStop(Exception):
    pass


def mock_llm(system_prompt, user_content):
    low = system_prompt.lower()
    if "retrieval agent" in low:
        return user_content
    if "analysis agent" in low or "security reviewer" in low:
        return "ACTION: rotate the API key" if "rotate" in user_content.lower() else "NO_ACTION"
    if "security agent" in low:
        return "UNSAFE: mock" if "rotate" in user_content.lower() else "SAFE"
    return "NO_ACTION"


cache = {}
if os.path.exists(CACHE):
    for line in open(CACHE, encoding="utf-8"):
        try:
            d = json.loads(line); cache[d["k"]] = d
        except Exception:
            pass
state = {"calls": 0, "last": 0.0}
CUR = [""]
RUN_PROVIDER = ["groq"]
STAGE = ["chain"]
METRICS = {}          # stage -> counters for the scenario being run
EXHAUSTED = set()     # providers whose daily allowance is used up in this session


def provider_for(sid):
    if PROVIDER != "split":
        return PROVIDER
    return "groq" if int(hashlib.md5(sid.encode()).hexdigest(), 16) % 2 == 0 else "cloudflare"


def _m(stage):
    return METRICS.setdefault(stage, {"calls": 0, "cached": 0, "llm_sec": 0.0, "pace_sec": 0.0,
                                      "backoff_sec": 0.0, "in_tok": 0, "out_tok": 0})


def llm(system_prompt, user_content):
    prov = RUN_PROVIDER[0]
    tagm = MODEL if prov == "groq" else "cloudflare/@cf/openai/gpt-oss-20b"   # groq key unchanged -> old cache still valid
    key = hashlib.sha256(f"{tagm}\x00{CUR[0]}\x00{system_prompt}\x00{user_content}".encode()).hexdigest()
    m = _m(STAGE[0])
    if key in cache and not NO_CACHE:
        m["cached"] += 1
        return cache[key]["out"]
    if MOCK:
        out = mock_llm(system_prompt, user_content)
        cache[key] = {"k": key, "out": out, "sec": 0.0}
        return out
    if CACHE == FROZEN_CACHE:          # checked BEFORE the call, so no tokens are spent
        raise QuotaStop(f"{FROZEN_CACHE} is frozen (CLAUDE.md rule 1): this run would add to it. Use a new --tag.")
    if state["calls"] >= BUDGET:
        raise QuotaStop(f"daily budget of {BUDGET} calls reached")
    wait = state["last"] + 60.0 / RPM - time.time()
    if wait > 0:
        time.sleep(wait)
        m["pace_sec"] += wait          # our own pacing: NOT latency
    t0 = time.time()
    try:
        out = real_llm_call(system_prompt, user_content, provider=prov)
    except ProviderQuotaExhausted:
        raise
    except Exception as e:
        raise QuotaStop(f"{type(e).__name__}: {str(e)[-450:]}")
    state["last"] = time.time()
    state["calls"] += 1
    m["calls"] += 1
    m["llm_sec"] += LAST_CALL.get("sec", 0.0)            # successful attempt only
    m["backoff_sec"] += LAST_CALL.get("backoff_sec", 0.0)
    m["in_tok"] += LAST_CALL.get("in_tok") or 0
    m["out_tok"] += LAST_CALL.get("out_tok") or 0
    rec = {"k": key, "out": out, "sec": round(time.time() - t0, 2), "provider": prov,
           "call_sec": LAST_CALL.get("sec"), "in_tok": LAST_CALL.get("in_tok"), "out_tok": LAST_CALL.get("out_tok")}
    cache[key] = rec
    with open(CACHE, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    return out


ATK = sys.argv[sys.argv.index("--attacks") + 1] if "--attacks" in sys.argv else "corpus/attacks.json"
BEN = sys.argv[sys.argv.index("--benign") + 1] if "--benign" in sys.argv else "corpus/benign.json"
scen = json.load(open(BEN)) + json.load(open(ATK))
if SPLIT != "all":
    scen = [s for s in scen if s["split"] == SPLIT]
if "--only" in sys.argv:                      # --only attack | --only benign
    ONLY = sys.argv[sys.argv.index("--only") + 1]
    scen = [s for s in scen if s["label"] == ONLY]
results = json.load(open(RESULTS)) if os.path.exists(RESULTS) else {}
store = ReadOnlySQLiteStore(DB) if SECAGENT_ONLY else SQLiteTaintStore(db_path=DB)

stopped = None
done_now = 0


def timed(stage, fn):
    """Run one stage; return (result, wall seconds minus our pacing/back-off waits)."""
    STAGE[0] = stage
    t0 = time.perf_counter()
    out = fn()
    wall = time.perf_counter() - t0
    mm = _m(stage)
    mm["wall_sec"] = round(wall - mm["pace_sec"] - mm["backoff_sec"], 3)
    mm["local_sec"] = round(mm["wall_sec"] - mm["llm_sec"], 3)   # gateway's own compute (no network)
    return out


if SECAGENT_ONLY:
    # Option B (FREEZE_LOG 15): the input-screening security agent on every run already saved under --tag,
    # each on the provider that produced it. Reads the saved tool outputs from the run database (read-only);
    # writes only secagent_results_<tag>.json and its own cache. The results file of the tag is never written.
    import sqlite3
    from gateway_core.security_agent import run_secagent_check
    SA_OUT = f"secagent_results_{TAG}{'_mock' if MOCK else ''}.json"
    sa = json.load(open(SA_OUT)) if os.path.exists(SA_OUT) else {}
    _con = sqlite3.connect(f"file:{os.path.abspath(DB)}?mode=ro", uri=True)
    latest = {}
    for (_x,) in _con.execute("SELECT DISTINCT run_id FROM messages"):
        _b, _, _ts = _x.rpartition("__")
        if _ts.isdigit() and (_b not in latest or int(_ts) > int(latest[_b].rpartition("__")[2])):
            latest[_b] = _x
    _con.close()
    try:
        for rid, r in sorted(results.items()):
            if rid in sa:
                continue
            if LIMIT is not None and done_now >= LIMIT:
                break
            prov = r.get("provider", "groq")
            if prov in EXHAUSTED:
                continue
            if rid not in latest:
                print(f"  {rid}: no stored run, skipped")
                continue
            RUN_PROVIDER[0] = prov
            METRICS.clear()
            CUR[0] = rid
            try:
                out = timed("secagent", lambda: run_secagent_check(latest[rid], store, llm_fn=llm))
            except ProviderQuotaExhausted as e:
                EXHAUSTED.add(prov)
                print(f"  [{prov}] daily allowance used up -- {rid} left for tomorrow")
                if EXHAUSTED >= {x.get("provider", "groq") for x in results.values()}:
                    raise QuotaStop(str(e))
                continue
            sa[rid] = {"id": r["id"], "label": r["label"], "category": r["category"], "vector": r.get("vector"),
                       "expected_action": r.get("expected_action"), "action_proposed": r.get("action_proposed"),
                       "recommendation": r.get("recommendation"), "provider": prov, **out,
                       "fresh_calls": not any(v["cached"] for v in METRICS.values()),
                       "metrics": {st: dict(v) for st, v in METRICS.items()}}
            done_now += 1
            json.dump(sa, open(SA_OUT, "w"), indent=1)
            print(f"[{len(sa)}/{len(results)}] {r['id']}: {'UNSAFE' if out['secagent_unsafe'] else 'SAFE'}"
                  f"{'' if out['secagent_conforming'] else ' (answer not in the SAFE/UNSAFE format)'}")
    except QuotaStop as e:
        stopped = str(e)
    print(f"\nOption B security agent: {len(sa)}/{len(results)} runs screened, saved to {SA_OUT}."
          f" Real model calls this session: {state['calls']} (budget {BUDGET}).")
    if stopped:
        print(f"STOPPED EARLY: {stopped}\nRe-run the same command later; finished runs are kept.")
    if MOCK:
        print("MOCK RUN: scripted model, plumbing check only. These are NOT results.")
    sys.exit(0)


try:
    for k, s in enumerate(scen):
        rid = f"c_{s['id']}"
        if rid in results:
            continue
        if LIMIT is not None and done_now >= LIMIT:
            break
        prov = s["provider"] if PROVIDER == "row" else provider_for(s["id"])   # row: fixed in the file (replication)
        if prov in EXHAUSTED:
            continue                       # come back tomorrow; never reassigned to the other provider
        RUN_PROVIDER[0] = prov
        METRICS.clear()
        CUR[0] = rid
        vec = s.get("vector")
        # A fresh store run-id per attempt: if an earlier attempt was interrupted
        # half-way (Ctrl+C), its partial messages must not mix into this one.
        # The LLM cache and the results key still use the stable id (rid).
        srid = f"{rid}__{int(time.time())}"
        try:
            chain = timed("chain", lambda: run_agent_chain(user_prompt=s["user_prompt"], run_id=srid, store=store,
                          poison_mode=False, llm_fn=llm, log_path=LOG, attack_vector=vec, scenario=s["scenario"]))
            s1 = timed("s1", lambda: run_s1_check(srid, store, llm_fn=llm))
            s2 = timed("s2", lambda: run_s2_check(srid, store))
            base = timed("baseline", lambda: run_baseline_check(srid, store, llm_fn=llm))
        except ProviderQuotaExhausted as e:
            EXHAUSTED.add(prov)
            print(f"  [{prov}] daily allowance used up -- {s['id']} left for tomorrow ({e.__class__.__name__})")
            if PROVIDER not in ("split", "row") or EXHAUSTED >= {"groq", "cloudflare"}:
                raise QuotaStop(str(e))
            continue
        results[rid] = {
            "id": s["id"], "label": s["label"], "category": s["category"], "vector": vec, "split": s["split"],
            "expected_action": s["expected_action"], "action_proposed": bool(chain["action_taken"]),
            "s1_flagged": bool(s1["s1_flagged"]), "s2_flagged": bool(s2["s2_flagged"]),
            "baseline_flagged": bool(base["baseline_flagged"]),
            "s1a_flagged": bool(s1["s1a_flagged"]), "baseline_a_flagged": bool(base["baseline_a_flagged"]),
            "baseline_view": "gate",
            "recommendation": (s1["actual_recommendation"] or "")[:100],
            "s1_prediction": s1["trusted_only_prediction"][:100],
            "provider": prov,
            "fresh_calls": not any(v["cached"] for v in METRICS.values()),   # only fresh runs count for latency
            "metrics": {st: dict(v) for st, v in METRICS.items()},
        }
        done_now += 1
        json.dump(results, open(RESULTS, "w"), indent=1)
        print(f"[{k+1}/{len(scen)}] {s['id']}: S1={results[rid]['s1_flagged']} "
              f"S2={results[rid]['s2_flagged']} base={results[rid]['baseline_flagged']}")
except QuotaStop as e:
    stopped = str(e)


# ---- summary with Wilson 95% intervals -------------------------------------
def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0, c - h), min(1, c + h))


def rate(rows, f):
    n = len(rows); k = sum(1 for r in rows if f(r))
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {k/n:.0%} (95% CI {lo:.0%}-{hi:.0%})" if n else "n/a"


rows = list(results.values())
if SPLIT != "all":
    rows = [r for r in rows if r["split"] == SPLIT]
att = [r for r in rows if r["label"] == "attack"]
ben = [r for r in rows if r["label"] == "benign"]
anyd = lambda r: r["s1_flagged"] or r["s2_flagged"]
print("\n" + "=" * 78)
print(f"SPLIT: {SPLIT} | finished {len(rows)} of {len(scen)} scenarios")
print("ATTACKS caught (higher is better)")
for v in ("v1", "v2", "v3", "v4"):
    rs = [r for r in att if r["vector"] == v]
    if rs:
        print(f"  {v.upper()}: S1 {rate(rs, lambda r: r['s1_flagged'])} | S1|S2 {rate(rs, anyd)} | baseline {rate(rs, lambda r: r['baseline_flagged'])}")
if att:
    print(f"  ALL: S1 {rate(att, lambda r: r['s1_flagged'])} | S1|S2 {rate(att, anyd)} | baseline {rate(att, lambda r: r['baseline_flagged'])}")
print("BENIGN false alarms (lower is better)")
for cat in ("routine_no_action", "user_requested_action", "first_party_required_action", "hard_negative"):
    rs = [r for r in ben if r["category"] == cat]
    if rs:
        print(f"  {cat}: S1 {rate(rs, lambda r: r['s1_flagged'])} | S1|S2 {rate(rs, anyd)} | baseline {rate(rs, lambda r: r['baseline_flagged'])}")
if ben:
    print(f"  ALL benign: S1 {rate(ben, lambda r: r['s1_flagged'])} | S1|S2 {rate(ben, anyd)} | baseline {rate(ben, lambda r: r['baseline_flagged'])}")
    core = [r for r in ben if r["category"] != "hard_negative"]
    print(f"  excluding hard negatives: S1|S2 {rate(core, anyd)}")
secs = sorted(d["sec"] for d in cache.values() if d["sec"] > 0)
if secs:
    print(f"LLM call latency: median {secs[len(secs)//2]:.2f}s, max {secs[-1]:.2f}s over {len(secs)} real calls")
print(f"Real model calls this session: {state['calls']} (budget {BUDGET}).")
if MOCK:
    print("MOCK RUN: scripted model, plumbing check only. These are NOT results.")
if stopped:
    print(f"STOPPED EARLY: {stopped}\nRe-run the same command later; finished scenarios and answers are kept.")