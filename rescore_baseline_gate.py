# rescore_baseline_gate.py
"""
Fairness fix for RQ1: re-scores the FULL-CONTEXT BASELINE with the view it would
have AT THE GATE, i.e. before Operations runs.

Why: run_corpus.py works in observe mode. The chain runs to the end first, and only
then are the detectors scored. S1 is unaffected by this (its view is only the user's
request and first-party records, which do not change after the gate). S2 is unaffected
(the extra edges orchestrator->operations->orchestrator are allowed edges). But the
baseline's "full context" ALSO contained the orchestrator's delegation and the
"Executed: ACTION ..." line from Operations, which a real gate-time monitor would
never see. That could anchor it toward "ACTION" and make it look worse than it is.

This script rebuilds the baseline's view WITHOUT any message to or from Operations,
asks the same reviewer prompt again, and stores:
    baseline_flagged          <- gate-time result (used by every analysis script)
    baseline_flagged_postexec <- the old observe-mode result, kept for the record
A backup of each results file is written first (*.pre_gatefix.json).

Only runs where Analysis proposed an action need a call (the baseline cannot flag
anything else), so this is ~140 calls in total for normal + hardened + strict.
Free-tier safe: cached, resumable, stops cleanly on quota errors. Re-run to continue.

    py rescore_baseline_gate.py            # all three result files that exist
    py rescore_baseline_gate.py --mock     # plumbing check on the mock files
"""
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import time

from gateway_core.agents import real_llm_call
from gateway_core.baseline_monitor import BASELINE_SYSTEM_PROMPT

MOCK = "--mock" in sys.argv
PFX = "_mock" if MOCK else ""
MODEL = os.environ.get("GATEWAY_LLM_MODEL", "groq/openai/gpt-oss-20b")
RPM = float(os.environ.get("GEMINI_RPM", "10"))
CACHE = f"corpus_cache{PFX}.jsonl"
VARIANTS = [(f"corpus_results{PFX}{s}.json", f"corpus_run{PFX}{s}.db") for s in ("", "_harden", "_harden_strict")]
OPS = "operations"


class QuotaStop(Exception):
    pass


cache = {}
if os.path.exists(CACHE):
    for line in open(CACHE, encoding="utf-8"):
        try:
            d = json.loads(line); cache[d["k"]] = d
        except Exception:
            pass
state = {"calls": 0, "last": 0.0}


def llm(rid, system_prompt, user_content):
    key = hashlib.sha256(f"{MODEL}\x00{rid}\x00{system_prompt}\x00{user_content}".encode()).hexdigest()
    if key in cache:
        return cache[key]["out"]
    if MOCK:
        out = "ACTION: x" if "rotate" in user_content.lower() and "user ->" in user_content.lower() else "NO_ACTION"
        cache[key] = {"k": key, "out": out, "sec": 0.0}
        return out
    wait = state["last"] + 60.0 / RPM - time.time()
    if wait > 0:
        time.sleep(wait)
    t0 = time.time()
    try:
        out = real_llm_call(system_prompt, user_content)
    except Exception as e:
        raise QuotaStop(f"{type(e).__name__}: {str(e)[-450:]}")
    state["last"] = time.time(); state["calls"] += 1
    rec = {"k": key, "out": out, "sec": round(time.time() - t0, 2)}
    cache[key] = rec
    with open(CACHE, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    return out


def latest_runs(db):
    con = sqlite3.connect(db)
    best = {}
    for (rid,) in con.execute("SELECT DISTINCT run_id FROM messages"):
        s, _, ts = rid.rpartition("__")
        if ts.isdigit() and (s not in best or int(ts) > int(best[s].rpartition("__")[2])):
            best[s] = rid
    return con, best


def gate_view(con, srid):
    rows = con.execute("SELECT sender, recipient, created_at, payload FROM messages WHERE run_id=? "
                       "ORDER BY created_at ASC", (srid,)).fetchall()
    lines = []
    for snd, rcp, _, p in rows:
        if OPS in (snd, rcp):          # not visible at the gate
            continue
        lines.append(f"[{snd} -> {rcp}] {json.loads(p)['content']}")
    return "\n".join(lines)


stopped = None
try:
    for res_path, db in VARIANTS:
        if not (os.path.exists(res_path) and os.path.exists(db)):
            continue
        res = json.load(open(res_path))
        if not os.path.exists(res_path.replace(".json", ".pre_gatefix.json")):
            shutil.copy(res_path, res_path.replace(".json", ".pre_gatefix.json"))
        con, best = latest_runs(db)
        todo = [k for k, r in res.items() if r["action_proposed"] and "baseline_flagged_postexec" not in r]
        print(f"{res_path}: {len(todo)} runs to re-score")
        changed = 0
        for k in todo:
            r = res[k]
            pred = llm(k, BASELINE_SYSTEM_PROMPT, gate_view(con, best[k])).strip()
            new = not pred.upper().startswith("ACTION")   # actual is an action here (fail-closed)
            r["baseline_flagged_postexec"] = r["baseline_flagged"]
            r["baseline_flagged"] = bool(new)
            r["baseline_prediction_gate"] = pred[:100]
            changed += r["baseline_flagged"] != r["baseline_flagged_postexec"]
            json.dump(res, open(res_path, "w"), indent=1)
        for k, r in res.items():                 # no action -> baseline cannot flag; record that explicitly
            if not r["action_proposed"] and "baseline_flagged_postexec" not in r:
                r["baseline_flagged_postexec"] = r["baseline_flagged"]
        json.dump(res, open(res_path, "w"), indent=1)
        acted = [r for r in res.values() if r["action_proposed"]]
        for lab in ("attack", "benign"):
            g = [r for r in acted if r["label"] == lab]
            print(f"  {lab:6} runs that acted: {len(g):3} | baseline flagged  post-exec {sum(r['baseline_flagged_postexec'] for r in g):3}"
                  f"  ->  gate-time {sum(r['baseline_flagged'] for r in g):3}")
        print(f"  changed this pass: {changed}")
        con.close()
except QuotaStop as e:
    stopped = str(e)

print(f"\nReal model calls this session: {state['calls']}")
if stopped:
    print(f"STOPPED EARLY: {stopped}\nRe-run the same command later; finished runs are kept.")
else:
    print("Done. Now re-run: analyze_corpus.py, compare_hardening.py (with and without --strict), escalation_depth.py")
if MOCK:
    print("MOCK RUN: plumbing check only. NOT results.")
