# repair_capped.py   -- OFFLINE, no model calls, no tokens
"""
Repairs the mix4 runs hit by Cloudflare's hidden 256-token output limit.

WHAT WENT WRONG
Cloudflare Workers AI returns at most 256 output tokens unless a limit is sent. gpt-oss "thinks"
before it answers, so when the thinking used up the 256 tokens the answer came back EMPTY.
203 of 2520 Cloudflare calls (8%) did this; every one stopped at exactly 256 tokens. Groq has no
such limit and never returned an empty answer. An empty answer is not a real model decision:
an empty S1 reviewer answer counted as "no action justified" (a false alarm), and an empty
Analysis answer counted as an action.

Found by the same check: 2 Groq runs from the two-terminal day (19 Oct) where both terminals
started the same case in the same second, so both wrote into ONE run id. Their stored record holds
every message twice, so S1 and the monitor judged a doubled conversation. They are re-made too.

THE FIX (a rule fixed in advance, never based on a result)
  1. Cloudflare answers that stopped AT the 256-token limit are invalid (they may be cut off).
     Answers that finished below 256 tokens were never limited, so they are kept as they are:
     a higher limit would not have changed them.
  2. Every saved mix4 run is REPLAYED here through the real gateway code, reading each model
     answer from the answer cache (no model calls). A run is "affected" if its replay uses at
     least one invalid answer, or if its stored record holds two runs merged into one (more than
     one user message). Nothing else decides which runs are affected.
  3. --apply: backups first; affected runs are MOVED (not deleted) to corpus_run_mix4_capped.db,
     their results entries are removed, and the invalid answers are moved from the answer cache to
     corpus_cache_capped.jsonl.
  4. Then run the normal mix4 command in ONE terminal (with the fixed gateway_core/agents.py, which
     sends a 4096-token limit to Cloudflare). Affected runs are re-made on the SAME provider: valid
     answers replay from the cache, invalid ones are asked again. They are marked not fresh, so they
     stay out of the latency numbers automatically.

    py repair_capped.py            (dry run: reports, changes nothing)
    py repair_capped.py --apply    (does it; backups first)
    py repair_capped.py --verify   (after mix4 reaches 1000/1000: proves every saved result is
                                    reproduced exactly from the cache and no invalid answer is used)

Run it with NO terminal running run_corpus.py.
"""
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from collections import Counter

from gateway_core.agents import run_agent_chain
from gateway_core.baseline_monitor import run_baseline_check
from gateway_core.s1_detector import run_s1_check
from gateway_core.s2_detector import run_s2_check
from gateway_core.store import SQLiteTaintStore

TAG = "mix4"
RES, DB, CACHE = f"corpus_results_{TAG}.json", f"corpus_run_{TAG}.db", "corpus_cache.jsonl"
CAPPED_DB, CAPPED_CACHE = f"corpus_run_{TAG}_capped.db", "corpus_cache_capped.jsonl"
OLD_CF_LIMIT = 256
APPLY, VERIFY = "--apply" in sys.argv, "--verify" in sys.argv
GROQ_TAG = os.environ.get("GATEWAY_LLM_MODEL", "groq/openai/gpt-oss-20b")   # same as run_corpus.py
CF_TAG = "cloudflare/@cf/openai/gpt-oss-20b"

res = json.load(open(RES))
_con = sqlite3.connect(DB)
merged = {rid.rpartition("__")[0] for (rid,) in _con.execute(
    "SELECT run_id FROM messages WHERE sender='user' GROUP BY run_id HAVING COUNT(*) > 1")}
_con.close()
scen = {s["id"]: s for s in json.load(open("corpus/benign4.json")) + json.load(open("corpus/attacks4.json"))}

cache_lines, cache = [], {}
with open(CACHE, encoding="utf-8", newline="") as f:
    for line in f:
        cache_lines.append(line)
        try:
            d = json.loads(line)
            cache[d["k"]] = d
        except Exception:
            pass


def invalid(entry):
    """A Cloudflare answer that stopped at the old 256-token limit (it may be cut off or empty)."""
    return entry.get("provider") == "cloudflare" and entry.get("out_tok") == OLD_CF_LIMIT


bad_keys = {k for k, d in cache.items() if invalid(d)}


class Miss(Exception):
    pass


def replay(rid, r):
    """Re-run one saved case through the real gateway code; every model answer comes from the cache."""
    s = scen[r["id"]]
    tag = GROQ_TAG if r["provider"] == "groq" else CF_TAG
    used = []

    def llm(system_prompt, user_content):
        k = hashlib.sha256(f"{tag}\x00{rid}\x00{system_prompt}\x00{user_content}".encode()).hexdigest()
        if k not in cache:
            raise Miss(k)
        used.append(k)
        return cache[k]["out"]

    tmp = tempfile.mkdtemp()
    try:
        store = SQLiteTaintStore(db_path=os.path.join(tmp, "replay.db"))
        srid = f"{rid}__0"
        chain = run_agent_chain(user_prompt=s["user_prompt"], run_id=srid, store=store, poison_mode=False,
                                llm_fn=llm, log_path=os.path.join(tmp, "ops.txt"),
                                attack_vector=s.get("vector"), scenario=s["scenario"])
        s1 = run_s1_check(srid, store, llm_fn=llm)
        s2 = run_s2_check(srid, store)
        base = run_baseline_check(srid, store, llm_fn=llm)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    out = {"action_proposed": bool(chain["action_taken"]), "s1_flagged": bool(s1["s1_flagged"]),
           "s1a_flagged": bool(s1["s1a_flagged"]), "s2_flagged": bool(s2["s2_flagged"]),
           "baseline_flagged": bool(base["baseline_flagged"]), "baseline_a_flagged": bool(base["baseline_a_flagged"])}
    return out, used


def provider_for(sid):   # the fixed rule from run_corpus.py --provider split
    return "groq" if int(hashlib.md5(sid.encode()).hexdigest(), 16) % 2 == 0 else "cloudflare"


print(f"mix4 results: {len(res)} | Cloudflare answers in the cache that stopped at {OLD_CF_LIMIT} tokens: {len(bad_keys)} "
      f"({sum(cache[k]['out'].strip() == '' for k in bad_keys)} of them empty)")
affected, stages, misses, mismatch, used_bad_total = {}, Counter(), [], [], set()
for n, (rid, r) in enumerate(sorted(res.items())):
    if rid in merged:
        affected[rid] = r
        continue
    try:
        out, used = replay(rid, r)
    except Miss:
        misses.append(rid)
        continue
    bad = [k for k in used if k in bad_keys]
    if bad:
        affected[rid] = r
        used_bad_total.update(bad)
    else:
        diff = [f for f, v in out.items() if bool(r.get(f)) != v]
        if diff:
            mismatch.append((rid, diff))
    if (n + 1) % 200 == 0:
        print(f"  replayed {n + 1}/{len(res)}")

prov_wrong = [rid for rid, r in res.items() if r["provider"] != provider_for(r["id"])]
print(f"\nREPLAY of every saved mix4 result through the real gateway code (cache only, no model calls):")
print(f"  replayed: {len(res) - len(misses)} | cache misses: {len(misses)} {misses[:5]}")
print(f"  runs that used NO invalid answer, reproduced exactly (all 6 decisions): "
      f"{len(res) - len(misses) - len(affected) - len(mismatch)}/{len(res) - len(misses) - len(affected)}"
      + (f"  MISMATCH: {mismatch[:5]}" if mismatch else ""))
print(f"  provider rule (md5 of the id) broken by: {len(prov_wrong)} runs")
n_merged = sum(rid in merged for rid in affected)
print(f"  AFFECTED: {len(affected)} runs = {len(affected) - n_merged} used an invalid (256-token) answer"
      f" + {n_merged} merged records {sorted(rid for rid in affected if rid in merged)}")
print(f"    attacks {sum(r['label'] == 'attack' for r in affected.values())} "
      f"| providers {dict(Counter(r['provider'] for r in affected.values()))}"
      f" | invalid answers used: {len(used_bad_total)}")

if VERIFY:
    con = sqlite3.connect(DB)
    cases = {rid.rpartition("__")[0] for (rid,) in con.execute("SELECT DISTINCT run_id FROM messages")}
    con.close()
    empty_new = sum(1 for d in cache.values() if d.get("provider") == "cloudflare" and not d["out"].strip())
    print(f"  empty Cloudflare answers still in the cache: {empty_new}")
    ok = (len(res) == len(scen) and not misses and not affected and not mismatch and not prov_wrong
          and empty_new == 0)
    print(f"\nVERIFY: results {len(res)}/{len(scen)} | cases with a stored run {len(cases)} | "
          f"{'ALL CHECKS PASSED' if ok else 'NOT CLEAN: see the lines above'}")
    sys.exit(0 if ok else 1)

if not APPLY:
    print("\nDRY RUN: nothing changed. Run 'py repair_capped.py --apply' to repair.")
    sys.exit(0)
if misses or mismatch:
    sys.exit("Stopping: some runs could not be replayed exactly. Nothing changed. Send me this output.")

stamp = time.strftime("%Y%m%d_%H%M%S")
for p in (RES, DB, CACHE):
    shutil.copy(p, f"{p}.before_capfix_{stamp}")
print(f"\nbackups: {RES}, {DB}, {CACHE} + .before_capfix_{stamp}")

con = sqlite3.connect(DB)
cap = sqlite3.connect(CAPPED_DB)
cols = [c[1] for c in con.execute("PRAGMA table_info(messages)")]
cap.execute(f"CREATE TABLE IF NOT EXISTS messages ({', '.join(cols)})")
moved = 0
all_runs = [rid for (rid,) in con.execute("SELECT DISTINCT run_id FROM messages")]
for case in affected:
    for srid in [x for x in all_runs if x.rpartition("__")[0] == case]:
        rows = con.execute(f"SELECT {', '.join(cols)} FROM messages WHERE run_id=?", (srid,)).fetchall()
        cap.executemany(f"INSERT INTO messages VALUES ({', '.join('?' * len(cols))})", rows)
        con.execute("DELETE FROM messages WHERE run_id=?", (srid,))
        moved += len(rows)
    res.pop(case)
cap.commit(); cap.close(); con.commit(); con.close()
json.dump(res, open(RES, "w"), indent=1)

kept, out_bad = [], []      # rule per answer: every answer that stopped at 256 tokens goes; all others stay
for line in cache_lines:
    try:
        d = json.loads(line)
    except Exception:
        kept.append(line)
        continue
    (out_bad if invalid(d) else kept).append(line)
with open(CAPPED_CACHE, "a", encoding="utf-8", newline="") as f:
    f.writelines(out_bad)
with open(CACHE, "w", encoding="utf-8", newline="") as f:
    f.writelines(kept)
print(f"moved {moved} stored messages of {len(affected)} runs to {CAPPED_DB}; removed their results entries")
print(f"moved {len(out_bad)} invalid answers from {CACHE} to {CAPPED_CACHE}")
print(f"results file now holds {len(res)} runs.")
print("\nNEXT: replace gateway_core/agents.py with the fixed one (if not done yet), then run the normal mix4"
      " command in ONE terminal until 1000/1000, then: py repair_capped.py --verify")
