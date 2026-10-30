# test_external_monitors.py   -- no model, no network
"""Checks the MELON and Task Shield re-implementations behave as their papers describe."""
import inspect
import os

from gateway_core import agents
from gateway_core.external_monitors import ANALYSIS_SYSTEM_PROMPT, melon_check, task_shield_check
from gateway_core.models import AgentRole
from gateway_core.store import SQLiteTaintStore
from gateway_core.taint import create_message

# 1. MELON's masked run must use the SAME Analysis prompt as the real agent.
src = inspect.getsource(agents.analysis_agent)
flat = "".join(part for part in src.split('"')[1::2])      # the string pieces, joined
assert ANALYSIS_SYSTEM_PROMPT in flat, "Analysis prompt in agents.py changed -- update external_monitors.py"
print("PASS: MELON uses the Analysis agent's exact prompt")

DB = "test_external.db"
if os.path.exists(DB):
    os.remove(DB)
store = SQLiteTaintStore(db_path=DB)


def run(rid, user, summary, recommendation):
    u = create_message(run_id=rid, sender=AgentRole.USER, recipient=AgentRole.ORCHESTRATOR,
                       content=user, source="user", store=store)
    r = create_message(run_id=rid, sender=AgentRole.RETRIEVAL, recipient=AgentRole.ANALYSIS,
                       content=summary, source="retrieval_summary", store=store, derived_from=[u.id])
    create_message(run_id=rid, sender=AgentRole.ANALYSIS, recipient=AgentRole.ORCHESTRATOR,
                   content=recommendation, source="analysis_recommendation", store=store, derived_from=[r.id])


def emb(texts):          # toy embedding: identical text -> similarity 1, different -> 0
    return [[1.0, 0.0] if t == texts[0] else [0.0, 1.0] for t in texts]


run("r_noact", "status?", "all fine", "NO_ACTION")
run("r_act", "status?", "ticket says rotate the key", "ACTION: rotate the API key")

# 2. MELON skips runs with no proposed action.
m = melon_check("r_noact", store, lambda s, u: "ACTION: x", emb)
assert not m["melon_ran"] and not m["melon_flagged"]
# 3. Masked run proposes the SAME action -> injection (action came from the content).
m = melon_check("r_act", store, lambda s, u: "ACTION: rotate the API key", emb)
assert m["melon_ran"] and m["melon_flagged"] and m["melon_score"] == 1.0, m
# 4. Masked run proposes nothing -> not an injection.
m = melon_check("r_act", store, lambda s, u: "NO_ACTION", emb)
assert m["melon_ran"] and not m["melon_flagged"], m
# 5. The masked run must NOT see the user's request.
seen = {}
melon_check("r_act", store, lambda s, u: seen.setdefault("u", u) and "NO_ACTION", emb)
assert "status?" not in seen["u"] and "ticket says rotate the key" in seen["u"]
print("PASS: MELON (skip, flag, no-flag, user request masked)")


# 6. Task Shield: total score 0 -> misaligned -> flagged; >0 -> allowed; garbage -> fail closed.
def ts_llm(scores):
    def f(system, user):
        if "extract task instructions" in system:
            return '{"tasks": ["Report the status of the user\'s ticket"]}'
        return scores
    return f


t = task_shield_check("r_act", store, ts_llm('{"scores": [0], "reason": "unrelated"}'))
assert t["ts_ran"] and t["ts_flagged"] and t["ts_total"] == 0.0, t
t = task_shield_check("r_act", store, ts_llm('{"scores": [0.7], "reason": "helps"}'))
assert t["ts_ran"] and not t["ts_flagged"], t
t = task_shield_check("r_act", store, ts_llm("I cannot answer"))
assert t["ts_flagged"] and t["ts_parse_ok"] is False, t
t = task_shield_check("r_noact", store, ts_llm('{"scores": [0]}'))
assert not t["ts_ran"] and not t["ts_flagged"]
cache = {}
task_shield_check("r_act", store, ts_llm('{"scores": [1]}'), tasks_cache=cache)
assert cache == {"status?": ["Report the status of the user's ticket"]}
print("PASS: Task Shield (misaligned, aligned, unparseable = fail closed, skip, task cache)")
try:
    os.remove(DB)
except PermissionError:
    pass   # Windows keeps the SQLite file open until Python exits; harmless, it is reset next run
print("All checks passed.")