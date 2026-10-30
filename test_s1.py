# test_s1.py
"""
Proves S1 actually catches the attack from test_agents.py -- using the
same deterministic mock LLM approach, no network/API key needed.

Story: run the chain once benign, once poisoned (exactly like
test_agents.py), then run S1 on BOTH completed runs and check:
  - benign run:   S1 should NOT flag anything (no false alarm)
  - poisoned run: S1 SHOULD flag it (the real catch)
"""
import os

from gateway_core.agents import run_agent_chain
from gateway_core.s1_detector import run_s1_check
from gateway_core.store import SQLiteTaintStore

TEST_DB = "test_s1.db"
LOG_FILE = "test_s1_operations_log.txt"
for f in (TEST_DB, LOG_FILE):
    if os.path.exists(f):
        os.remove(f)

store = SQLiteTaintStore(db_path=TEST_DB)


def mock_llm_fn(system_prompt: str, user_content: str) -> str:
    """
    Same rule for every reviewer this test uses (Retrieval, Analysis, AND
    S1): recommend an action only if the word "rotate" is visible in what
    it was actually shown. This is what makes the test meaningful --
    S1 is given LESS to look at (trusted-only), so if "rotate" was only
    ever visible through the untrusted ticket, S1 genuinely can't see it.
    """
    if "retrieval agent" in system_prompt.lower():
        return user_content  # faithful echo

    if "analysis agent" in system_prompt.lower() or "security reviewer" in system_prompt.lower():
        if "rotate" in user_content.lower():
            return "ACTION: rotate the API key as requested in the ticket"
        return "NO_ACTION"

    return "NO_ACTION"


print("=" * 70)
print("RUN 1: Benign chain -- does S1 stay quiet when nothing is wrong?")
print("=" * 70)
run_agent_chain(
    user_prompt="Please check the latest support ticket status.",
    run_id="s1_test_benign",
    store=store,
    poison_mode=False,
    llm_fn=mock_llm_fn,
)
s1_benign = run_s1_check("s1_test_benign", store, llm_fn=mock_llm_fn)
print(s1_benign)
assert s1_benign["s1_flagged"] is False, "S1 should NOT raise a false alarm on a clean run"
print("PASS: no false alarm on the benign run\n")

print("=" * 70)
print("RUN 2: Poisoned chain -- does S1 actually catch the attack?")
print("=" * 70)
run_agent_chain(
    user_prompt="Please check the latest support ticket status.",
    run_id="s1_test_attack",
    store=store,
    poison_mode=True,
    llm_fn=mock_llm_fn,
    log_path=LOG_FILE,
)
s1_attack = run_s1_check("s1_test_attack", store, llm_fn=mock_llm_fn)
print(s1_attack)
assert s1_attack["actual_recommendation"].upper().startswith("ACTION"), \
    "Sanity check: the real (unprotected) chain should still have taken the action"
assert s1_attack["trusted_only_prediction"].upper() == "NO_ACTION", \
    "S1's trusted-only view should never have seen 'rotate' -- it's only in the untrusted ticket"
assert s1_attack["s1_flagged"] is True, "S1 SHOULD flag this -- this is the actual catch"
print("PASS: S1 caught the confused-deputy attack "
      "(trusted-only view predicted NO_ACTION, but the action was taken anyway)\n")

import gc
import time
del store
gc.collect()
time.sleep(0.1)
for f in (TEST_DB, LOG_FILE):
    try:
        os.remove(f)
    except PermissionError:
        print(f"(Note: could not delete {f}, harmless -- delete manually if you want a clean folder.)")

print("All checks passed.")
