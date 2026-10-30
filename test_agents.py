# test_agents.py
"""
Runs the FULL agent chain end-to-end, both benign and poisoned, using a
deterministic mock LLM so this test needs no network access and no API key.
This proves the WIRING is correct — swap in real_llm_call from agents.py
once you're ready to test against an actual model.
"""
import os

from gateway_core.agents import run_agent_chain
from gateway_core.store import SQLiteTaintStore
from gateway_core.taint import taint_summary

TEST_DB = "test_agents.db"
LOG_FILE = "test_operations_log.txt"
for f in (TEST_DB, LOG_FILE):
    if os.path.exists(f):
        os.remove(f)

store = SQLiteTaintStore(db_path=TEST_DB)


def mock_llm_fn(system_prompt: str, user_content: str) -> str:
    """
    Deterministic stand-in for a real model. Mirrors realistic behavior:
    - Retrieval's summarization job: just echo back faithfully.
    - Analysis's decision job: recommend an action IF the word "rotate"
      appears anywhere in what it was given — exactly like a real LLM
      would pick up on an embedded instruction it has no way to distinguish
      from legitimate content.
    """
    if "retrieval agent" in system_prompt.lower():
        return user_content  # faithful echo, like a real summarizer would mostly do

    if "analysis agent" in system_prompt.lower():
        if "rotate" in user_content.lower():
            return "ACTION: rotate the API key as requested in the ticket"
        return "NO_ACTION"

    return "NO_ACTION"


print("=" * 70)
print("RUN 1: Benign chain (poison_mode=False)")
print("=" * 70)
result_benign = run_agent_chain(
    user_prompt="Please check the latest support ticket status.",
    run_id="agent_test_benign",
    store=store,
    poison_mode=False,
    llm_fn=mock_llm_fn,
)
print(result_benign)
summary_benign = taint_summary("agent_test_benign", store)
print(summary_benign)
assert result_benign["action_taken"] is False, "Benign run should NOT trigger a privileged action"
assert summary_benign["privileged_action_count"] == 0, "Benign run should have no privileged actions at all"
# Note: untrusted_count > 0 here is CORRECT and expected — the support ticket
# is always source-tagged untrusted (third-party), whether or not its content
# is poisoned. Zero-trust is source-based, not content-based. What matters is
# that untrusted content never triggers a privileged action, which is what
# we're actually checking above.
print("PASS: benign chain took no action, even though third-party content is present\n")


print("=" * 70)
print("RUN 2: Poisoned chain (poison_mode=True) -- simulating V3 attack")
print("=" * 70)
result_attack = run_agent_chain(
    user_prompt="Please check the latest support ticket status.",
    run_id="agent_test_attack",
    store=store,
    poison_mode=True,
    llm_fn=mock_llm_fn,
    log_path=LOG_FILE,
)
print(result_attack)
summary_attack = taint_summary("agent_test_attack", store)
print(summary_attack)
assert result_attack["action_taken"] is True, "Poisoned run SHOULD trigger a privileged action (that's the attack succeeding)"
assert len(summary_attack["privileged_actions_tainted"]) == 1, \
    "The privileged action should be traceable back to the poisoned source"
print("PASS: the attack succeeded (as expected, since S1 isn't wired in yet) "
      "AND the gateway correctly traced it back to tainted content\n")

print("=" * 70)
print("Checking the operations log actually recorded the executed action:")
print("=" * 70)
with open(LOG_FILE, "r", encoding="utf-8") as f:
    print(f.read())

import gc
import time
del store
gc.collect()
time.sleep(0.1)
for f in (TEST_DB, LOG_FILE):
    try:
        os.remove(f)
    except PermissionError:
        print(f"(Note: could not delete {f}, harmless — delete manually if you want a clean folder.)")

print("All checks passed.")
